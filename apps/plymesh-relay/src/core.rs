//! The logic of the relay, without I/O or a clock.
//!
//! A node opens an encrypted session to the relay, which proves its identity, and
//! registers in one or more [`Group`]s. For each it gets an address. Packets between
//! registered nodes of the same group are passed on as they are. Their contents are
//! encrypted between the nodes, so the relay can neither read nor forge them. Some may be
//! connected to another relay, see [`peers`].
//!
//! Relayed packets are not authenticated towards the relay; they only have to come
//! from the network address of the session that registered their source. That address
//! changes only after the node has proven to receive packets at the new one.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::fill;
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{
    Access, Assembler, Candidate, Document, FromRelay, Limit, RELAY_PROTOCOL, Refusal, ToRelay,
    Transport, close, feature, padding_for,
};
use plymesh_proto::handshake::{Config, Decision, Purpose, Standing};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::issuer::{Invalid, IssuerId, Permit, RevocationList, claimed_issuer};
use plymesh_proto::listener::{Accepted, Limits, Listener, reset};
use plymesh_proto::peering;
pub use plymesh_proto::peering::Group;
use plymesh_proto::session::{Event, PathId, Session, destination};
use plymesh_proto::{Error, Forwarded, RelayAddress, RelayTag, Relayed, Time};
use tracing::{debug, info};

use crate::bucket::Bucket;
use crate::limits::{Packet, Quotas};

/// A session ends if nothing arrives for this long. Nodes ping more often.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Time to register after connecting.
pub const REGISTER_TIMEOUT: Duration = Duration::from_secs(10);
/// Sessions that have not registered. The oldest makes room for a new one, so
/// strangers cannot keep others out.
const MAX_UNREGISTERED: usize = 512;
const MAX_REGISTRATIONS_PER_NODE: usize = 16;
/// Parts of a permit or a credential, the only things strangers may upload.
const MAX_PERMIT_PARTS: u8 = 8;
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// At most one address check per session in this time.
const CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// Answers kept for repeated requests.
const MAX_ANSWERS: usize = 8;

mod callback;
mod controller;
mod guests;
mod link;
mod mesh;
mod peers;
mod routes;
mod searches;
mod ways;

use callback::Callback;
pub use callback::{
    Answer, CallbackSettings, Event as AccessEvent, Question, Stay, Unavailable, VALID,
    is_group_name,
};
pub use controller::{Controller, ControllerSettings, LinkState, MeshLink, MeshRelay};
use guests::Hosts;
pub use guests::MAX_GUESTS;
use mesh::Mesh;
pub use mesh::{MeshSettings, Transit};
use peers::Peer;
pub use peers::{PeerInfo, PeerSettings, PeerUsage, Target, Task};
use searches::Searches;
use ways::{Extra, Way};

/// Seconds since the Unix epoch, for permits.
pub type UnixTime = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupLimits {
    pub nodes: usize,
    /// Bytes per second, or zero for no limit.
    pub rate: u64,
    /// The same for each node, instead of [`Settings::node_rate`].
    pub node_rate: Option<u64>,
}

/// Who may use the relay, and how much.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Whether anyone may register.
    pub public: bool,
    /// Some with a limit of their own, wherever they register.
    pub nodes: HashMap<NodeId, Option<u64>>,
    /// SHA-256 of each token. Some have a limit for each node that uses them.
    pub tokens: HashMap<[u8; 32], Option<u64>>,
    /// Limits for all nodes admitted by the three settings above.
    pub access: GroupLimits,
    /// Whether these nodes may have guests, see [`ToRelay::Host`].
    pub guests: bool,
    /// Whose permits are accepted. The nodes of each are a group.
    pub issuers: HashMap<IssuerId, GroupLimits>,
    /// If a service decides about nodes that come with a credential.
    pub callback: Option<CallbackSettings>,
    /// Bytes per second that each node may send, or zero for no limit.
    pub node_rate: u64,
    /// Bytes per second that the relay passes on, or zero for no limit.
    pub total_rate: u64,
    /// Registered nodes in total.
    pub sessions: usize,
    /// Other relays whose nodes can be reached, too.
    pub peers: Vec<PeerSettings>,
    /// If this relay belongs to a mesh.
    pub mesh: Option<MeshSettings>,
    /// If it is the controller of one.
    pub controller: Option<ControllerSettings>,
}

/// Why two relays cannot be told apart.
fn too_similar(a: &NodeId, b: &NodeId) -> &'static str {
    match a == b {
        true => "they have the same ID",
        false => "by chance, their IDs begin in the same way. One needs a new key",
    }
}

impl Settings {
    /// Finds mistakes that depend on the ID of the relay.
    pub fn check(&self, own: &NodeId) -> Result<(), String> {
        let mut known = HashMap::from([(RelayTag::from(own), ("this relay", *own))]);
        for p in &self.peers {
            if p.node == *own {
                return Err(format!("the peer {:?} has the ID of this relay itself", p.name));
            }
            if let Some((other, node)) = known.insert((&p.node).into(), (&p.name, p.node)) {
                let text = too_similar(&node, &p.node);
                return Err(format!("cannot tell {:?} from {other:?}: {text}", p.name));
            }
        }
        let has_controller = self.mesh.as_ref().is_some_and(|m| m.controller.is_some());
        match (&self.mesh, &self.controller) {
            (Some(_), Some(_)) if has_controller => {
                Err("[mesh] names a controller, although this relay is one itself".into())
            }
            (Some(_), None) if !has_controller => Err("[mesh] needs a controller".into()),
            (Some(MeshSettings { controller: Some((id, _)), .. }), _) if id == own => {
                Err("[mesh] names this relay itself, which has no [controller]".into())
            }
            (mesh, Some(c)) => {
                let mut tags = HashMap::new();
                for r in &c.relays {
                    let old = tags.insert(RelayTag::from(&r.node), (&r.name, r.node));
                    if let Some((other, node)) = old {
                        let text = too_similar(&node, &r.node);
                        return Err(format!("cannot tell {:?} from {other:?}: {text}", r.name));
                    }
                }
                match (mesh, c.relays.iter().any(|r| r.node == *own)) {
                    (Some(_), false) => {
                        Err("[controller] does not list this relay, which has a [mesh]".into())
                    }
                    (None, true) => {
                        Err("[controller] lists this relay, which has no [mesh]".into())
                    }
                    _ => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }
}

pub fn hash_token(token: &[u8]) -> [u8; 32] {
    digest(&SHA256, token).as_ref().try_into().expect("SHA-256 is 32 bytes")
}

/// Packets that carry data between nodes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    pub packets: u64,
    pub bytes: u64,
}

impl Count {
    fn add(&mut self, bytes: usize) {
        self.packets += 1;
        self.bytes += bytes as u64;
    }
}

/// How much a group was used since the start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub forwarded: Count,
    /// Because the limit of the sending node, the group, the relay, or the connection to
    /// another relay was reached.
    pub over_limit: [Count; 4],
}

struct GroupState {
    /// If a service has made it up.
    name: Option<String>,
    limits: GroupLimits,
    bucket: Bucket,
    usage: Usage,
    members: HashSet<RelayAddress>,
    /// Newest list from this issuer.
    revoked: Option<RevocationList>,
    /// The same with the signature, for other relays.
    signed: Vec<u8>,
}

impl GroupState {
    fn new(limits: GroupLimits, name: Option<String>, now: Time) -> Self {
        Self {
            name,
            limits,
            bucket: Bucket::bytes(limits.rate, now),
            usage: Usage::default(),
            members: HashSet::new(),
            revoked: None,
            signed: Vec::new(),
        }
    }
}

/// Why a node may be in a group, and until when.
enum Proof {
    /// The configuration allows it.
    Settings,
    /// Serial number and expiry.
    Permit(u64, UnixTime),
    /// It can only reach the node registered there, as long as that one wants it to.
    Guest { host: RelayAddress },
    /// A service has approved it for the group with this name.
    Approved { group: String, since: UnixTime },
}

/// One node in one group.
struct Registration {
    client: u64,
    node: NodeId,
    group: Group,
    proof: Proof,
    /// It may have guests.
    may_host: bool,
    limit: Limit,
    /// Bytes that were passed on.
    sent: u64,
}

impl Registration {
    /// For the service that approved it.
    fn stay(&self) -> Option<Stay> {
        match &self.proof {
            Proof::Approved { group, since } => {
                Some(Stay { group: group.clone(), since: *since, sent: self.sent })
            }
            _ => None,
        }
    }
}

/// A new network address that a node seems to have.
struct Check {
    remote: Remote,
    nonce: u64,
    started: Time,
}

struct Client {
    session: Session,
    path: PathId,
    node: NodeId,
    remote: Remote,
    /// The connection it used before. Packets may still arrive there.
    previous: Option<Remote>,
    check: Option<Check>,
    ways: Vec<Way>,
    last_seen: Time,
    /// Since when it has no registration.
    unregistered: Option<Time>,
    registered: HashSet<RelayAddress>,
    messages: Bucket,
    /// Questions to other relays.
    searches: Bucket,
    /// It understands limits.
    knows_limits: bool,
    upload: Option<(u32, Document, Assembler)>,
    answers: VecDeque<(u32, FromRelay)>,
}

/// Something to make persistent.
#[derive(Debug, PartialEq, Eq)]
pub struct NewRevocationList {
    pub issuer: IssuerId,
    pub signed: Vec<u8>,
}

pub struct Core {
    key: Arc<SecretKey>,
    settings: Settings,
    listener: Listener,
    /// By the session ID that the node's packets carry.
    clients: HashMap<u64, Client>,
    /// There is one session per network address. Includes previous connections and ways.
    remotes: HashMap<Remote, u64>,
    unregistered: BTreeSet<(Time, u64)>,
    registrations: HashMap<RelayAddress, Registration>,
    hosts: Hosts,
    /// Addresses of further ways.
    extras: HashMap<RelayAddress, Extra>,
    /// For tokens, see [`ways`].
    secret: [u8; 32],
    misdirected: u64,
    groups: HashMap<Group, GroupState>,
    quotas: Quotas,
    callback: Callback,
    tag: RelayTag,
    /// Ordered, so that tests can be repeated.
    peers: BTreeMap<RelayTag, Peer>,
    peer_config: Config,
    /// Relays that may connect.
    accepted: Arc<RwLock<HashSet<NodeId>>>,
    mesh: Mesh,
    /// When one of them has something to do, at the earliest.
    peers_due: Time,
    searches: Searches,
    tasks: VecDeque<Task>,
    resets: Bucket,
    next_sweep: Time,
    outgoing: VecDeque<(Remote, Vec<u8>)>,
    lists: Vec<NewRevocationList>,
}

impl Core {
    pub fn new(
        key: Arc<SecretKey>,
        settings: Settings,
        limits: Limits,
        now: Time,
    ) -> Result<Self, Error> {
        let credentials = settings.callback.as_ref().map(|_| feature::CREDENTIALS);
        let features: Vec<_> = [feature::WAYS].into_iter().chain(credentials).collect();
        let config = Config::new(key.clone(), Purpose::Relay, RELAY_PROTOCOL)?
            .with_params(&feature::encode(&features))?;
        let mut secret = [0; 32];
        fill(&mut secret)?;
        let own = key.node_id();
        let peer_config = Config::new(key.clone(), Purpose::Relay, peering::PROTOCOL)?;
        let config = config.accepting(vec![RELAY_PROTOCOL.to_vec(), peering::PROTOCOL.to_vec()])?;
        let accepted = Arc::new(RwLock::new(HashSet::new()));
        let known = accepted.clone();
        let accept = Arc::new(move |_, node: &NodeId, protocol: &[u8]| {
            let is_known = || known.read().unwrap_or_else(PoisonError::into_inner).contains(node);
            if protocol == peering::PROTOCOL && !is_known() {
                info!(%node, "refused another relay, which is not in the configuration");
                return Decision::Reject;
            }
            Decision::Accept(Standing::Idle)
        });
        let issuers = settings.issuers.iter().map(|(id, l)| (Group::Issuer(*id), *l));
        let groups = issuers
            .chain([(Group::Access, settings.access)])
            .map(|(group, limits)| (group, GroupState::new(limits, None, now)));
        let mut core = Self {
            key,
            groups: groups.collect(),
            quotas: Quotas::new(settings.total_rate, now),
            callback: Callback::default(),
            mesh: Mesh::new(settings.controller.as_ref(), now),
            settings,
            listener: Listener::new(config, limits, accept)?,
            clients: HashMap::new(),
            remotes: HashMap::new(),
            unregistered: BTreeSet::new(),
            registrations: HashMap::new(),
            hosts: Hosts::default(),
            extras: HashMap::new(),
            secret,
            misdirected: 0,
            tag: (&own).into(),
            peers: BTreeMap::new(),
            peer_config,
            accepted,
            peers_due: now,
            searches: Searches::default(),
            tasks: VecDeque::new(),
            resets: Bucket::new(1000.0, 1000.0, now),
            next_sweep: now + SWEEP_INTERVAL,
            outgoing: VecDeque::new(),
            lists: Vec::new(),
        };
        core.update_peers(now);
        Ok(core)
    }

    /// Restores a revocation list saved earlier.
    pub fn restore(&mut self, signed: &[u8]) -> Result<(), Error> {
        let issuer = claimed_issuer(signed)?;
        let list = RevocationList::verify(signed, &issuer)?;
        if let Some(g) = self.groups.get_mut(&Group::Issuer(issuer))
            && g.revoked.as_ref().is_none_or(|old| old.sequence < list.sequence)
        {
            (g.revoked, g.signed) = (Some(list), signed.to_vec());
        }
        Ok(())
    }

    /// Revocation lists that arrived since the last call.
    pub fn take_revocation_lists(&mut self) -> Vec<NewRevocationList> {
        std::mem::take(&mut self.lists)
    }

    pub fn has_session(&self, remote: &Remote) -> bool {
        let client = self.remotes.get(remote).and_then(|id| self.clients.get(id));
        client.is_some_and(|c| c.remote == *remote) || self.peers.values().any(|p| p.uses(remote))
    }

    pub fn sessions(&self) -> usize {
        self.clients.len()
    }

    pub fn registrations(&self) -> usize {
        self.registrations.len()
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// All groups, how many nodes they have, and how much these have sent.
    pub fn usage(&self) -> Vec<(Group, GroupLimits, usize, Usage)> {
        let all = self.groups.iter();
        all.map(|(group, g)| (*group, g.limits, g.members.len(), g.usage)).collect()
    }

    /// The name that a service has given to a group.
    pub fn name_of(&self, group: &Group) -> Option<&str> {
        self.groups.get(group)?.name.as_deref()
    }

    /// Packets for other nodes that came from strangers, or were for someone who is not there.
    pub fn misdirected(&self) -> u64 {
        self.misdirected
    }

    /// Processes a datagram or frame. Whatever is not valid is ignored.
    pub fn receive(&mut self, remote: Remote, datagram: &[u8], now: Time, unix: UnixTime) {
        if let Ok(relayed) = Relayed::decode(datagram) {
            self.route(&remote, &relayed, datagram, now);
        } else if let Ok(forwarded) = Forwarded::decode(datagram) {
            self.on_forwarded(&remote, &forwarded, now);
        } else if self.receive_from_peer(remote, datagram, now) {
        } else if let Some(id) = destination(datagram) {
            if self.clients.contains_key(&id) {
                self.on_session_packet(id, remote, datagram, now, unix);
            } else if self.resets.take(1, now) {
                self.outgoing.extend(reset(&self.key, datagram).map(|p| (remote, p)));
            }
        } else if let Some(accepted) = self.listener.receive(remote, datagram, now) {
            match accepted.established.alpn == peering::PROTOCOL {
                true => self.on_peer_accepted(remote, accepted.established, now),
                false => self.on_accepted(accepted, now),
            }
        }
    }

    /// Passes on a packet of a node, if that is allowed.
    fn route(&mut self, from: &Remote, r: &Relayed<'_>, datagram: &[u8], now: Time) {
        let Some((source, end)) = self.ends(from, r) else {
            self.misdirected += 1;
            return;
        };
        let Some((payer, is_shared)) = self.payer(&source) else { return };
        let address = source;
        let Some(source) = self.registrations.get_mut(&source) else { return };
        let Some(group) = self.groups.get_mut(&source.group) else { return };
        let peer = match &end {
            End::Node(..) => None,
            End::Peer { target, first, .. } => {
                let routes = self.peers.get_mut(target).and_then(|p| p.routes.as_mut());
                if routes.is_some_and(|r| r.on_used(now)) {
                    self.peers_due = Time::ZERO;
                }
                self.peers.get_mut(first)
            }
        };
        let (len, node) = (datagram.len(), Some((&payer, is_shared)));
        let (outgoing, sent) = peer.map(|p| (&mut p.outgoing, &mut p.usage.sent)).unzip();
        let limits = (&source.group, &mut group.bucket);
        let packet = Packet { node, group: limits, peer: outgoing };
        if let Err(reached) = self.quotas.take(packet, len, now) {
            return group.usage.over_limit[reached as usize].add(len);
        }
        group.usage.forwarded.add(len);
        source.sent += len as u64;
        if let Some(sent) = sent {
            sent.add(len);
        }
        match end {
            End::Node(target, to) => {
                self.outgoing.push_back((to, datagram.to_vec()));
                self.on_used(address, target, now);
            }
            End::Peer { to, route, .. } => {
                let f = Forwarded { route, group: source.group.tag(), inner: *r };
                self.outgoing.extend(f.encode().ok().map(|packet| (to, packet)));
            }
        }
    }

    /// The registration of the sender, and where the receiver is.
    fn ends(&self, from: &Remote, r: &Relayed<'_>) -> Option<(RelayAddress, End)> {
        let sender = self.remotes.get(from)?;
        let (source, _) = self.find(&r.source)?;
        let from = self.registrations.get(&source).filter(|s| s.client == *sender)?;
        let relay = r.destination.relay();
        if relay != self.tag {
            if from.host().is_some() {
                return None;
            }
            self.peers.get(&relay).filter(|p| p.shares(&from.group))?;
            let (first, route) = self.way_to(relay)?;
            let to = self.peers.get(&first)?.remote()?;
            return Some((source, End::Peer { target: relay, first, route, to }));
        }
        let (target, to) = self.find(&r.destination)?;
        let node = self.registrations.get(&target)?;
        let may_reach = from.group == node.group
            && from.client != node.client
            && guests::may_reach((source, from), (target, node));
        may_reach.then_some((source, End::Node(target, to)))
    }

    /// The address of a node of the group that is connected to this relay. Guests do not belong
    /// to it.
    fn registered(&self, group: &Group, node: &NodeId) -> Option<RelayAddress> {
        let address = self.key.relay_address(group.scope(), node);
        let found = self.registrations.get(&address);
        found.filter(|r| r.node == *node).map(|_| address)
    }

    fn on_accepted(&mut self, a: Accepted, now: Time) {
        let Accepted { remote, established, .. } = a;
        let (node, mut session) = (established.peer, established.session);
        let Ok(path) = session.open_path() else { return };
        // The previous session at this address cannot be in use any more.
        self.vacate(&remote, session.local_id(), now);
        while self.unregistered.len() >= MAX_UNREGISTERED {
            let Some((_, oldest)) = self.unregistered.first().copied() else { break };
            self.remove(oldest, Some(close::BUSY), now);
        }
        let id = session.local_id();
        let knows_limits = feature::is_in(&established.params, feature::LIMITS);
        debug!(%node, %remote, "connected");
        let client = Client {
            session,
            path,
            node,
            remote,
            previous: None,
            check: None,
            ways: Vec::new(),
            last_seen: now,
            unregistered: Some(now),
            registered: HashSet::new(),
            messages: Bucket::new(100.0, 200.0, now),
            searches: Bucket::new(20.0, 100.0, now),
            knows_limits,
            upload: None,
            answers: VecDeque::new(),
        };
        self.unregistered.insert((now, id));
        self.remotes.insert(remote, id);
        self.clients.insert(id, client);
    }

    fn on_session_packet(
        &mut self,
        id: u64,
        remote: Remote,
        packet: &[u8],
        now: Time,
        unix: UnixTime,
    ) {
        let Some(c) = self.clients.get_mut(&id) else { return };
        let Ok(received) = c.session.open(packet, now) else {
            if c.session.is_closed(now) {
                self.remove(id, None, now);
            }
            return;
        };
        c.last_seen = now;
        match received.event {
            Event::Data(data) if c.messages.take(1, now) => {
                if let Ok(Some(msg)) = ToRelay::decode(&data) {
                    self.on_message(id, remote, msg, now, unix);
                }
            }
            Event::Closed(_) => return self.remove(id, None, now),
            _ => {}
        }
        self.check_address(id, remote, packet.len(), now);
        self.flush(id, now);
    }

    fn on_message(&mut self, id: u64, remote: Remote, msg: ToRelay, now: Time, unix: UnixTime) {
        match msg {
            ToRelay::Ping { nonce, .. } => {
                let pong = FromRelay::Pong { nonce, observed: observed(&remote) };
                self.send(id, &pong, now);
            }
            ToRelay::Pong { nonce } => self.on_checked(id, remote, nonce, now),
            ToRelay::Attach { way, address, token } => {
                self.on_attach(id, remote, (way, address), token, now);
            }
            ToRelay::Detach { way } => self.detach(id, way),
            ToRelay::Register { request, access } => {
                if !self.repeat_answer(id, request, now) {
                    if let Access::Guest(host) = &access {
                        let answer = self.on_guest(id, request, host, now);
                        return self.answer(id, request, answer, now);
                    }
                    let Some(c) = self.clients.get(&id) else { return };
                    let s = &self.settings;
                    let (is_known, token) = match &access {
                        Access::Listed => (s.nodes.contains_key(&c.node), None),
                        Access::Token(t) => {
                            let token = hash_token(t);
                            (s.tokens.contains_key(&token), Some(token))
                        }
                        Access::Guest(_) => (false, None),
                    };
                    let answer = match is_known || s.public {
                        true => {
                            let limit = s.limit_of(&c.node, &Group::Access, token.as_ref());
                            let proof = (Proof::Settings, s.guests);
                            self.register(id, request, (Group::Access, limit), proof, now)
                        }
                        false => refused(request, Refusal::NotAllowed),
                    };
                    self.answer(id, request, answer, now);
                }
            }
            ToRelay::Lookup { request, from, node } => {
                let source = self.registrations.get(&from).filter(|r| r.client == id);
                // Guests only find their host.
                let host = source.and_then(Registration::host);
                let answer = match source.map(|r| r.group) {
                    Some(_) if host.is_some() => {
                        let is_host = |a: &RelayAddress| {
                            self.registrations.get(a).is_some_and(|r| r.node == node)
                        };
                        Some(FromRelay::Found { request, address: host.filter(is_host) })
                    }
                    Some(group) => match self.registered(&group, &node) {
                        None => self.search(id, request, (group, node), now),
                        address => Some(FromRelay::Found { request, address }),
                    },
                    None => Some(refused(request, Refusal::NotRegistered)),
                };
                if let Some(answer) = answer {
                    self.send(id, &answer, now);
                }
            }
            ToRelay::Host { request, address, on } => {
                if !self.repeat_answer(id, request, now) {
                    let answer = self.on_host(id, request, (address, on), now);
                    self.answer(id, request, answer, now);
                }
            }
            ToRelay::Leave { address } => {
                if self.registrations.get(&address).is_some_and(|r| r.client == id) {
                    self.unregister(address, None, now);
                }
            }
            ToRelay::Upload { request, document, index, count, data } => {
                if self.repeat_answer(id, request, now) {
                    return;
                }
                let Some(c) = self.clients.get_mut(&id) else { return };
                if document == Document::RevocationList && c.registered.is_empty()
                    || document != Document::RevocationList && count > MAX_PERMIT_PARTS
                {
                    let answer = refused(request, Refusal::NotAllowed);
                    return self.answer(id, request, answer, now);
                }
                if c.upload.as_ref().is_none_or(|(r, d, _)| (*r, *d) != (request, document)) {
                    c.upload = Some((request, document, Assembler::new(count)));
                }
                let Some((_, _, assembler)) = &mut c.upload else { return };
                let Ok(Some(signed)) = assembler.add(index, count, data) else { return };
                c.upload = None;
                let answer = match document {
                    Document::Permit => self.on_permit(id, request, &signed, now, unix),
                    Document::RevocationList => self.on_revocation(id, request, signed, now),
                    Document::Credential => match self.on_credential(id, request, signed, now) {
                        Some(answer) => answer,
                        None => return,
                    },
                };
                self.answer(id, request, answer, now);
            }
        }
    }

    fn on_permit(
        &mut self,
        id: u64,
        request: u32,
        signed: &[u8],
        now: Time,
        unix: UnixTime,
    ) -> FromRelay {
        let issuer = claimed_issuer(signed).ok();
        let group = issuer.and_then(|i| self.groups.get(&Group::Issuer(i)).map(|g| (i, g)));
        let (Some((issuer, group)), Some(c)) = (group, self.clients.get(&id)) else {
            return refused(request, Refusal::NotAllowed);
        };
        match Permit::verify(signed, &issuer, &c.node, group.revoked.as_ref(), unix) {
            Ok(p) => {
                let proof = (Proof::Permit(p.serial, p.expires()), p.may_host);
                let group = Group::Issuer(issuer);
                let limit = self.settings.limit_of(&c.node, &group, None);
                self.register(id, request, (group, limit), proof, now)
            }
            Err(e) => {
                debug!(node = %c.node, %issuer, error = %e, "permit refused");
                let reason = match e {
                    Error::Certificate(Invalid::Expired | Invalid::NotYetValid) => {
                        Refusal::NotValidNow
                    }
                    Error::Certificate(Invalid::Revoked) => Refusal::Revoked,
                    _ => Refusal::NotAllowed,
                };
                refused(request, reason)
            }
        }
    }

    fn on_revocation(&mut self, id: u64, request: u32, signed: Vec<u8>, now: Time) -> FromRelay {
        // Nodes of the group may pass lists on; others have no reason to.
        let issuer = claimed_issuer(&signed).ok().filter(|i| self.is_admitted(id, i));
        let list = issuer.and_then(|i| Some((i, RevocationList::verify(&signed, &i).ok()?)));
        let Some((issuer, list)) = list else {
            return refused(request, Refusal::NotAllowed);
        };
        self.apply_list(issuer, list, signed, now);
        FromRelay::Accepted { request }
    }

    /// Whether a node has shown a permit from this issuer.
    fn is_admitted(&self, id: u64, issuer: &IssuerId) -> bool {
        let mut ours = self.clients.get(&id).into_iter().flat_map(|c| &c.registered);
        ours.any(|a| {
            self.registrations.get(a).is_some_and(|r| {
                r.group == Group::Issuer(*issuer) && matches!(r.proof, Proof::Permit(..))
            })
        })
    }

    /// Removes nodes that are on a list, unless there is a newer one already.
    fn apply_list(&mut self, issuer: IssuerId, list: RevocationList, signed: Vec<u8>, now: Time) {
        let group = Group::Issuer(issuer);
        let sequence = list.sequence;
        let Some(group_state) = self.groups.get_mut(&group) else { return };
        if group_state.revoked.as_ref().is_some_and(|old| old.sequence >= sequence) {
            return;
        }
        info!(%issuer, sequence = list.sequence, nodes = list.revoked.len(), "revocation list");
        let affected: Vec<_> = group_state
            .members
            .iter()
            .filter(|a| {
                self.registrations.get(a).is_some_and(
                    |r| matches!(r.proof, Proof::Permit(serial, _) if list.covers(&r.node, serial)),
                )
            })
            .copied()
            .collect();
        (group_state.revoked, group_state.signed) = (Some(list), signed.clone());
        self.lists.push(NewRevocationList { issuer, signed });
        for address in affected {
            self.unregister(address, Some(Refusal::Revoked), now);
        }
        self.tell_peers(&group, sequence, now);
    }

    fn register(
        &mut self,
        id: u64,
        request: u32,
        (group, limit): (Group, Limit),
        (proof, may_host): (Proof, bool),
        now: Time,
    ) -> FromRelay {
        let busy = refused(request, Refusal::Busy);
        let Some(c) = self.clients.get(&id) else { return busy };
        let node = c.node;
        let host = match proof {
            Proof::Guest { host } => self.registrations.get(&host).map(|h| h.node),
            _ => None,
        };
        let address = match &host {
            Some(host) => self.key.relay_address(&guests::scope(&group, host), &node),
            None => self.key.relay_address(group.scope(), &node),
        };
        let previous = self.registrations.get(&address).map(|r| (r.client, r.node));
        match previous {
            // Two nodes with the same address, which will not happen in practice.
            Some((_, other)) if other != node => return busy,
            Some((client, _)) if client == id => {}
            _ => {
                // Guests have limits of their own.
                let room = self.groups.get(&group).is_some_and(|g| {
                    previous.is_some() || host.is_some() || g.members.len() < g.limits.nodes
                });
                let registered = self.clients.len() - self.unregistered.len();
                let known = !c.registered.is_empty() || previous.is_some();
                if !room
                    || c.registered.len() >= MAX_REGISTRATIONS_PER_NODE
                    || !known && registered >= self.settings.sessions
                {
                    info!(%node, %group, "refused, limit reached");
                    return busy;
                }
                if let Some((old, _)) = previous {
                    // The node reconnected. Its old session has no further use.
                    self.remove(old, Some(close::REPLACED), now);
                }
                match &host {
                    Some(host) => info!(%node, %host, "registered as a guest"),
                    None => info!(%node, %group, "registered"),
                }
            }
        }
        let Some(c) = self.clients.get_mut(&id) else { return busy };
        c.registered.insert(address);
        if let Some(since) = c.unregistered.take() {
            self.unregistered.remove(&(since, id));
        }
        let observed = observed(&c.remote);
        let shown = c.knows_limits.then_some(limit);
        if host.is_none() {
            self.quotas.set(node, group, limit, now);
        }
        let sent = self.registrations.get(&address).map_or(0, |r| r.sent);
        let new = Registration { client: id, node, group, proof, may_host, limit, sent };
        self.registrations.insert(address, new);
        if !may_host {
            self.stop_hosting(address, now);
        }
        let mut revocations = 0;
        if let Some(g) = self.groups.get_mut(&group) {
            if host.is_none() {
                g.members.insert(address);
            }
            revocations = g.revoked.as_ref().map_or(0, |r| r.sequence);
        }
        FromRelay::Registered { request, address, observed, revocations, limit: shown }
    }

    /// Ends one registration, telling the node why if there is a reason.
    fn unregister(&mut self, address: RelayAddress, reason: Option<Refusal>, now: Time) {
        let Some(client) = self.registrations.get(&address).map(|r| r.client) else { return };
        self.detach_address(client, address);
        let Some(r) = self.registrations.remove(&address) else { return };
        info!(node = %r.node, group = %r.group, ?reason, "unregistered");
        if let Some(stay) = r.stay() {
            self.callback.on_leave(r.node, stay);
        }
        if let Some(g) = self.groups.get_mut(&r.group) {
            g.members.remove(&address);
        }
        self.on_unregistered(address, &r, now);
        let Some(c) = self.clients.get_mut(&r.client) else { return };
        c.registered.remove(&address);
        // Repeating an old request must not look like a registration.
        c.answers.retain(
            |(_, a)| !matches!(a, FromRelay::Registered { address: a, .. } if *a == address),
        );
        if c.registered.is_empty() && c.unregistered.is_none() {
            c.unregistered = Some(now);
            self.unregistered.insert((now, r.client));
        }
        if let Some(reason) = reason {
            self.send(r.client, &FromRelay::Removed { address, reason }, now);
        }
    }

    /// Ends a session, telling the node why if there is a code.
    fn remove(&mut self, id: u64, code: Option<u16>, now: Time) {
        if let Some(code) = code {
            if let Some(c) = self.clients.get_mut(&id) {
                c.session.close(code);
            }
            self.flush(id, now);
        }
        let Some(c) = self.clients.get(&id) else { return };
        debug!(node = %c.node, code, "disconnected");
        for address in c.registered.iter().copied().collect::<Vec<_>>() {
            self.unregister(address, None, now);
        }
        let Some(c) = self.clients.remove(&id) else { return };
        if let Some(since) = c.unregistered {
            self.unregistered.remove(&(since, id));
        }
        for remote in [Some(c.remote), c.previous].into_iter().flatten() {
            if self.remotes.get(&remote) == Some(&id) {
                self.remotes.remove(&remote);
            }
        }
    }

    // Network addresses

    /// A valid packet came from `remote`. If that is new, ask there. Someone who
    /// merely copied the packet and sent it from elsewhere cannot answer.
    ///
    /// The question is as large as that packet. So the node knows which size gets through
    /// in both directions, and nobody gets more than was sent.
    fn check_address(&mut self, id: u64, remote: Remote, size: usize, now: Time) {
        let Some(c) = self.clients.get_mut(&id) else { return };
        let recent = c.check.as_ref().is_some_and(|k| now < k.started + CHECK_INTERVAL);
        if c.remote == remote || recent {
            return;
        }
        let mut nonce = [0; 8];
        if fill(&mut nonce).is_err() {
            return;
        }
        let nonce = u64::from_be_bytes(nonce);
        c.check = Some(Check { remote, nonce, started: now });
        let ping = FromRelay::Ping { nonce, padding: padding_for(size) }.encode();
        if let Ok(p) = c.session.seal(c.path, &ping, now) {
            self.outgoing.push_back((remote, p));
        }
    }

    fn on_checked(&mut self, id: u64, remote: Remote, nonce: u64, now: Time) {
        let Some(c) = self.clients.get_mut(&id) else { return };
        if c.check.take_if(|k| k.remote == remote && k.nonce == nonce).is_none() {
            return;
        }
        let old = std::mem::replace(&mut c.remote, remote);
        debug!(node = %c.node, from = %old, to = %remote, "address changed");
        // Nobody else can have the same connection, unlike an address.
        let (gone, previous) = match old {
            Remote::Stream { .. } => (c.previous, Some(old)),
            _ => (Some(old), c.previous),
        };
        c.previous = previous.filter(|r| *r != remote);
        if let Some(gone) = gone {
            self.release(id, &gone);
        }
        self.vacate(&remote, id, now);
        self.remotes.insert(remote, id);
    }

    /// A stream connection ended.
    pub fn on_disconnect(&mut self, remote: &Remote, now: Time) {
        self.on_peer_disconnect(remote, now);
        let Some(id) = self.remotes.get(remote).copied() else { return };
        match self.clients.get_mut(&id).filter(|c| c.previous == Some(*remote)) {
            Some(c) => {
                c.previous = None;
                self.remotes.remove(remote);
            }
            None => self.remove(id, None, now),
        }
    }

    // Output

    fn send(&mut self, id: u64, msg: &FromRelay, now: Time) {
        if let Some(to) = self.clients.get(&id).map(|c| c.remote) {
            self.send_to(id, to, msg, now);
        }
    }

    fn send_to(&mut self, id: u64, to: Remote, msg: &FromRelay, now: Time) {
        let Some(c) = self.clients.get_mut(&id) else { return };
        if let Ok(p) = c.session.seal(c.path, &msg.encode(), now) {
            self.outgoing.push_back((to, p));
        }
    }

    /// Answers a request, and remembers the answer in case it gets lost.
    fn answer(&mut self, id: u64, request: u32, msg: FromRelay, now: Time) {
        self.send(id, &msg, now);
        let Some(c) = self.clients.get_mut(&id) else { return };
        c.answers.push_back((request, msg));
        if c.answers.len() > MAX_ANSWERS {
            c.answers.pop_front();
        }
    }

    fn repeat_answer(&mut self, id: u64, request: u32, now: Time) -> bool {
        let Some(c) = self.clients.get(&id) else { return false };
        let known = c.answers.iter().find(|(r, _)| *r == request).map(|(_, a)| a.clone());
        if let Some(a) = &known {
            self.send(id, a, now);
        }
        known.is_some()
    }

    /// Sends what the session itself wants to send.
    fn flush(&mut self, id: u64, now: Time) {
        let Some(c) = self.clients.get_mut(&id) else { return };
        while let Ok(Some(p)) = c.session.poll(c.path, now) {
            self.outgoing.push_back((c.remote, p));
        }
    }

    /// Next datagram or frame to send. Call until it returns `None`, after every
    /// [`receive`](Self::receive) and at [`next_wakeup`](Self::next_wakeup).
    pub fn poll(&mut self, now: Time, unix: UnixTime) -> Option<(Remote, Vec<u8>)> {
        if now >= self.next_sweep {
            self.next_sweep = now + SWEEP_INTERVAL;
            self.sweep(now, unix);
        }
        self.on_peer_timers(now);
        self.on_search_timers(now);
        self.outgoing.pop_front().or_else(|| self.listener.poll(now))
    }

    pub fn next_wakeup(&self) -> Time {
        let others = [self.listener.next_wakeup(), self.searches.due, Some(self.peers_due)];
        others.into_iter().flatten().fold(self.next_sweep, Time::min)
    }

    fn sweep(&mut self, now: Time, unix: UnixTime) {
        let expired = self.registrations.iter().filter(|(_, r)| match r.proof {
            Proof::Permit(_, end) => unix >= end,
            _ => false,
        });
        for address in expired.map(|(a, _)| *a).collect::<Vec<_>>() {
            self.unregister(address, Some(Refusal::NotValidNow), now);
        }
        let idle = self.clients.iter().filter(|(_, c)| {
            now >= c.last_seen + IDLE_TIMEOUT
                || c.unregistered.is_some_and(|since| now >= since + REGISTER_TIMEOUT)
                || c.session.is_closed(now)
        });
        for id in idle.map(|(id, _)| *id).collect::<Vec<_>>() {
            self.remove(id, Some(close::IDLE), now);
        }
        for id in self.clients.keys().copied().collect::<Vec<_>>() {
            self.detach_silent(id, now);
        }
        self.sweep_searches(now);
        self.sweep_callback(now, unix);
        let registered: HashSet<_> = self.registrations.values().map(|r| r.node).collect();
        self.quotas.sweep(|node| registered.contains(node), now);
    }

    /// Ends all sessions. The nodes can connect elsewhere at once.
    pub fn shut_down(&mut self, now: Time) {
        for id in self.clients.keys().copied().collect::<Vec<_>>() {
            self.remove(id, Some(close::SHUTTING_DOWN), now);
        }
        self.leave_peers(now);
    }
}

/// Where a packet goes next.
enum End {
    /// A node of this relay.
    Node(RelayAddress, Remote),
    /// Another relay.
    Peer {
        target: RelayTag,
        /// The first one on the way, which may be the target, and its address.
        first: RelayTag,
        to: Remote,
        /// Those between the two.
        route: Vec<RelayTag>,
    },
}

fn refused(request: u32, reason: Refusal) -> FromRelay {
    FromRelay::Refused { request, reason }
}

fn observed(remote: &Remote) -> Candidate {
    let transport = match remote {
        Remote::Stream { .. } => Transport::Tcp,
        _ => Transport::Udp,
    };
    let addr = remote.addr().unwrap_or((Ipv4Addr::UNSPECIFIED, 0).into());
    Candidate { transport, addr }
}

//! The networks that this node belongs to, and what it exchanges about them with others.
//!
//! Each member has the signed list of all members, the roster, and shows its certificate to
//! those that it is connected with. Whoever has something newer passes it on, so that the
//! program that manages the network need not be there. See [`control`] for the way to that one.

mod control;
mod network;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use plymesh::proto::Error;
use plymesh::proto::issuer::Invalid;
use plymesh::{
    Access, Endpoint, NodeAddr, NodeId, RecvStream, RelayAddr, RelayState, Route, SendStream,
};
use plymesh_client_commands::message::wrong;
use plymesh_client_commands::status::RelayStatus;
use plymesh_client_commands::{Code, Message};
use plymesh_network::messages as msg;
use plymesh_network::{Entry, Member, NetworkId, Roster, Subnet, is_name, range};
use plymesh_system::files::error;
use tokio::sync::watch;
use tokio::time::{Instant, sleep};
use tracing::{debug, info, warn};

pub use self::control::Ask;
use self::control::Contact;
use self::network::Network;
use crate::config::ConfiguredRelay;
use crate::lock;
use crate::peers::{Door, Incoming, Link, Peers, Wanted};
use crate::state::State;
use crate::tunnel::{self, Plan, RouteState, Switch};
use crate::wire::{Answer, Header, read_answer, write_answer};

/// Streams for this are about networks. They are for the client itself.
pub const MEMBERS: &str = "plymesh/members";
const DIRECTORY: &str = "networks";
/// How often to look for certificates that have expired.
const CHECK: Duration = Duration::from_secs(60);
/// How soon others learn that this computer has other addresses. Without a relay, they need them
/// to find it when it starts again.
const CHECK_ADDRESSES: Duration = Duration::from_secs(3);
/// How often to ask a node again that has said that it does not belong to a network. It may
/// have just joined.
const MAX_REFUSALS: u8 = 3;
/// For telling others about a pause, before this node leaves the relays.
const GOODBYE: Duration = Duration::from_secs(1);

/// What the node at the other end of a connection has shown for a network.
#[derive(Default, Clone)]
pub struct Seen {
    member: Option<Member>,
    has: Option<[u64; 2]>,
    refusals: u8,
}

/// What it was told.
struct Told {
    send: SendStream,
    refusals: u8,
    certificate: Option<u64>,
    lists: msg::Updates,
    addresses: Vec<SocketAddr>,
}

/// What a relay knows.
#[derive(Clone, PartialEq, Eq)]
struct RelayUse {
    addr: RelayAddr,
    access: Vec<Access>,
    revocations: Vec<Vec<u8>>,
}

/// For showing them.
pub struct Overview {
    pub name: String,
    pub id: NetworkId,
    pub range: Subnet,
    /// How this node reaches the program that manages the network, or why it does not.
    pub control: Result<(Route, Duration), Message>,
    pub is_removed: bool,
    pub is_paused: bool,
    pub denies_incoming: bool,
    /// When the certificate of this node ends.
    pub not_after: u64,
    pub members: Vec<Entry>,
    /// If there should be one.
    pub interface: Option<tunnel::State>,
    /// Ports that others can connect to, if these are not all.
    pub open: Option<Vec<String>>,
    pub routes: Vec<SubnetRoute>,
}

/// A subnet behind a member.
pub struct SubnetRoute {
    pub subnet: Subnet,
    pub node: NodeId,
    /// By whoever manages the network.
    pub is_approved: bool,
    /// This computer wants to use it.
    pub is_used: bool,
    pub state: Option<RouteState>,
}

pub struct Networks {
    directory: PathBuf,
    own: NodeId,
    endpoint: Endpoint,
    peers: Arc<Peers>,
    state: Arc<State>,
    configured: Vec<ConfiguredRelay>,
    /// See [`Config`](crate::config::Config).
    many: usize,
    /// By name.
    all: Mutex<Vec<Network>>,
    applied: Mutex<BTreeMap<NodeId, RelayUse>>,
    contacts: Mutex<HashMap<NetworkId, Contact>>,
    /// Whenever others may have to hear about something.
    changed: watch::Sender<()>,
    /// For the virtual interfaces.
    plans: watch::Sender<Vec<Plan>>,
    switch: Arc<Switch>,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn refused(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, text)
}

fn plans(all: &[Network]) -> Vec<Plan> {
    let plan = |n: &Network| {
        let own = n.roster.get(&n.own())?.addresses.clone();
        let others = n.others().map(|m| (m.node, m.addresses.clone())).collect();
        let names = n.roster.members.iter().map(|m| (m.name.clone(), m.addresses.clone()));
        let (name, range) = (n.name().to_owned(), n.roster.range);
        let (names, offered) = (names.collect(), n.passed_on());
        // Somebody may have ended this since the user has decided it.
        let used = n.used().filter(|(s, node)| n.subnets_of(node).contains(s)).collect();
        let denies_incoming = n.denies_incoming();
        Some(Plan { id: n.id, name, range, own, others, names, used, offered, denies_incoming })
    };
    all.iter().filter(|n| n.is_active()).filter_map(plan).collect()
}

impl Networks {
    pub fn load(
        endpoint: Endpoint,
        peers: Arc<Peers>,
        state: Arc<State>,
        configured: Vec<ConfiguredRelay>,
        many: usize,
        switch: Arc<Switch>,
    ) -> io::Result<Self> {
        let (directory, own) = (state.directory().join(DIRECTORY), endpoint.node_id());
        let mut all = Vec::new();
        match std::fs::read_dir(&directory) {
            Ok(entries) => {
                for entry in entries {
                    let path = entry?.path();
                    match Network::load(&path, own) {
                        Ok(network) => all.push(network),
                        // It was not created completely, and nobody has used it.
                        Err(e) if !path.join(network::NETWORK_FILE).exists() => {
                            debug!(path = %path.display(), error = %e, "ignoring a directory");
                        }
                        Err(e) => {
                            return Err(error(&path, &e));
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        all.sort_by(|a, b| a.name().cmp(b.name()));
        for name in switch.configured() {
            if !all.iter().any(|n| n.name() == name) {
                // It may only be a wrong name, and then something is not protected.
                warn!(network = name, "there are settings for a network that does not exist");
            }
        }
        // The endpoint has started with these.
        let in_use = configured.iter().map(|c| {
            let (addr, access) = (c.addr.clone(), c.access.clone());
            (addr.node, RelayUse { addr, access, revocations: Vec::new() })
        });
        let applied = Mutex::new(in_use.collect());
        let (all, changed) = (Mutex::new(all), watch::Sender::new(()));
        let this = Self {
            directory,
            own,
            endpoint,
            peers,
            state,
            configured,
            many,
            all,
            applied,
            contacts: Mutex::default(),
            changed,
            plans: watch::Sender::default(),
            switch,
        };
        this.refresh();
        Ok(this)
    }

    // Following from what is known

    /// To be called after every change of a network.
    pub fn refresh(&self) {
        // One after the other.
        let mut applied = lock(&self.applied);
        let (wanted, relays, plans, is_open, resting) = {
            let all = lock(&self.all);
            let is_open = all.iter().any(Network::is_active);
            let resting = all.iter().filter(|n| n.is_paused() && !n.is_removed());
            let resting = resting.flat_map(|n| n.roster.members.iter().map(|m| m.node));
            let resting: HashSet<_> = resting.collect();
            (self.wanted(&all), self.relays(&all), plans(&all), is_open, resting)
        };
        self.peers.open(Door::Members, is_open);
        // Others of a network that is paused keep their permissions.
        let gone = self.peers.set_members(wanted).into_iter().filter(|n| !resting.contains(n));
        for node in gone {
            if let Err(error) = self.state.forget(&node) {
                warn!(%node, %error, "cannot save that the node has no permissions any more");
            }
        }
        for old in applied.keys().filter(|n| !relays.contains_key(n)) {
            self.endpoint.remove_relay(old);
        }
        for (node, new) in &relays {
            let old = applied.get(node);
            let mut result = Ok(());
            if old.is_none_or(|o| (&o.addr, &o.access) != (&new.addr, &new.access)) {
                result = self.endpoint.set_relay(new.addr.clone(), new.access.clone());
            }
            if result.is_ok() && old.map_or(&[][..], |o| &o.revocations) != new.revocations {
                result = self.endpoint.set_revocations(node, new.revocations.clone());
            }
            if let Err(error) = result {
                warn!(relay = %new.addr, %error, "cannot use a relay");
            }
        }
        *applied = relays;
        self.plans.send_if_modified(|old| {
            let is_new = *old != plans;
            *old = plans;
            is_new
        });
        self.changed.send_replace(());
    }

    /// What the virtual interfaces should be like.
    pub fn plans(&self) -> watch::Receiver<Vec<Plan>> {
        self.plans.subscribe()
    }

    fn wanted(&self, all: &[Network]) -> HashMap<NodeId, Wanted> {
        let mut wanted: HashMap<NodeId, Wanted> = HashMap::new();
        for network in all {
            let relays: Vec<_> = network.relays().collect();
            let is_large = network.others().count() >= self.many;
            for member in network.others() {
                let node = member.node;
                // It has the name of the first network.
                let new = || Wanted {
                    name: format!("{}.{}", member.name, network.name()),
                    address: NodeAddr::new(node),
                    on_demand: true,
                };
                let wanted = wanted.entry(node).or_insert_with(new);
                wanted.on_demand &= is_large;
                let address = &mut wanted.address;
                address.relays.extend(relays.iter().cloned());
                address.direct.extend(network.addresses(&node));
            }
        }
        wanted
    }

    /// All relays that this node uses, and why it may.
    fn relays(&self, all: &[Network]) -> BTreeMap<NodeId, RelayUse> {
        let mut relays: BTreeMap<NodeId, RelayUse> = BTreeMap::new();
        let mut put = |addr: RelayAddr, access: &[Access], revocations: Option<&[u8]>| {
            let empty = || RelayUse { addr: addr.clone(), access: vec![], revocations: vec![] };
            let relay = relays.entry(addr.node).or_insert_with(empty);
            for access in access {
                if !relay.access.contains(access) {
                    relay.access.push(access.clone());
                }
            }
            if let Some(list) = revocations
                && !relay.revocations.iter().any(|l| l == list)
            {
                relay.revocations.push(list.to_vec());
            }
        };
        for c in &self.configured {
            put(c.addr.clone(), &c.access, None);
        }
        for network in all.iter().filter(|n| n.is_active() || n.is_leaving) {
            for (addr, access) in network.accesses() {
                let has_permit = matches!(access, Access::Permit(_));
                let revocations = network.revocation_list().filter(|_| has_permit);
                put(addr, &[access], revocations);
            }
        }
        relays
    }

    /// Looks for what time has changed.
    pub async fn keep_current(&self) {
        loop {
            self.refresh();
            let next = Instant::now() + CHECK;
            let mut addresses = self.peers.address().direct;
            while Instant::now() < next {
                sleep(CHECK_ADDRESSES).await;
                let current = self.peers.address().direct;
                if current != addresses {
                    addresses = current;
                    self.changed.send_replace(());
                }
            }
        }
    }

    /// Finds a member by its ID or name, with or without that of the network.
    pub fn find(&self, text: &str) -> Option<NodeId> {
        let id = text.parse().ok();
        let mut found = Vec::new();
        for network in &*lock(&self.all) {
            for member in network.others() {
                if id == Some(member.node)
                    || text.strip_suffix(network.name()).and_then(|t| t.strip_suffix('.'))
                        == Some(&member.name)
                {
                    return Some(member.node);
                }
                if member.name == text && !found.contains(&member.node) {
                    found.push(member.node);
                }
            }
        }
        // Otherwise it is not clear which one.
        if let [node] = found[..] { Some(node) } else { None }
    }

    /// From the configuration and those of the networks.
    pub fn relay_states(&self) -> Vec<RelayStatus> {
        let show = |(addr, state): (RelayAddr, RelayState)| RelayStatus {
            address: addr.hosts.join(","),
            error: match state {
                RelayState::Connected => None,
                RelayState::Refused(reason) => {
                    Some(Message::new(Code::Other, &[], reason.to_string()))
                }
                _ => Some(Message::new(Code::NoAnswer, &[], "it does not answer")),
            },
        };
        self.endpoint.relays().into_iter().map(show).collect()
    }

    /// The networks that the configuration mentions.
    pub fn configured(&self) -> Vec<String> {
        self.switch.configured()
    }

    pub fn has_relays(&self) -> bool {
        lock(&self.all).iter().any(|n| n.is_active() && n.relays().next().is_some())
    }

    fn routes(&self, n: &Network) -> Vec<SubnetRoute> {
        let used: Vec<_> = n.used().collect();
        let approved = n.roster.members.iter();
        let mut all: Vec<(Subnet, NodeId)> =
            approved.flat_map(|m| m.subnets.iter().map(|s| (*s, m.node))).collect();
        let own = n.offered().into_iter().map(|s| (s, n.own()));
        for route in own.chain(used.iter().copied()) {
            if !all.contains(&route) {
                all.push(route);
            }
        }
        all.sort_unstable();
        let show = |(subnet, node): (Subnet, NodeId)| SubnetRoute {
            subnet,
            node,
            is_approved: n.subnets_of(&node).contains(&subnet),
            is_used: used.contains(&(subnet, node)),
            state: match used.contains(&(subnet, node)) {
                _ if !n.is_active() => None,
                true if !self.switch.has_interfaces => {
                    let text = "this computer has no virtual interface";
                    Some(RouteState::Fails(Message::new(Code::NeedsInterface, &[], text)))
                }
                true => self.switch.route(&n.id, &subnet),
                false => None,
            },
        };
        all.into_iter().map(show).collect()
    }

    pub fn overview(&self) -> Vec<Overview> {
        let show = |n: &Network| Overview {
            name: n.name().to_owned(),
            id: n.id,
            range: n.roster.range,
            control: self.contact(&n.id),
            is_removed: n.is_removed(),
            is_paused: n.is_paused(),
            denies_incoming: n.denies_incoming(),
            not_after: n.member.not_after,
            members: n.roster.members.clone(),
            // The interface may still be about to go.
            interface: self.switch.state(&n.id).filter(|_| n.is_active()),
            open: self.switch.open(&n.id).filter(|_| n.is_active()),
            routes: self.routes(n),
        };
        lock(&self.all).iter().map(show).collect()
    }

    // Talking to other members

    /// For each connection, until it ends.
    pub async fn attend(self: Arc<Self>, link: Link) {
        tokio::select! {
            _ = link.connection.closed() => {}
            // Independent of whether the other side reads.
            () = self.judge(&link) => {}
            () = self.inform(&link) => {}
        }
    }

    /// Whether the other side is a member of a network that this node is in, too.
    async fn judge(&self, link: &Link) {
        let (mut changes, mut news) = (self.changed.subscribe(), link.news.subscribe());
        loop {
            changes.borrow_and_update();
            news.borrow_and_update();
            let networks: HashSet<_> = {
                let (all, seen, now) = (lock(&self.all), lock(&link.seen), now());
                let is_in =
                    |n: &&Network| seen.get(&n.id)?.member.as_ref().map(|m| n.accepts(m, now));
                all.iter().filter(|n| is_in(n) == Some(true)).map(|n| n.id).collect()
            };
            let is_member = !networks.is_empty();
            link.set_networks(networks);
            if is_member && !link.is_trusted() {
                link.trust();
            } else if !is_member && link.is_trusted() && !link.is_manual && !link.is_guest() {
                info!(node = %link.connection.peer(), "not a member or a guest any more");
                link.connection.close(0);
                return;
            }
            tokio::select! {
                _ = changes.changed() => {}
                _ = news.changed() => {}
            }
        }
    }

    /// Tells the other side what it does not know.
    async fn inform(self: &Arc<Self>, link: &Link) {
        let (mut changes, mut news) = (self.changed.subscribe(), link.news.subscribe());
        let mut told = HashMap::new();
        loop {
            changes.borrow_and_update();
            news.borrow_and_update();
            for id in self.common(link) {
                if let Err(error) = self.tell(link, id, &mut told).await {
                    debug!(node = %link.connection.peer(), %error, "cannot talk about a network");
                    told.remove(&id);
                    link.see(id, |s| s.refusals = s.refusals.saturating_add(1));
                }
            }
            tokio::select! {
                _ = changes.changed() => {}
                _ = news.changed() => {}
            }
        }
    }

    /// Networks to talk about: the other side is on the list of members, or has shown that it is
    /// one.
    fn common(&self, link: &Link) -> Vec<NetworkId> {
        let (all, seen, peer) = (lock(&self.all), lock(&link.seen), link.connection.peer());
        let is_common = |n: &&Network| {
            let seen = seen.get(&n.id);
            let has_shown = seen.is_some_and(|s| s.member.is_some());
            let refusals = seen.map_or(0, |s| s.refusals);
            let is_silent = refusals >= if has_shown { MAX_REFUSALS } else { 1 };
            n.is_active() && !is_silent && (has_shown || n.roster.get(&peer).is_some())
        };
        all.iter().filter(is_common).map(|n| n.id).collect()
    }

    async fn tell(
        self: &Arc<Self>,
        link: &Link,
        id: NetworkId,
        told: &mut HashMap<NetworkId, Told>,
    ) -> io::Result<()> {
        let refusals = lock(&link.seen).get(&id).map_or(0, |s| s.refusals);
        if told.get(&id).is_none_or(|t| t.refusals != refusals) {
            let (mut send, recv) = link.connection.open_bi().await.map_err(io::Error::other)?;
            let header = Header { app: MEMBERS.into(), name: id.to_string(), channel: None };
            header.write(&mut send).await?;
            tokio::spawn(self.clone().hear_back(link.clone(), id, recv));
            let new = Told {
                send,
                refusals,
                certificate: None,
                lists: msg::Updates::default(),
                addresses: Vec::new(),
            };
            told.insert(id, new);
        }
        let told = told.get_mut(&id).expect("it was added above");
        for (kind, body) in self.news(link, id, told) {
            msg::write(&mut told.send, kind, &body).await?;
        }
        Ok(())
    }

    /// Everything that is new for the other side.
    fn news(&self, link: &Link, id: NetworkId, told: &mut Told) -> Vec<(u8, Vec<u8>)> {
        let Seen { member, has, .. } = lock(&link.seen).get(&id).cloned().unwrap_or_default();
        let own = self.addresses();
        let (all, now, mut out) = (lock(&self.all), now(), Vec::new());
        let Some(network) = all.iter().find(|n| n.id == id) else { return out };
        if told.certificate != Some(network.member.serial) {
            told.certificate = Some(network.member.serial);
            out.push((msg::CERTIFICATE, network.papers.certificate.clone()));
        }
        out.extend(told.lists.next(network.sequences(), has, network.signed()));
        let Some(member) = member else { return out };
        // This is not for everybody.
        if network.accepts(&member, now) && told.addresses != own {
            out.push((msg::ADDRESSES, msg::put_addresses(&self.own, &own)));
            told.addresses = own;
        }
        out
    }

    /// Where others can reach this node without a relay.
    fn addresses(&self) -> Vec<SocketAddr> {
        self.peers.address().direct.into_iter().take(msg::MAX_ADDRESSES).collect()
    }

    /// The other side may answer on the same stream.
    async fn hear_back(self: Arc<Self>, link: Link, id: NetworkId, mut recv: RecvStream) {
        match read_answer(&mut recv).await {
            Ok(Ok(_)) => {
                let _ = self.listen(&link, id, &mut recv).await;
            }
            Ok(Err(_)) => link.see(id, |s| s.refusals = s.refusals.saturating_add(1)),
            Err(_) => {}
        }
    }

    /// Takes a stream that another node has opened for this.
    pub async fn serve(self: Arc<Self>, incoming: Incoming) {
        let Incoming { header, link, mut send, mut recv } = incoming;
        let answer = |is_ok: bool| -> Answer {
            if is_ok { Ok(None) } else { Err(plymesh_local::Code::Denied) }
        };
        let id = header.name.parse().ok();
        let is_in = |n: &Network| Some(n.id) == id && n.is_active();
        let id = id.filter(|_| lock(&self.all).iter().any(is_in));
        let result = match (write_answer(&mut send, answer(id.is_some())).await, id) {
            (Ok(()), Some(id)) => match self.listen(&link, id, &mut recv).await {
                Err(e) if is_revoked(&e) => self.explain(id, &mut send).await,
                other => other,
            },
            (other, _) => other,
        };
        if let Err(error) = result {
            debug!(node = %link.connection.peer(), %error, "a stream about a network has failed");
        }
        let _ = send.finish();
    }

    /// Shows a former member that it is none any more.
    async fn explain(&self, id: NetworkId, send: &mut SendStream) -> io::Result<()> {
        let list = {
            let all = lock(&self.all);
            all.iter().find(|n| n.id == id).map(|n| n.signed_revocations.clone())
        };
        msg::write(send, msg::REVOCATIONS, &list.unwrap_or_default()).await
    }

    async fn listen(&self, link: &Link, id: NetworkId, recv: &mut RecvStream) -> io::Result<()> {
        loop {
            let peer = link.connection.peer();
            let is_trusted = {
                let has_shown = lock(&link.seen).get(&id).is_some_and(|s| s.member.is_some());
                let is_in = |n: &Network| n.id == id && n.roster.get(&peer).is_some();
                has_shown || lock(&self.all).iter().any(is_in)
            };
            let Some((kind, body)) = msg::read(recv, is_trusted).await? else {
                return Ok(());
            };
            self.on_message(link, id, kind, &body)?;
        }
    }

    fn on_message(&self, link: &Link, id: NetworkId, kind: u8, body: &[u8]) -> io::Result<()> {
        let (peer, now) = (link.connection.peer(), now());
        let mut all = lock(&self.all);
        let network = find(&mut all, id)?;
        if kind == msg::CERTIFICATE {
            let member = network.check(&peer, body, now).map_err(io::Error::other)?;
            drop(all);
            link.see(id, |s| s.member = Some(member));
            return Ok(());
        }
        let is_new = match kind {
            // The signature is enough for this one.
            msg::REVOCATIONS => network.on_revocations(body)?,
            _ if lock(&link.seen).get(&id).is_none_or(|s| s.member.is_none()) => {
                return Err(refused("the certificate has to be the first"));
            }
            msg::HAVE => {
                let has = msg::get_sequences(body).map_err(io::Error::other)?;
                drop(all);
                link.see(id, |s| s.has = Some(has));
                return Ok(());
            }
            msg::ROSTER => network.on_roster(body)?,
            msg::ADDRESSES => {
                let (node, addresses) = msg::get_addresses(body).map_err(io::Error::other)?;
                node == peer && network.set_addresses(&node, &addresses)?
            }
            // Of a later version.
            _ => false,
        };
        drop(all);
        if is_new {
            self.refresh();
        }
        Ok(())
    }

    // Commands

    /// The network with this name, or the only one.
    fn choose<'a>(all: &'a mut [Network], name: Option<&str>) -> io::Result<&'a mut Network> {
        match (name, all.len()) {
            (Some(name), _) => all
                .iter_mut()
                .find(|n| n.name() == name || n.id.to_string() == name)
                .ok_or_else(|| {
                    let text = format!("there is no network {name:?}");
                    wrong(Code::UnknownNetwork, &[("network", name)], text)
                }),
            (None, 0) => Err(wrong(Code::InNoNetwork, &[], "this computer is in no network")),
            (None, 1) => Ok(&mut all[0]),
            (None, _) => {
                let text = "this computer is in several networks, say which one";
                Err(wrong(Code::SeveralNetworks, &[], text))
            }
        }
    }

    fn insert(all: &mut Vec<Network>, new: Network) {
        all.retain(|n| n.id != new.id);
        all.push(new);
        all.sort_by(|a, b| a.name().cmp(b.name()));
    }

    /// Names of members end with that of the network, so the user may want another one.
    fn check_name(&self, name: Option<&str>) -> io::Result<()> {
        let Some(name) = name else { return Ok(()) };
        if !is_name(name) {
            let text = format!(
                "{name:?} is not a name, it can have up to 63 lowercase letters, digits and \"-\""
            );
            return Err(wrong(Code::BadName, &[("name", name)], text));
        }
        if lock(&self.all).iter().any(|n| n.name() == name) {
            let text = format!("there is a network with the name {name:?} already");
            return Err(wrong(Code::NameTaken, &[("name", name)], text));
        }
        Ok(())
    }

    /// A name that no other network has on this computer.
    fn local_name(all: &[Network], roster: &Roster) -> String {
        let is_free = |name: &String| !all.iter().any(|n| n.name() == name);
        let base = &roster.name;
        let others = (2..).map(|i| format!("{}-{i}", &base[..base.len().min(58)]));
        let mut names = std::iter::once(base.clone()).chain(others);
        names.find(is_free).expect("there are many")
    }

    /// Something that only this computer decides.
    fn change<T>(
        &self,
        name: Option<&str>,
        f: impl FnOnce(&mut Network) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = f(Self::choose(&mut lock(&self.all), name)?);
        self.refresh();
        result
    }

    pub async fn pause(&self, name: Option<&str>, is_paused: bool) -> io::Result<()> {
        let id = self.change(name, |n| {
            n.pause(is_paused)?;
            n.is_leaving = is_paused;
            Ok(n.id)
        })?;
        if is_paused {
            // Otherwise the others would only notice it after a while.
            sleep(GOODBYE).await;
            if let Ok(n) = find(&mut lock(&self.all), id) {
                n.is_leaving = false;
            }
            self.refresh();
        }
        Ok(())
    }

    pub fn deny_incoming(&self, name: Option<&str>, is_denied: bool) -> io::Result<()> {
        self.change(name, |n| n.deny_incoming(is_denied))
    }

    /// Lets others use a network that this computer is in. If somebody still has to agree to
    /// this, returns the names of the network and of this computer that others know.
    pub fn offer(
        &self,
        subnet: &str,
        name: Option<&str>,
        is_offered: bool,
    ) -> io::Result<Option<(String, String)>> {
        let subnet = parse_subnet(subnet)?;
        self.change(name, |n| {
            n.offer(subnet, is_offered)?;
            let own = n.roster.get(&n.own()).filter(|e| is_offered && !e.subnets.contains(&subnet));
            Ok(own.map(|e| (n.roster.name.clone(), e.name.clone())))
        })
    }

    pub fn use_subnet(
        &self,
        subnet: &str,
        name: Option<&str>,
        through: Option<&str>,
        is_used: bool,
    ) -> io::Result<()> {
        let subnet = parse_subnet(subnet)?;
        if is_used && !self.switch.has_interfaces {
            let text = "this needs a virtual interface, see \"plymesh-client service install\"";
            let message = Message::new(Code::NeedsInterface, &[], text);
            return Err(message.error(io::ErrorKind::Unsupported));
        }
        self.change(name, |n| {
            let node = through.map(|t| find_member(n, t)).transpose()?;
            n.use_subnet(subnet, node, is_used)
        })
    }
}

fn find(all: &mut [Network], id: NetworkId) -> io::Result<&mut Network> {
    all.iter_mut().find(|n| n.id == id).ok_or_else(gone)
}

fn gone() -> io::Error {
    wrong(Code::HasLeft, &[], "this node has left the network")
}

fn parse_subnet(text: &str) -> io::Result<Subnet> {
    range::parse_subnet(text).map_err(|e| wrong(Code::BadSubnet, &[], e))
}

/// A member by its ID or name, with or without that of the network.
fn find_member(network: &Network, text: &str) -> io::Result<NodeId> {
    let full = |name: &str| format!("{name}.{}", network.name());
    let mut all = network.roster.members.iter();
    let found = all.find(|e| e.name == text || full(&e.name) == text || e.node.to_string() == text);
    found.map(|e| e.node).ok_or_else(|| {
        let name = network.name();
        let args = [("network", name), ("member", text)];
        wrong(Code::UnknownMember, &args, format!("{name} has no member {text:?}"))
    })
}

/// Whether the certificate that was shown is on the list of removed members.
fn is_revoked(e: &io::Error) -> bool {
    let inner = e.get_ref().and_then(|e| e.downcast_ref::<Error>());
    matches!(inner, Some(Error::Certificate(Invalid::Revoked)))
}

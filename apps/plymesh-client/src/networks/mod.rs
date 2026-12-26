//! The networks that this node belongs to, and what it exchanges about them with others.
//!
//! Each member has the signed list of all members, the roster, and shows its certificate to
//! those that it is connected with. Whoever has something newer passes it on, so that the
//! computer that manages the network need not be there.

mod messages;
mod network;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use plymesh::proto::Error;
use plymesh::proto::invite::{InviteCode, InviteRelay, InviteSecret, Proof};
use plymesh::proto::membership::{Invalid, Member, NetworkId, Subnet};
use plymesh::proto::roster::{Roster, is_name};
use plymesh::{
    Access, Endpoint, NodeAddr, NodeId, Notice, RecvStream, Refusal, RelayAddr, RelayState,
    SendStream,
};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tracing::{debug, info, warn};

use self::messages as msg;
use self::network::{Admitted, Known, Network, NetworkRelay, Rejection};
use crate::admin::RelayStatus;
use crate::config::ConfiguredRelay;
use crate::peers::{Incoming, Link, Peers, Wanted};
use crate::state::{State, wrong};
use crate::tunnel::{self, Plan, RouteState, Switch};
use crate::wire::{Answer, Header, PROTOCOL, read_answer, write_answer};
use crate::{hostname, lock, routes};

/// Streams for this are about networks. They are for the client itself.
pub const MEMBERS: &str = "plymesh/members";
/// Instead of the ID of a network.
const JOIN: &str = "join";
const DIRECTORY: &str = "networks";
/// How often to look for certificates that have expired.
const CHECK: Duration = Duration::from_secs(60);
/// How soon others learn that this computer has other addresses. Without a relay, they need them
/// to find it when it starts again.
const CHECK_ADDRESSES: Duration = Duration::from_secs(3);
/// For reaching the computer that manages a network.
const REACH: Duration = Duration::from_secs(30);
/// For its answer, and for that of a relay.
const ANSWER: Duration = Duration::from_secs(15);
/// For the last message before the end of a connection.
const GOODBYE: Duration = Duration::from_secs(3);
/// For telling a node that it has been removed.
const FAREWELL: Duration = Duration::from_secs(1);
/// How often to ask a node again that has said that it does not belong to a network. It may
/// have just joined.
const MAX_REFUSALS: u8 = 3;

/// What the node at the other end of a connection has shown for a network.
#[derive(Default, Clone)]
pub struct Seen {
    member: Option<Member>,
    has: Option<[u64; 2]>,
    refusals: u8,
}

/// Why nothing more comes on a stream.
#[derive(PartialEq, Eq)]
enum End {
    Silent,
    /// The other side does not want to be a member any more.
    Leaves,
}

/// What it was told.
struct Told {
    send: SendStream,
    refusals: u8,
    certificate: Option<u64>,
    have: Option<[u64; 2]>,
    sent: [u64; 2],
    addresses: HashMap<NodeId, Vec<SocketAddr>>,
    relays: Option<Vec<NetworkRelay>>,
    routes: Option<Vec<Subnet>>,
    /// The certificate for which it got a new one.
    renewed: Option<u64>,
}

/// What a relay knows.
#[derive(Clone, PartialEq, Eq)]
struct RelayUse {
    addr: RelayAddr,
    access: Vec<Access>,
    notices: Vec<Notice>,
}

/// For showing them.
pub struct Overview {
    pub name: String,
    pub id: NetworkId,
    pub range: Subnet,
    pub admin: NodeId,
    pub is_removed: bool,
    /// When the certificate of this node ends.
    pub not_after: u64,
    pub invitations: usize,
    pub members: Vec<plymesh::proto::roster::Entry>,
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
    /// By the one who manages the network.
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
    /// Relays that are only needed until this node is a member.
    joining: Mutex<HashMap<u64, Vec<(RelayAddr, Access)>>>,
    applied: Mutex<BTreeMap<NodeId, RelayUse>>,
    /// Whenever others may have to hear about something.
    changed: watch::Sender<()>,
    /// For the virtual interfaces.
    plans: watch::Sender<Vec<Plan>>,
    switch: Arc<Switch>,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn failed(e: Error) -> io::Error {
    io::Error::other(e)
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
        // The administrator may have changed something since the user has decided this.
        let used = n.used().filter(|(s, node)| n.subnets_of(node).contains(s)).collect();
        Some(Plan { id: n.id, name, range, own, others, names, used, offered })
    };
    all.iter().filter(|n| !n.is_removed()).filter_map(plan).collect()
}

/// Why a relay does not let this node in.
fn refusal(reason: Refusal) -> String {
    let text = match reason {
        Refusal::NotAllowed => "it does not accept the token or certificate",
        Refusal::Busy => "it is full",
        Refusal::NotValidNow => {
            "the certificate is not valid now, or the time of a computer is wrong"
        }
        Refusal::Revoked => "this computer has been removed from the network",
        Refusal::CredentialExpired => "the credential has expired",
        other => return format!("it does not let this computer in: {other:?}"),
    };
    text.into()
}

fn machine_name(wanted: Option<String>) -> String {
    wanted.unwrap_or_else(|| network::to_name(&hostname()))
}

/// The relays are not needed any more when this is dropped.
struct Joining<'a>(&'a Networks, u64);

impl Drop for Joining<'_> {
    fn drop(&mut self) {
        lock(&self.0.joining).remove(&self.1);
        self.0.refresh();
    }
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
                            let text = format!("{}: {e}", path.display());
                            return Err(io::Error::new(e.kind(), text));
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        all.sort_by(|a, b| a.name().cmp(b.name()));
        for c in &configured {
            if let Some(name) = c.network.as_deref()
                && !all.iter().any(|n| n.name() == name)
            {
                warn!(relay = %c.addr, "there is no network {name:?} for this relay yet");
            }
        }
        // The endpoint has started with these.
        let in_use = configured.iter().filter(|c| !c.access.is_empty()).map(|c| {
            let (addr, access) = (c.addr.clone(), c.access.clone());
            (addr.node, RelayUse { addr, access, notices: Vec::new() })
        });
        let applied = Mutex::new(in_use.collect());
        let (all, joining, changed) = (Mutex::new(all), Mutex::default(), watch::Sender::new(()));
        let this = Self {
            directory,
            own,
            endpoint,
            peers,
            state,
            configured,
            many,
            all,
            joining,
            applied,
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
        let (wanted, relays, plans, is_open) = {
            let mut all = lock(&self.all);
            for network in all.iter_mut().filter(|n| n.is_admin()) {
                let relays = self.relays_for(network.name());
                // Otherwise it was managed by another computer before, with others.
                if !relays.is_empty()
                    && let Err(error) = network.set_relays(relays)
                {
                    warn!(%error, "cannot save the relays of a network");
                }
            }
            let is_open = all.iter().any(|n| !n.is_removed());
            (self.wanted(&all), self.relays(&all), plans(&all), is_open)
        };
        self.peers.accept_strangers(is_open);
        for node in self.peers.set_members(wanted) {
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
            if result.is_ok() && old.map_or(&[][..], |o| &o.notices) != new.notices {
                result = self.endpoint.set_notices(node, new.notices.clone());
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

    /// Relays of the configuration that members of a network can use, too.
    fn relays_for(&self, name: &str) -> Vec<NetworkRelay> {
        let usable = self.configured.iter().filter_map(|c| {
            let is_for_it = c.network.as_deref() == Some(name);
            let token = if is_for_it { None } else { Some(c.token.clone()?) };
            // It is meant for another one.
            let is_usable = is_for_it || c.network.is_none();
            is_usable.then(|| NetworkRelay { address: c.addr.to_string(), token })
        });
        usable.collect()
    }

    fn wanted(&self, all: &[Network]) -> HashMap<NodeId, Wanted> {
        let mut wanted: HashMap<NodeId, Wanted> = HashMap::new();
        for network in all {
            let relays: Vec<RelayAddr> =
                network.relays().iter().filter_map(|r| r.address.parse().ok()).collect();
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
                // News of the network come from the one who manages it.
                wanted.on_demand &= is_large && !network.is_admin() && node != network.roster.admin;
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
        let mut put = |addr: RelayAddr, new: Vec<Access>, notices: Vec<Notice>| {
            let empty = || RelayUse { addr: addr.clone(), access: vec![], notices: vec![] };
            let relay = relays.entry(addr.node).or_insert_with(empty);
            for access in new {
                if !relay.access.contains(&access) {
                    relay.access.push(access);
                }
            }
            for notice in notices {
                if !relay.notices.contains(&notice) {
                    relay.notices.push(notice);
                }
            }
        };
        let now = now();
        for c in self.configured.iter().filter(|c| !c.access.is_empty()) {
            put(c.addr.clone(), c.access.clone(), Vec::new());
        }
        for network in all.iter().filter(|n| !n.is_removed()) {
            let name = Some(network.name());
            let own = self.configured.iter().filter(|c| c.network.as_deref() == name);
            let own =
                own.map(|c| (c.addr.clone(), Access::Certificate(network.certificate.clone())));
            for (addr, access) in own.chain(network.accesses()) {
                let is_known = matches!(access, Access::Certificate(_));
                let notices = if is_known { network.notices(now) } else { Vec::new() };
                put(addr, vec![access], notices);
            }
        }
        for (addr, access) in lock(&self.joining).values().flatten() {
            put(addr.clone(), vec![access.clone()], Vec::new());
        }
        relays
    }

    /// Looks for what time has changed.
    pub async fn keep_current(&self) {
        loop {
            {
                let mut all = lock(&self.all);
                for network in all.iter_mut().filter(|n| n.is_admin()) {
                    if let Err(error) = network.renew_own(now()) {
                        let name = network.name();
                        warn!(name, %error, "cannot renew the certificate of this computer");
                    }
                }
            }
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
                RelayState::Refused(reason) => Some(refusal(reason)),
                _ => Some("it does not answer".into()),
            },
        };
        self.endpoint.relays().into_iter().map(show).collect()
    }

    /// The networks that the configuration mentions.
    pub fn configured(&self) -> Vec<String> {
        self.switch.configured()
    }

    pub fn has_relays(&self) -> bool {
        lock(&self.all).iter().any(|n| !n.relays().is_empty())
    }

    fn routes(&self, n: &Network) -> Vec<SubnetRoute> {
        let used: Vec<_> = n.used().collect();
        let approved = n.roster.members.iter();
        let mut all: Vec<(Subnet, NodeId)> =
            approved.flat_map(|m| m.subnets.iter().map(|s| (*s, m.node))).collect();
        let own = n.offered().into_iter().map(|s| (s, n.own()));
        for route in n.requests().chain(own).chain(used.iter().copied()) {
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
                true if !self.switch.has_interfaces => {
                    Some(RouteState::Fails("this computer has no virtual interface".into()))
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
            admin: n.roster.admin,
            is_removed: n.is_removed(),
            not_after: n.member.not_after,
            invitations: n.invitations(now()),
            members: n.roster.members.clone(),
            interface: self.switch.state(&n.id),
            open: self.switch.open(&n.id),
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
            } else if !is_member && link.is_trusted() && !link.is_manual {
                info!(node = %link.connection.peer(), "not a member any more");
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
            !n.is_removed() && !is_silent && (has_shown || n.roster.get(&peer).is_some())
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
                have: None,
                sent: [0; 2],
                addresses: HashMap::new(),
                relays: None,
                routes: None,
                renewed: None,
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
        let own: Vec<_> =
            self.peers.address().direct.into_iter().take(msg::MAX_ADDRESSES).collect();
        let (mut all, peer, now) = (lock(&self.all), link.connection.peer(), now());
        let mut out = Vec::new();
        let Some(network) = all.iter_mut().find(|n| n.id == id) else { return out };
        if told.certificate != Some(network.member.serial) {
            told.certificate = Some(network.member.serial);
            out.push((msg::CERTIFICATE, network.certificate.clone()));
        }
        let have = network.sequences();
        if told.have != Some(have) {
            told.have = Some(have);
            out.push((msg::HAVE, msg::put_sequences(have)));
        }
        if let Some(has) = has {
            let is_new = |i: usize| has[i].max(told.sent[i]) < have[i];
            if is_new(1) {
                out.push((msg::REVOCATIONS, network.signed_revocations.clone()));
            }
            if is_new(0) {
                out.push((msg::ROSTER, network.signed_roster.clone()));
            }
            told.sent = have;
        }
        let Some(member) = member.filter(|m| network.accepts(m, now)) else { return out };
        // The rest is not for everybody.
        if peer == network.roster.admin && !network.is_admin() {
            let offered = network.offered();
            // Also if nothing is left of what the administrator knows.
            let is_known = told.routes.is_some() || !network.subnets_of(&self.own).is_empty();
            if told.routes.as_ref() != Some(&offered) && (is_known || !offered.is_empty()) {
                out.push((msg::ROUTES, msg::put_routes(&offered)));
                told.routes = Some(offered);
            }
        }
        let mut put_addresses = |node: NodeId, addresses: &[SocketAddr]| {
            if told.addresses.get(&node).map_or(&[][..], Vec::as_slice) != addresses {
                told.addresses.insert(node, addresses.to_vec());
                out.push((msg::ADDRESSES, msg::put_addresses(&node, addresses)));
            }
        };
        put_addresses(self.own, &own);
        if network.is_admin() {
            let others = network.others().filter(|e| e.node != peer);
            others.for_each(|e| put_addresses(e.node, network.addresses(&e.node)));
            if told.relays.as_deref() != Some(network.relays()) {
                told.relays = Some(network.relays().to_vec());
                out.push((msg::RELAYS, msg::put_relays(network.relays())));
            }
            if told.renewed != Some(member.serial) {
                match network.renew(&member, now) {
                    Ok(None) => {}
                    Ok(Some(new)) => {
                        told.renewed = Some(member.serial);
                        out.push((msg::RENEWAL, new));
                    }
                    Err(error) => warn!(node = %peer, %error, "cannot renew a certificate"),
                }
            }
        }
        out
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
        let result = if header.name == JOIN {
            let is_admin = lock(&self.all).iter().any(Network::is_admin);
            match write_answer(&mut send, answer(is_admin)).await {
                Ok(()) if is_admin => self.on_join(&link, &mut send, &mut recv).await,
                other => other,
            }
        } else {
            let id = header.name.parse().ok();
            let is_in = |n: &Network| Some(n.id) == id && !n.is_removed();
            let id = id.filter(|_| lock(&self.all).iter().any(is_in));
            match (write_answer(&mut send, answer(id.is_some())).await, id) {
                (Ok(()), Some(id)) => match self.listen(&link, id, &mut recv).await {
                    Ok(End::Leaves) => self.on_leave(&link, id, &mut send).await,
                    Err(e) if is_revoked(&e) => self.explain(id, &mut send).await,
                    other => other.map(|_| ()),
                },
                (other, _) => other,
            }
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

    /// The other side has asked for this.
    async fn on_leave(&self, link: &Link, id: NetworkId, send: &mut SendStream) -> io::Result<()> {
        let node = link.connection.peer();
        {
            let mut all = lock(&self.all);
            let network = all.iter_mut().find(|n| n.id == id && n.is_admin());
            let network = network.ok_or_else(|| wrong("another computer manages the network"))?;
            network.remove(&node, now())?;
            info!(%node, network = network.name(), "a member has left");
        }
        msg::write(send, msg::DONE, &[]).await?;
        send.finish()?;
        // The next step ends the connection.
        let _ = timeout(GOODBYE, send.delivered()).await;
        self.refresh();
        Ok(())
    }

    async fn listen(&self, link: &Link, id: NetworkId, recv: &mut RecvStream) -> io::Result<End> {
        loop {
            let peer = link.connection.peer();
            let is_trusted = {
                let has_shown = lock(&link.seen).get(&id).is_some_and(|s| s.member.is_some());
                let is_in = |n: &Network| n.id == id && n.roster.get(&peer).is_some();
                has_shown || lock(&self.all).iter().any(is_in)
            };
            let Some((kind, body)) = msg::read(recv, is_trusted).await? else {
                return Ok(End::Silent);
            };
            if self.on_message(link, id, kind, &body)? == Some(End::Leaves) {
                return Ok(End::Leaves);
            }
        }
    }

    fn on_message(
        &self,
        link: &Link,
        id: NetworkId,
        kind: u8,
        body: &[u8],
    ) -> io::Result<Option<End>> {
        let (peer, now) = (link.connection.peer(), now());
        let mut all = lock(&self.all);
        let network = all.iter_mut().find(|n| n.id == id);
        let network = network.ok_or_else(|| wrong("this node has left the network"))?;
        if kind == msg::CERTIFICATE {
            let member = network.check(&peer, body, now).map_err(failed)?;
            drop(all);
            link.see(id, |s| s.member = Some(member));
            return Ok(None);
        }
        let is_new = match kind {
            // The signature is enough for this one.
            msg::REVOCATIONS => network.on_revocations(body)?,
            _ if lock(&link.seen).get(&id).is_none_or(|s| s.member.is_none()) => {
                return Err(refused("the certificate has to be the first"));
            }
            msg::HAVE => {
                let has = msg::get_sequences(body)?;
                drop(all);
                link.see(id, |s| s.has = Some(has));
                return Ok(None);
            }
            msg::ROSTER => network.on_roster(body)?,
            msg::RENEWAL => network.on_renewed(body, now)?,
            msg::ADDRESSES => {
                let (node, addresses) = msg::get_addresses(body)?;
                let may_know = node == peer || peer == network.roster.admin;
                may_know && node != self.own && network.set_addresses(&node, &addresses)?
            }
            msg::RELAYS if peer == network.roster.admin && !network.is_admin() => {
                network.set_relays(msg::get_relays(body)?)?
            }
            msg::ROUTES if network.is_admin() => {
                let is_new = network.on_routes(peer, msg::get_routes(body)?, now)?;
                for (subnet, _) in network.requests().filter(|(_, n)| is_new && *n == peer) {
                    info!(node = %peer, %subnet, "a member offers a subnet, but it is not approved");
                }
                is_new
            }
            msg::LEAVE => return Ok(Some(End::Leaves)),
            // Of a later version, or not for this node.
            _ => false,
        };
        drop(all);
        if is_new {
            self.refresh();
        }
        Ok(None)
    }

    // Commands

    /// The network with this name, or the only one.
    fn choose<'a>(all: &'a mut [Network], name: Option<&str>) -> io::Result<&'a mut Network> {
        match (name, all.len()) {
            (Some(name), _) => all
                .iter_mut()
                .find(|n| n.name() == name || n.id.to_string() == name)
                .ok_or_else(|| wrong(format!("there is no network {name:?}"))),
            (None, 0) => Err(wrong("this computer is in no network")),
            (None, 1) => Ok(&mut all[0]),
            (None, _) => Err(wrong("this computer is in several networks, say which one")),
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
            return Err(wrong(format!("{name:?} is not a name, see \"network create\"")));
        }
        if lock(&self.all).iter().any(|n| n.name() == name) {
            return Err(wrong(format!("there is a network with the name {name:?} already")));
        }
        Ok(())
    }

    /// A name that no other network has on this computer.
    fn local_name(
        all: &[Network],
        roster: &Roster,
        id: &NetworkId,
        wanted: Option<String>,
    ) -> String {
        if let Some(name) = wanted {
            return name;
        }
        if let Some(known) = all.iter().find(|n| n.id == *id) {
            return known.name().to_owned();
        }
        let is_free = |name: &String| !all.iter().any(|n| n.name() == name);
        let base = &roster.name;
        let others = (2..).map(|i| format!("{}-{i}", &base[..base.len().min(58)]));
        let mut names = std::iter::once(base.clone()).chain(others);
        names.find(is_free).expect("there are many")
    }

    /// Something about subnets.
    fn change<T>(
        &self,
        name: Option<&str>,
        f: impl FnOnce(&mut Network) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = f(Self::choose(&mut lock(&self.all), name)?);
        self.refresh();
        result
    }

    /// Lets others use a network that this computer is in. Returns whether somebody still has to
    /// agree.
    pub fn offer(&self, subnet: &str, name: Option<&str>, is_offered: bool) -> io::Result<bool> {
        let subnet = network::parse_subnet(subnet)?;
        self.change(name, |n| {
            n.offer(subnet, is_offered, now())?;
            Ok(is_offered && !n.subnets_of(&n.own()).contains(&subnet))
        })
    }

    pub fn agree(
        &self,
        member: &str,
        subnet: &str,
        name: Option<&str>,
        is_agreed: bool,
    ) -> io::Result<()> {
        let subnet = network::parse_subnet(subnet)?;
        self.change(name, |n| {
            let node = find_member(n, member)?;
            n.agree(&node, subnet, is_agreed, now())
        })
    }

    pub fn use_subnet(
        &self,
        subnet: &str,
        name: Option<&str>,
        through: Option<&str>,
        is_used: bool,
    ) -> io::Result<()> {
        let subnet = network::parse_subnet(subnet)?;
        if is_used && !self.switch.has_interfaces {
            let text = "this needs a virtual interface, see \"plymesh-client service install\"";
            return Err(io::Error::new(io::ErrorKind::Unsupported, text));
        }
        self.change(name, |n| {
            let node = through.map(|t| find_member(n, t)).transpose()?;
            n.use_subnet(subnet, node, is_used)
        })
    }

    pub fn create(
        &self,
        name: &str,
        machine: Option<String>,
        range: Option<&str>,
    ) -> io::Result<NetworkId> {
        let mut all = lock(&self.all);
        if all.iter().any(|n| n.name() == name) {
            return Err(wrong(format!("there is a network {name:?} already")));
        }
        let range = match range {
            Some(range) => network::parse_range(range)?,
            None => {
                let used = all.iter().map(|n| (n.roster.range.addr(), n.roster.range.prefix()));
                network::choose_range(&used.chain(routes::local()).collect::<Vec<_>>())?
            }
        };
        let machine = machine_name(machine);
        let new = Network::create(&self.directory, self.own, name, &machine, range, now())?;
        let id = new.id;
        Self::insert(&mut all, new);
        drop(all);
        self.refresh();
        Ok(id)
    }

    /// Returns a code that somebody else can join with once, and what the user should know.
    pub async fn invite(
        &self,
        name: Option<&str>,
        lifetime: Duration,
    ) -> io::Result<(String, Vec<String>)> {
        let (id, secret, relays) = {
            let mut all = lock(&self.all);
            let network = Self::choose(&mut all, name)?;
            let secret = network.invite(lifetime.as_secs(), now())?;
            (network.id, secret, network.relays().to_vec())
        };
        self.refresh();
        let result = self.code(&secret, relays).await;
        if result.is_err() {
            let mut all = lock(&self.all);
            if let Some(network) = all.iter_mut().find(|n| n.id == id) {
                network.withdraw(&secret)?;
            }
            drop(all);
            self.refresh();
        }
        result
    }

    async fn code(
        &self,
        secret: &InviteSecret,
        relays: Vec<NetworkRelay>,
    ) -> io::Result<(String, Vec<String>)> {
        let mut notes = Vec::new();
        let mut code = InviteCode::new(self.own, secret.clone());
        let end = Instant::now() + ANSWER;
        for relay in relays {
            let Ok(RelayAddr { node, hosts, .. }) = relay.address.parse() else { continue };
            if relay.token.is_none() {
                match timeout_at(end, self.endpoint.notices_accepted(&node)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(reason)) => {
                        notes.push(format!(
                            "relay {} does not accept the invitation: {reason:?}. Its operator \
                             has to add the network, see \"network list\" for the ID",
                            hosts.join(",")
                        ));
                        continue;
                    }
                    Err(_) => {
                        notes.push(format!("relay {} does not answer", hosts.join(",")));
                        continue;
                    }
                }
            }
            code.relays.push(InviteRelay { node, hosts, token: relay.token });
        }
        code.relays.truncate(plymesh::proto::invite::MAX_RELAYS);
        if code.relays.is_empty() {
            if !notes.is_empty() {
                return Err(io::Error::other(notes.join("\n")));
            }
            let direct = self.peers.address().direct;
            code.direct = direct.into_iter().take(plymesh::proto::invite::MAX_DIRECT).collect();
            if code.direct.is_empty() {
                return Err(wrong("a relay is necessary, see docs/app/client.md"));
            }
            notes.push(
                "there is no relay for the network, so only computers in the same local network \
                 can join"
                    .into(),
            );
        }
        Ok((code.encode().map_err(failed)?.to_string(), notes))
    }

    /// Returns the names of the network and of this node in it.
    pub async fn join(
        self: &Arc<Self>,
        code: &str,
        machine: Option<String>,
        name: Option<String>,
    ) -> io::Result<(String, String)> {
        self.check_name(name.as_deref())?;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let code = InviteCode::decode(code)
            .map_err(|e| wrong(format!("this is not a complete invitation code: {e}")))?;
        if code.admin == self.own {
            return Err(wrong("this invitation is from this computer, use it on another one"));
        }
        let mut relays = Vec::new();
        for r in &code.relays {
            let address = format!("{}@{}", r.node, r.hosts.join(","));
            let addr: RelayAddr = address.parse().map_err(|e| wrong(format!("{e}")))?;
            relays.push((addr, NetworkRelay { address, token: r.token.clone() }));
        }
        let access = |r: &NetworkRelay| match &r.token {
            Some(token) => Access::Token(token.clone()),
            None => Access::Invited(code.secret.pass()),
        };
        let temporary = relays.iter().map(|(a, r)| (a.clone(), access(r))).collect();
        let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        lock(&self.joining).insert(number, temporary);
        let joining = Joining(self, number);
        self.refresh();

        let mut addr = NodeAddr::new(code.admin);
        addr.relays.extend(relays.iter().map(|(a, _)| a.clone()));
        addr.direct.extend(&code.direct);
        let link = match self.reach(addr).await {
            Ok(link) => link,
            // The other computer may not be the problem at all.
            Err(e) => return Err(self.blame_relays(&code).unwrap_or(e)),
        };
        let relays = relays.into_iter().map(|(_, r)| r).collect();
        let proof = code.secret.proof();
        let machine = machine_name(machine);
        let ask = self.ask_to_join(&link, &proof, &machine);
        let answer = timeout(ANSWER, ask).await.unwrap_or_else(|_| {
            Err(io::Error::new(io::ErrorKind::TimedOut, "the other computer does not answer"))
        });
        let result = answer.and_then(|(admitted, new_relays)| {
            let mut all = lock(&self.all);
            let name = |roster: &Roster, id: &NetworkId| Self::local_name(&all, roster, id, name);
            let relays = new_relays.unwrap_or(relays);
            let (own, admin) = (self.own, code.admin);
            let known = Known { admin, relays, addresses: code.direct.clone() };
            let new = Network::join(&self.directory, own, name, admitted, known, now())?;
            let machine = new.roster.get(&own).map(|e| e.name.clone()).unwrap_or_default();
            let names = (new.name().to_owned(), machine);
            Self::insert(&mut all, new);
            Ok(names)
        });
        // If this node is a member now, the connection continues.
        drop(joining);
        if result.is_err() {
            self.peers.forget_stranger(&link);
        }
        result
    }

    /// If none of the relays of an invitation can be used.
    fn blame_relays(&self, code: &InviteCode) -> Option<io::Error> {
        let hosts: Vec<_> = code.relays.iter().map(|r| r.hosts.join(",")).collect();
        let all = self.relay_states().into_iter().filter(|r| hosts.contains(&r.address));
        let errors: Option<Vec<_>> =
            all.map(|r| Some(format!("relay {}: {}", r.address, r.error?))).collect();
        let errors = errors.filter(|all| !all.is_empty())?.join("; ");
        let text = format!(
            "cannot reach the computer that manages the network, because no relay can be used \
             ({errors}). A firewall may block its port for UDP and TCP"
        );
        Some(io::Error::new(io::ErrorKind::TimedOut, text))
    }

    async fn reach(&self, addr: NodeAddr) -> io::Result<Link> {
        // If the user has added it.
        if let Some(link) = self.peers.reach(&addr.node, Duration::from_secs(3)).await {
            return Ok(link);
        }
        let end = Instant::now() + REACH;
        let mut last = None;
        loop {
            match timeout_at(end, self.endpoint.connect(addr.clone(), PROTOCOL)).await {
                Ok(Ok(connection)) => return Ok(self.peers.introduce(connection)),
                Ok(Err(e)) if Instant::now() < end => last = Some(e),
                _ => break,
            }
            sleep(Duration::from_secs(1)).await;
        }
        let reason = last.map(|e| format!(": {e}")).unwrap_or_default();
        let text = format!(
            "cannot reach the computer that manages the network{reason}. It has to be on, and \
             the invitation may have ended or been used"
        );
        Err(io::Error::new(io::ErrorKind::TimedOut, text))
    }

    async fn ask_to_join(
        &self,
        link: &Link,
        proof: &Proof,
        name: &str,
    ) -> io::Result<(Admitted, Option<Vec<NetworkRelay>>)> {
        let (mut send, mut recv) = link.connection.open_bi().await.map_err(io::Error::other)?;
        let header = Header { app: MEMBERS.into(), name: JOIN.into(), channel: None };
        header.write(&mut send).await?;
        if read_answer(&mut recv).await?.is_err() {
            return Err(refused("the other computer does not manage a network any more"));
        }
        msg::write(&mut send, msg::JOIN, &[&proof.0, name.as_bytes()].concat()).await?;
        let (certificate, roster, revocations) = (Vec::new(), Vec::new(), Vec::new());
        let mut admitted = Admitted { certificate, roster, revocations };
        let mut relays = None;
        while let Some((kind, body)) = msg::read(&mut recv, true).await? {
            match kind {
                msg::RENEWAL => admitted.certificate = body,
                msg::ROSTER => admitted.roster = body,
                msg::REVOCATIONS => admitted.revocations = body,
                msg::RELAYS => relays = Some(msg::get_relays(&body)?),
                msg::DONE => return Ok((admitted, relays)),
                msg::REJECTED => {
                    return Err(refused(match body[..] {
                        [1, ..] => "the network has no address left",
                        [2, ..] => "something went wrong on the other computer, see its log",
                        _ => "the invitation has ended or was used already, ask for a new one",
                    }));
                }
                _ => {}
            }
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }

    /// Another node wants to join.
    async fn on_join(
        &self,
        link: &Link,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> io::Result<()> {
        let peer = link.connection.peer();
        let Some((msg::JOIN, body)) = msg::read(recv, false).await? else { return Ok(()) };
        // A slow disk may need seconds for the new member, and it must hear about it.
        let _in_use = link.hold();
        let (proof, name) =
            body.split_first_chunk().ok_or_else(|| wrong("the proof is missing"))?;
        let name = String::from_utf8_lossy(name);
        let result = {
            let mut result = Err(Rejection::Invitation);
            for network in lock(&self.all).iter_mut().filter(|n| n.is_admin()) {
                result = network.admit(peer, &Proof(*proof), &name, now());
                if result.as_ref().err() != Some(&Rejection::Invitation) {
                    info!(node = %peer, network = network.name(), is_ok = result.is_ok(), "invited");
                    break;
                }
            }
            result
        };
        match result {
            Ok(Admitted { certificate, roster, revocations }) => {
                self.refresh();
                msg::write(send, msg::RENEWAL, &certificate).await?;
                msg::write(send, msg::ROSTER, &roster).await?;
                msg::write(send, msg::REVOCATIONS, &revocations).await?;
                msg::write(send, msg::DONE, &[]).await
            }
            Err(reason) => {
                let reason = match reason {
                    Rejection::Invitation => 0,
                    Rejection::Full => 1,
                    Rejection::Failed => 2,
                };
                msg::write(send, msg::REJECTED, &[reason]).await
            }
        }
    }

    /// Removes a member from the networks that this computer manages.
    pub async fn remove(&self, text: &str, name: Option<&str>) -> io::Result<()> {
        let (node, id, list) = self.revoke(text, name)?;
        // It would only notice after a while otherwise, because relays cut it off, too.
        let _ = timeout(FAREWELL, self.tell_removed(&node, id, &list)).await;
        self.refresh();
        Ok(())
    }

    async fn tell_removed(&self, node: &NodeId, id: NetworkId, list: &[u8]) -> io::Result<()> {
        let link = self.peers.link(node).ok_or(io::ErrorKind::NotConnected)?;
        let (mut send, _recv) = link.connection.open_bi().await.map_err(io::Error::other)?;
        let header = Header { app: MEMBERS.into(), name: id.to_string(), channel: None };
        header.write(&mut send).await?;
        msg::write(&mut send, msg::REVOCATIONS, list).await?;
        send.finish()?;
        Ok(send.delivered().await?)
    }

    /// Returns the new list of removed members, too.
    fn revoke(&self, text: &str, name: Option<&str>) -> io::Result<(NodeId, NetworkId, Vec<u8>)> {
        let mut all = lock(&self.all);
        let is_wanted = |n: &&mut Network| n.is_admin() && name.is_none_or(|x| x == n.name());
        let mut found = Vec::new();
        for network in all.iter_mut().filter(is_wanted) {
            if let Ok(node) = find_member(network, text) {
                found.push((network, node));
            }
        }
        let count = found.len();
        match (found.pop(), count) {
            (Some((network, node)), 1) => {
                network.remove(&node, now())?;
                Ok((node, network.id, network.signed_revocations.clone()))
            }
            (None, _) => {
                Err(wrong(format!("no network that this computer manages has a member {text:?}")))
            }
            _ => Err(wrong("several networks have it, say <member>.<network>")),
        }
    }

    /// Returns the name of the network, and whether the computer that manages it knows.
    pub async fn leave(&self, name: Option<&str>, destroy: bool) -> io::Result<(String, bool)> {
        let (id, admin, is_removed) = {
            let mut all = lock(&self.all);
            let network = Self::choose(&mut all, name)?;
            if network.is_admin() && !destroy {
                return Err(wrong(
                    "this computer manages the network. Without its key, nobody can change the \
                     network any more. Use \"network leave --destroy\" if you want that",
                ));
            }
            let admin = (!network.is_admin()).then_some(network.roster.admin);
            (network.id, admin, network.is_removed())
        };
        let is_told = match admin {
            Some(admin) if !is_removed => {
                timeout(ANSWER, self.say_goodbye(&admin, id)).await.is_ok_and(|r| r.is_ok())
            }
            _ => true,
        };
        let mut all = lock(&self.all);
        let i = all.iter().position(|n| n.id == id);
        let network = all.remove(i.ok_or_else(|| wrong("this node has left the network"))?);
        let name = network.name().to_owned();
        let result = network.delete();
        drop(all);
        self.refresh();
        result.map(|()| (name, is_told))
    }

    async fn say_goodbye(&self, admin: &NodeId, id: NetworkId) -> io::Result<()> {
        let link = self.peers.link(admin).ok_or(io::ErrorKind::NotConnected)?;
        let (mut send, mut recv) = link.connection.open_bi().await.map_err(io::Error::other)?;
        let header = Header { app: MEMBERS.into(), name: id.to_string(), channel: None };
        header.write(&mut send).await?;
        if read_answer(&mut recv).await?.is_err() {
            return Err(refused("the network is not known there"));
        }
        msg::write(&mut send, msg::LEAVE, &[]).await?;
        while let Some((kind, _)) = msg::read(&mut recv, false).await? {
            if kind == msg::DONE {
                return Ok(());
            }
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }

    pub fn backup(&self, name: Option<&str>) -> io::Result<String> {
        let mut all = lock(&self.all);
        let backup = Self::choose(&mut all, name)?.backup()?;
        String::from_utf8(backup).map_err(io::Error::other)
    }

    pub fn restore(
        &self,
        backup: &str,
        machine: Option<String>,
        name: Option<String>,
    ) -> io::Result<String> {
        self.check_name(name.as_deref())?;
        let mut all = lock(&self.all);
        let backup = Network::read_backup(backup.as_bytes())?;
        let known = all.iter().find(|n| Some(n.id) == backup.id());
        if known.is_some_and(Network::is_admin) {
            return Err(wrong("this computer manages the network already"));
        }
        let name = |roster: &Roster, id: &NetworkId| Self::local_name(&all, roster, id, name);
        let machine = machine_name(machine);
        let new =
            Network::restore(&self.directory, self.own, backup, known, name, &machine, now())?;
        let name = new.name().to_owned();
        Self::insert(&mut all, new);
        drop(all);
        self.refresh();
        Ok(name)
    }
}

/// A member by its ID or name, with or without that of the network.
fn find_member(network: &Network, text: &str) -> io::Result<NodeId> {
    let full = |name: &str| format!("{name}.{}", network.name());
    let mut all = network.roster.members.iter();
    let found = all.find(|e| e.name == text || full(&e.name) == text || e.node.to_string() == text);
    let name = network.name();
    found.map(|e| e.node).ok_or_else(|| wrong(format!("{name} has no member {text:?}")))
}

/// Whether the certificate that was shown is on the list of removed members.
fn is_revoked(e: &io::Error) -> bool {
    let inner = e.get_ref().and_then(|e| e.downcast_ref::<Error>());
    matches!(inner, Some(Error::Certificate(Invalid::Revoked)))
}

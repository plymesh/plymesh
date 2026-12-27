//! All state of an endpoint, without I/O or a clock.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Waker;
use std::time::Duration;

use plymesh_proto::attempt::{self, AttemptId};
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{Candidate, Candidates, Refusal, Transport};
use plymesh_proto::handshake::{self, Decision, Established, Purpose};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::listener::{Limits, Listener, reset};
use plymesh_proto::session::destination;
use plymesh_proto::simultaneous::{Action, Actions, GRACE, Resolver};
use plymesh_proto::{Error, Relayed, Time};

use crate::addr::{Access, NodeAddr, RelayAddr};
use crate::nics::Nics;
use crate::policy::{InvalidPolicy, Policy, Relays, Rules};
use crate::proxy::Proxy;
use crate::relay::{self, Change, Relay};
use crate::transport::{Codes, Connection, PathStats, Settings, Traffic, Wakers};
use dial::Dial;

mod dial;

/// How long to try connecting to a node.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Closed connections stay for this long, to repeat the notice if it got lost.
const LINGER: Duration = Duration::from_secs(3);
/// Connections that are no longer used stay for at most this long to deliver what was
/// written.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections that wait for [`Engine::accept`].
const MAX_INCOMING: usize = 256;
/// TCP connections with other nodes.
const MAX_LINKS: usize = 1024;
const MAX_LINKS_PER_SOURCE: usize = 64;
/// Time for making use of one.
const LINK_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_CANDIDATES: usize = 32;
/// How long a port is used for connecting to others that do the same.
pub const PUNCH_TIME: Duration = Duration::from_secs(15);
/// Relays of other nodes are left if they were not needed for between one and two of
/// these.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// If a connection was active and then receives nothing for this long, the relay may have
/// lost this node. One that only receives would not notice otherwise.
const QUIET: Duration = Duration::from_secs(1);
/// Notices about unknown sessions per second.
const MAX_RESETS: u32 = 100;
/// Codes for closing connections that the application never saw.
const UNUSED: u16 = 0xff02;
const TOO_MANY: u16 = 0xff03;

/// A peer and an application protocol. There is one connection for each.
type Key = (NodeId, Vec<u8>);
/// The session's local ID.
pub type ConnectionId = u64;

/// Why connecting failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectError {
    /// The node did not answer. It may be offline, use another protocol, or not want
    /// the connection; it does not tell strangers which.
    TimedOut,
    /// There is no address for this node.
    NoAddress,
    /// The node can only be reached through relays that do not let this node in.
    RelayRefused(Refusal),
    /// The node can only be reached through relays, and none of them answers.
    RelayUnreachable,
    /// This is the node's own address.
    OwnAddress,
    /// The application protocol has more than 255 bytes.
    InvalidProtocol,
    /// The endpoint was closed.
    Closed,
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => f.write_str("the node did not answer"),
            Self::NoAddress => f.write_str("no address is known for this node"),
            Self::RelayRefused(r) => write!(f, "the relay refused access: {r}"),
            Self::RelayUnreachable => f.write_str("the relay does not answer"),
            Self::OwnAddress => f.write_str("cannot connect to itself"),
            Self::InvalidProtocol => f.write_str("protocol name is too long"),
            Self::Closed => f.write_str("the endpoint was closed"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// Whether a relay can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayState {
    Connected,
    /// It answers, but does not let this node in.
    Refused(Refusal),
    /// It does not answer, or did not do so yet.
    Unreachable,
}

/// How packets of a connection travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Route {
    /// Over UDP to this address.
    Direct(SocketAddr),
    /// Over TCP.
    DirectTcp(SocketAddr),
    /// Through the relay with this ID.
    Relay(NodeId),
}

/// One of the ways to a node, and how well it works.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PathInfo {
    pub route: Route,
    /// The local network interface. `None` if the system chooses, because there is only
    /// one, or for TCP.
    pub interface: Option<String>,
    /// Packets are sent here now. Others are kept in case this one fails.
    pub in_use: bool,
    pub round_trip_time: Duration,
    /// The other node is connected to another relay than this one. Packets pass both, and maybe
    /// others between them.
    pub through_several_relays: bool,
    /// How many megabits per second the relay lets this node send, with all connections
    /// together. `None` if there is no limit, or the relay does not tell.
    pub max_mbit: Option<f64>,
    /// Packets that this node expected an answer to, and how many of them got lost.
    pub sent_packets: u64,
    pub lost_packets: u64,
}

/// Whether to accept a node, given the application protocol.
pub type Filter = Arc<dyn Fn(&NodeId, &[u8]) -> bool + Send + Sync>;

pub struct Options {
    pub key: Arc<SecretKey>,
    /// Protocols accepted from others.
    pub protocols: Vec<Vec<u8>>,
    pub filter: Filter,
    pub relays: Vec<(RelayAddr, Vec<Access>)>,
    /// Whether nodes without access to them may come.
    pub guests: bool,
    /// Another way to the relays.
    pub proxy: Option<Proxy>,
    /// Never use or reveal addresses of nodes.
    pub relay_only: bool,
    pub settings: Settings,
    pub codes: Codes,
}

struct Entry {
    conn: Connection,
    key: Key,
    attempt: AttemptId,
    /// In use, and not one of two that were started at the same time.
    active: bool,
    /// Handles the application has.
    handles: usize,
    /// When it dropped the last one, if data was left.
    released: Option<Time>,
    closed: Option<Time>,
    /// When to make sure that the relay still works.
    quiet_at: Option<Time>,
    /// Waits in the queue for sending.
    queued: bool,
    timer: Option<Time>,
    /// Relays where the peer may be found.
    relays: Vec<u64>,
    /// Relays that the policy names, if there is no way through them yet.
    named: Vec<u64>,
    /// One of its own.
    has_policy: bool,
}

impl Entry {
    /// Relays where the peer is still being looked for. A direct path needs one in case it
    /// fails. Without one, there should be two for the same reason.
    fn sought(&self) -> impl Iterator<Item = u64> {
        let is_open = self.conn.error().is_none();
        let wants_more = is_open && self.conn.wants_relay();
        let others = self.relays.iter().filter(move |r| wants_more && !self.conn.knows_relay(**r));
        others.chain(self.named.iter().filter(move |_| is_open)).copied()
    }
}

/// Something only the I/O layer can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// Find the IP addresses of a relay's host names.
    Resolve(u64),
    ConnectTcp(Owner, SocketAddr),
    /// The result is treated like a TCP connection.
    ConnectWebSocket(Owner, SocketAddr),
    /// The same through the proxy, to a host name with a port.
    ConnectByProxy(Owner, Proxy, String),
    /// Make a TCP connection to this address from a new port, which others can use at the same
    /// time, and tell the port with [`Engine::on_port_opened`]. Then send the packet, and keep the
    /// connection for [`PUNCH_TIME`].
    OpenPort(SocketAddr, Vec<u8>),
    /// Connect from this port to that address, again and again for a few seconds. The other side
    /// does the same, which lets the connections of both through their NATs.
    Punch(Owner, SocketAddr, SocketAddr),
    /// Send each packet from a new port of the same network interface, whose answers are
    /// not needed.
    SendFromNewPorts(Remote, Vec<Vec<u8>>),
}

/// What a TCP connection is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    Relay(u64),
    Dial(Key),
    Connection(ConnectionId),
}

#[derive(Default)]
struct Peer {
    dial: Option<Dial>,
    connections: HashMap<AttemptId, ConnectionId>,
    grace: Option<Time>,
    /// Sessions the peer started, and when it is too late for using them.
    inbound: Vec<(AttemptId, Time)>,
    /// Calls that wait for the connection.
    connecting: usize,
    /// Why the last attempt failed.
    error: Option<ConnectError>,
}

impl Peer {
    fn next_wakeup(&self) -> Option<Time> {
        let inbound = self.inbound.iter().map(|(_, at)| *at);
        inbound.chain(self.grace).chain(self.dial.as_ref().map(Dial::next_wakeup)).min()
    }
}

struct Home {
    addr: RelayAddr,
    relay: Relay,
    /// Not just used to reach another node.
    own: bool,
    /// Since the last sweep.
    used: bool,
}

/// A port for TCP at which others can reach this node if both connect at the same time.
struct Port {
    /// This side's address.
    local: Option<SocketAddr>,
    /// How others see it.
    public: Option<SocketAddr>,
    until: Time,
}

type Resolvers = Arc<Mutex<HashMap<Key, Resolver>>>;

pub struct Engine {
    key: Arc<SecretKey>,
    settings: Settings,
    codes: Codes,
    proxy: Option<Proxy>,
    relay_only: bool,
    listener: Option<Listener>,
    resolvers: Resolvers,
    relays: BTreeMap<u64, Home>,
    /// Whether nodes without access to these relays may reach this one through them.
    hosts: bool,
    next_relay: u64,
    rules: Arc<Rules>,
    /// For rules that depend on which node a relay is.
    relay_nodes: Arc<Relays>,
    next_sweep: Time,
    peers: HashMap<Key, Peer>,
    /// Peers with something to do at some time.
    peer_timers: HashSet<Key>,
    peers_due: Option<Time>,
    connections: HashMap<ConnectionId, Entry>,
    timers: BTreeSet<(Time, ConnectionId)>,
    ready: VecDeque<ConnectionId>,
    /// Cannot send now because the link is busy.
    blocked: Vec<ConnectionId>,
    incoming: VecDeque<ConnectionId>,
    accepting: Wakers,
    watching_relays: Wakers,
    outgoing: VecDeque<(Remote, Vec<u8>)>,
    tasks: VecDeque<Task>,
    /// TCP connections with other nodes, and when they were made.
    links: HashMap<Remote, Time>,
    unused: Vec<Remote>,
    nics: Arc<Nics>,
    /// Addresses of this node that stay the same as long as its network does.
    local: Vec<Candidate>,
    /// What peers are told, which includes addresses that relays see.
    candidates: Candidates,
    port: Option<Port>,
    /// Start of the current second, and notices sent in it.
    resets: (Time, u32),
    closed: bool,
}

fn lock(resolvers: &Resolvers) -> std::sync::MutexGuard<'_, HashMap<Key, Resolver>> {
    resolvers.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Engine {
    pub fn new(options: Options, now: Time) -> Result<Self, Error> {
        let key = options.key;
        let me = key.node_id();
        let resolvers = Resolvers::default();
        let listener = match options.protocols.is_empty() {
            true => None,
            false => {
                let config = config(&key, b"", &options.settings, &options.codes)?
                    .accepting(options.protocols)?;
                let (resolvers, filter) = (resolvers.clone(), options.filter);
                let accept = Arc::new(move |id, peer: &NodeId, protocol: &[u8]| {
                    if !filter(peer, protocol) {
                        return Decision::Reject;
                    }
                    let mut resolvers = lock(&resolvers);
                    let r = resolvers
                        .entry((*peer, protocol.to_vec()))
                        .or_insert_with(|| Resolver::new(&me, peer));
                    Decision::Accept(r.on_inbound(id))
                });
                Some(Listener::new(config, Limits::default(), accept)?)
            }
        };
        // Rules have to know the same relays, whether there is a policy or not.
        let relay_nodes = Arc::<Relays>::default();
        let rules = Arc::new(Rules::usual(relay_nodes.clone()));
        let mut engine = Self {
            key,
            settings: options.settings,
            codes: options.codes,
            proxy: options.proxy,
            relay_only: options.relay_only,
            listener,
            resolvers,
            relays: BTreeMap::new(),
            hosts: options.guests,
            next_relay: 0,
            rules,
            relay_nodes,
            next_sweep: now + SWEEP_INTERVAL,
            peers: HashMap::new(),
            peer_timers: HashSet::new(),
            peers_due: None,
            connections: HashMap::new(),
            timers: BTreeSet::new(),
            ready: VecDeque::new(),
            blocked: Vec::new(),
            incoming: VecDeque::new(),
            accepting: Wakers::default(),
            watching_relays: Wakers::default(),
            outgoing: VecDeque::new(),
            tasks: VecDeque::new(),
            links: HashMap::new(),
            unused: Vec::new(),
            nics: Arc::default(),
            local: Vec::new(),
            candidates: Candidates { revision: 0, list: Vec::new() },
            port: None,
            resets: (now, 0),
            closed: false,
        };
        for (addr, access) in options.relays {
            engine.add_relay(addr, access, true, now)?;
        }
        Ok(engine)
    }

    pub fn node_id(&self) -> NodeId {
        self.key.node_id()
    }

    // Relays

    fn add_relay(
        &mut self,
        addr: RelayAddr,
        access: Vec<Access>,
        own: bool,
        now: Time,
    ) -> Result<u64, Error> {
        let usable = |h: &Home| h.addr.node == addr.node && !h.relay.is_closed();
        if let Some((i, home)) = self.relays.iter_mut().find(|(_, h)| usable(h)) {
            home.used = true;
            return Ok(*i);
        }
        if !Access::are_valid(&access) {
            return Err(Error::TooLarge);
        }
        let proxied = if self.proxy.is_some() { addr.hosts.len() } else { 0 };
        let nics = self.nics.clone();
        let mut relay = Relay::new(self.key.clone(), addr.node, access, nics, proxied, now)?;
        relay.scouts = !self.relay_only;
        relay.set_hosting(own && self.hosts, now);
        let id = self.next_relay;
        self.next_relay += 1;
        self.relay_nodes.add(id, addr.node);
        self.relays.insert(id, Home { addr, relay, own, used: true });
        Ok(id)
    }

    pub fn relay_hosts(&self, relay: u64) -> Vec<String> {
        self.relays.get(&relay).map(|h| h.addr.hosts.clone()).unwrap_or_default()
    }

    /// Relays at which others can reach this node now.
    pub fn online_relays(&self) -> Vec<RelayAddr> {
        let is_usable = |h: &&Home| h.own && h.relay.is_online() && h.relay.refusal().is_none();
        let online = self.relays.values().filter(is_usable);
        online.map(|h| h.addr.clone()).collect()
    }

    /// All relays of this node.
    pub fn relay_states(&self) -> Vec<(RelayAddr, RelayState)> {
        let state = |relay: &Relay| match (relay.is_online(), relay.refusal()) {
            (_, Some(reason)) => RelayState::Refused(reason),
            (true, _) => RelayState::Connected,
            _ => RelayState::Unreachable,
        };
        let own = self.relays.values().filter(|h| h.own);
        own.map(|h| (h.addr.clone(), state(&h.relay))).collect()
    }

    pub fn has_relays(&self) -> bool {
        self.relays.values().any(|h| h.own)
    }

    /// Whether all of this node's relays have refused to let it in.
    pub fn refusal(&self) -> Option<Refusal> {
        let mut own = self.relays.values().filter(|h| h.own);
        let first = own.next()?.relay.refusal()?;
        own.all(|h| h.relay.refusal().is_some()).then_some(first)
    }

    /// A relay that wants a new credential.
    pub fn expired(&self) -> Option<RelayAddr> {
        let mut own = self.relays.values().filter(|h| h.own);
        own.find(|h| h.relay.is_expired()).map(|h| h.addr.clone())
    }

    pub fn set_access(&mut self, relay: &NodeId, access: Vec<Access>, now: Time) -> io::Result<()> {
        if access.is_empty() || !Access::are_valid(&access) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no access, one too long, or several credentials",
            ));
        }
        let home = self.own_relay(relay).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "the endpoint does not have this relay")
        })?;
        home.relay.set_access(access, now);
        Ok(())
    }

    /// Adds a relay of this node, or changes its hosts and access if it has it already.
    pub fn set_relay(&mut self, addr: RelayAddr, access: Vec<Access>, now: Time) -> io::Result<()> {
        let node = addr.node;
        if access.is_empty() || !Access::are_valid(&access) {
            // Tells what is wrong with it.
            return self.set_access(&node, access, now);
        }
        let mut known = self.relays.values_mut();
        let known = known.find(|h| h.addr.node == node && !h.relay.is_closed());
        match known {
            Some(h) if h.addr == addr => {
                let is_new = !h.own;
                h.own = true;
                h.relay.set_access(access, now);
                h.relay.set_hosting(self.hosts, now);
                if is_new {
                    self.seek_at(&node, now);
                }
            }
            known => {
                if let Some(h) = known {
                    h.own = false;
                    h.relay.close(now);
                }
                self.add_relay(addr, access, true, now)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                self.seek_at(&node, now);
            }
        }
        Ok(())
    }

    /// Connections that were made with relays may use this new one, too. They need it if it takes
    /// the place of another one.
    fn seek_at(&mut self, relay: &NodeId, now: Time) {
        let is_it = |h: &Home| h.own && h.addr.node == *relay && !h.relay.is_closed();
        let Some(i) = self.relays.iter().find(|(_, h)| is_it(h)).map(|(i, _)| *i) else { return };
        let mut sought = Vec::new();
        for e in self.connections.values_mut().filter(|e| !e.relays.is_empty()) {
            // Some may be gone for a long time.
            e.relays.retain(|r| *r != i && self.relays.contains_key(r));
            e.relays.push(i);
            if e.sought().any(|r| r == i) {
                sought.push(e.key.0);
            }
        }
        sought.into_iter().for_each(|node| self.find(i, node, now));
    }

    /// Returns whether it was there.
    pub fn remove_relay(&mut self, relay: &NodeId, now: Time) -> bool {
        let Some(home) = self.own_relay(relay) else { return false };
        home.own = false;
        home.relay.close(now);
        true
    }

    fn own_relay(&mut self, relay: &NodeId) -> Option<&mut Home> {
        let mut own = self.relays.values_mut().filter(|h| h.own && h.addr.node == *relay);
        own.find(|h| !h.relay.is_closed())
    }

    /// Returns whether the relay is there.
    pub fn set_revocations(&mut self, relay: &NodeId, lists: Vec<Vec<u8>>, now: Time) -> bool {
        let home = self.own_relay(relay);
        home.map(|h| h.relay.set_revocations(lists, now)).is_some()
    }

    pub fn allow_guests(&mut self, on: bool, now: Time) {
        self.hosts = on;
        self.relays.values_mut().filter(|h| h.own).for_each(|h| h.relay.set_hosting(on, now));
    }

    /// Whether the relay lets guests in, as soon as that is known.
    pub fn guests(&mut self, relay: &NodeId) -> Option<Result<(), Refusal>> {
        match self.own_relay(relay) {
            Some(home) => home.relay.hosting(),
            None => Some(Err(Refusal::NotRegistered)),
        }
    }

    /// Calls the waker when a relay is connected, disconnected or refuses access.
    pub fn watch_relays(&mut self, waker: &Waker) {
        self.watching_relays.add(waker);
    }

    pub fn next_task(&mut self) -> Option<Task> {
        self.tasks.pop_front().or_else(|| {
            self.relays.iter_mut().find_map(|(i, h)| {
                Some(match h.relay.next_task()? {
                    relay::Task::Resolve => Task::Resolve(*i),
                    relay::Task::ConnectTcp(a) => Task::ConnectTcp(Owner::Relay(*i), a),
                    relay::Task::ConnectWebSocket(a) => Task::ConnectWebSocket(Owner::Relay(*i), a),
                    relay::Task::SendFromNewPorts(to, p) => Task::SendFromNewPorts(to, p),
                    relay::Task::ConnectByProxy(host) => {
                        let host = h.addr.hosts[host].clone();
                        Task::ConnectByProxy(Owner::Relay(*i), self.proxy.clone()?, host)
                    }
                })
            })
        })
    }

    pub fn on_resolved(&mut self, relay: u64, addrs: Vec<SocketAddr>, now: Time) {
        if let Some(h) = self.relays.get_mut(&relay) {
            h.relay.on_resolved(addrs, now);
        }
    }

    /// Returns whether the connection is still needed.
    pub fn on_tcp_connected(&mut self, owner: Owner, remote: Remote, now: Time) -> bool {
        let used = match owner {
            Owner::Relay(relay) => {
                let Some(h) = self.relays.get_mut(&relay) else { return false };
                h.relay.on_tcp_connected(remote, now);
                return true;
            }
            Owner::Dial(key) => self.on_dial_connected(&key, remote, now),
            Owner::Connection(id) => self.with(id, |c| c.add_remote(remote, now)).is_some(),
        };
        if used {
            self.links.insert(remote, now);
        }
        used
    }

    /// A connection could not be made.
    pub fn on_tcp_failed(&mut self, owner: Owner, now: Time) {
        // The others do not need to know, they try again in any case.
        if let Owner::Relay(relay) = owner
            && let Some(h) = self.relays.get_mut(&relay)
        {
            h.relay.on_tcp_failed(now);
        }
    }

    /// Somebody has made a TCP connection to this node. Returns whether to keep it.
    pub fn on_tcp_accepted(&mut self, remote: Remote, now: Time) -> bool {
        let same = self.links.keys().filter(|r| r.group() == remote.group()).count();
        let accept = !self.closed && self.links.len() < MAX_LINKS && same < MAX_LINKS_PER_SOURCE;
        if accept {
            self.links.insert(remote, now);
        }
        accept
    }

    fn connect_tcp(&mut self, owner: Owner, addr: SocketAddr) {
        self.tasks.push_back(Task::ConnectTcp(owner, addr));
    }

    pub fn on_disconnected(&mut self, remote: &Remote, now: Time) {
        if self.links.remove(remote).is_some() {
            self.unused.retain(|r| r != remote);
            self.on_dial_disconnected(remote, now);
            for id in self.connections.keys().copied().collect::<Vec<_>>() {
                self.with(id, |c| c.on_disconnected(remote, now));
            }
            return;
        }
        self.relays.values_mut().for_each(|h| h.relay.on_disconnected(remote, now));
        self.on_relay_changes(now);
    }

    /// TCP connections to close.
    pub fn take_unused(&mut self) -> Vec<Remote> {
        let relays = self.relays.values_mut().flat_map(|h| h.relay.take_unused());
        relays.chain(self.unused.drain(..)).collect()
    }

    /// Closes TCP connections with other nodes that serve no purpose.
    fn drop_unused_links(&mut self, now: Time) {
        let mut old: HashSet<_> = self
            .links
            .iter()
            .filter(|(_, at)| now >= **at + LINK_TIMEOUT)
            .map(|(r, _)| *r)
            .collect();
        let connections = self.connections.values().filter(|e| e.conn.error().is_none());
        for r in connections.flat_map(|e| e.conn.remotes()) {
            old.remove(&r);
        }
        for r in old {
            self.links.remove(&r);
            self.unused.push(r);
            self.on_dial_disconnected(&r, now);
        }
    }

    // Addresses

    /// Sets the addresses at which this node might be reachable without help.
    pub fn set_local(&mut self, local: Vec<Candidate>, now: Time) {
        if local != self.local {
            self.local = local;
            // The way to the relays may have changed, too.
            self.relays.values_mut().for_each(|h| h.relay.on_new_network(now));
            self.update_candidates(now);
        }
    }

    /// Networks that connections of this node carry. They must not be used for them.
    pub fn exclude(&mut self, networks: Vec<(IpAddr, u8)>, now: Time) {
        if networks != self.nics.excluded {
            self.nics = Arc::new(Nics { excluded: networks, ..(*self.nics).clone() });
            self.set_nics((*self.nics).clone(), now);
        }
    }

    /// Sets the network interfaces that have sockets of their own.
    pub fn set_nics(&mut self, nics: Nics, now: Time) {
        let nics = Arc::new(Nics { excluded: self.nics.excluded.clone(), ..nics });
        self.nics = nics.clone();
        self.relays.values_mut().for_each(|h| h.relay.set_nics(nics.clone(), now));
        self.on_dial_nics(now);
        for id in self.connections.keys().copied().collect::<Vec<_>>() {
            self.with(id, |c| c.set_nics(nics.clone(), now));
        }
        self.on_relay_changes(now);
        self.update_candidates(now);
    }

    /// Finds out which port others see for a TCP connection, so that peers can connect there.
    fn open_port(&mut self, now: Time) {
        if self.port.is_some() || self.closed {
            return;
        }
        let ask = |h: &mut Home| h.relay.ask_for_port(now);
        let Some((relay, packet)) = self.relays.values_mut().find_map(ask) else { return };
        self.port = Some(Port { local: None, public: None, until: now + PUNCH_TIME });
        self.tasks.push_back(Task::OpenPort(relay, packet));
    }

    /// The connection for [`Task::OpenPort`] exists and has this local address.
    pub fn on_port_opened(&mut self, local: SocketAddr) {
        if let Some(p) = &mut self.port {
            p.local = Some(local);
            self.punch_all();
        }
    }

    /// Uses the port for everyone who waits for that.
    fn punch_all(&mut self) {
        let all: Vec<_> = self.connections.keys().copied().collect();
        all.into_iter().for_each(|id| self.punch(id));
    }

    fn punch(&mut self, id: ConnectionId) {
        let Some(Port { local: Some(local), public: Some(public), .. }) = self.port else { return };
        let Some(e) = self.connections.get_mut(&id).filter(|e| e.active) else { return };
        if e.conn.owes_port(public) {
            // Only those who need it are told, and nobody has to be told when it is gone.
            self.candidates.revision += 1;
            let mut all = self.candidates.clone();
            all.list.truncate(MAX_CANDIDATES - 1);
            all.list.push(Candidate { transport: Transport::TcpPunch, addr: public });
            if let Ok(encoded) = all.encode() {
                e.conn.tell_port(encoded);
                self.touch(id);
            }
        }
        let Some(e) = self.connections.get_mut(&id) else { return };
        if let Some(to) = e.conn.take_punch(|a| a.is_ipv4() == local.is_ipv4()) {
            self.tasks.push_back(Task::Punch(Owner::Connection(id), local, to));
        }
    }

    fn observed(&self) -> impl Iterator<Item = Candidate> {
        let relays = || self.relays.values().map(|h| &h.relay);
        let others = relays().flat_map(Relay::alternatives);
        let all = relays().flat_map(Relay::observed).chain(others);
        all.map(|addr| Candidate { transport: Transport::Udp, addr })
    }

    /// Tells all peers if the addresses of this node have changed.
    fn update_candidates(&mut self, now: Time) {
        let nics = &self.nics.list;
        let own = nics.iter().map(|n| Candidate { transport: Transport::Udp, addr: n.addr });
        // The usual socket answers from the usual interface, so its port does not work with
        // the addresses of others.
        let answers = |c: &&Candidate| {
            let nic = nics.iter().find(|n| n.has_ip(c.addr.ip()));
            c.transport != Transport::Udp || nic.is_none_or(|n| n.is_default)
        };
        let local = self.local.iter().filter(answers).copied();
        let mut list = Vec::new();
        for c in own.chain(local).chain(self.observed()) {
            let is_usable = !self.nics.is_excluded(c.addr) && !list.contains(&c);
            if is_usable && list.len() < MAX_CANDIDATES {
                list.push(c);
            }
        }
        if list != self.candidates.list && !self.relay_only {
            self.candidates.list = list;
            self.candidates.revision += 1;
            let Ok(encoded) = self.candidates.encode() else { return };
            let active = self.connections.iter().filter(|(_, e)| e.active).map(|(id, _)| *id);
            for id in active.collect::<Vec<_>>() {
                self.with(id, |c| c.set_candidates(&encoded, now));
            }
        }
    }

    /// Everything others need to reach this node now.
    pub fn addr(&self) -> NodeAddr {
        let mut addr = NodeAddr::new(self.node_id());
        addr.relays.extend(self.online_relays());
        if self.relay_only {
            return addr;
        }
        let all = self.local.iter().copied().chain(self.observed());
        for c in all.filter(|c| !self.nics.is_excluded(c.addr)) {
            match c.transport {
                Transport::Udp => addr.direct.insert(c.addr),
                Transport::Tcp => addr.tcp.insert(c.addr),
                _ => false,
            };
        }
        addr
    }

    fn on_relay_changes(&mut self, now: Time) {
        let mut changes = Vec::new();
        for (i, h) in &mut self.relays {
            while let Some(c) = h.relay.next_change() {
                changes.push((*i, c));
            }
        }
        let changed: BTreeSet<_> = changes.iter().map(|(i, _)| *i).collect();
        for relay in changed {
            self.update_addresses(relay, now);
        }
        for (relay, change) in changes {
            match change {
                Change::Online => {
                    // Whatever was on its way through this relay is lost. Other interfaces
                    // have their own addresses.
                    let nodes = self.relay_nodes.clone();
                    let through = |r: &Remote| {
                        matches!(r, Remote::Relayed { relay: i, local, .. }
                            if *i == relay && !nodes.is_extra(relay, *local))
                    };
                    for id in self.connections.keys().copied().collect::<Vec<_>>() {
                        self.with(id, |c| c.on_interrupted(through, now));
                    }
                    self.update_candidates(now);
                }
                Change::Offline | Change::Addresses => {}
                Change::Limited { local, limit } => {
                    self.relay_nodes.set_limit(relay, local, limit);
                }
                Change::Observed => self.update_candidates(now),
                Change::Port(public) => {
                    if let Some(p) = &mut self.port {
                        p.public = Some(public);
                        self.punch_all();
                    }
                }
                Change::Refused | Change::Missing => self.end_refused(now),
                Change::Hosting => {}
                Change::Found { node, local, peer } => {
                    let route = Remote::Relayed { relay, local, peer };
                    for (key, p) in &mut self.peers {
                        if let Some(d) = p.dial.as_mut().filter(|_| key.0 == node) {
                            d.add_route(route, now);
                            self.peers_due = Some(Time::ZERO);
                        }
                    }
                    let seeking = |e: &Entry| e.key.0 == node && e.sought().any(|r| r == relay);
                    let ids: Vec<_> = self
                        .connections
                        .iter()
                        .filter(|(_, e)| seeking(e))
                        .map(|(i, _)| *i)
                        .collect();
                    for id in ids {
                        if let Some(e) = self.connections.get_mut(&id) {
                            e.named.retain(|r| *r != relay);
                        }
                        self.with(id, |c| c.add_remote(route, now));
                    }
                }
            }
            // The link has changed.
            self.on_link_free();
            self.watching_relays.wake();
        }
    }

    /// Tells connections which addresses this node has at a relay, and over which interface
    /// each of them leads.
    fn update_addresses(&mut self, relay: u64, now: Time) {
        let Some(h) = self.relays.get(&relay) else { return };
        let addresses = if h.relay.is_online() { h.relay.addresses() } else { Vec::new() };
        let Some(gone) = self.relay_nodes.set_addresses(relay, addresses) else { return };
        for id in self.connections.keys().copied().collect::<Vec<_>>() {
            self.with(id, |c| c.on_links_changed(relay, &gone, now));
        }
    }

    /// Forgets what is no longer needed.
    fn sweep(&mut self, now: Time) {
        self.next_sweep = now + SWEEP_INTERVAL;
        self.drop_unused_links(now);
        let mut sought = HashSet::new();
        // Where this node may be a guest.
        let mut visited = HashSet::new();
        for e in self.connections.values() {
            visited.extend(e.relays.iter().map(|r| (*r, e.key.0)));
            sought.extend(e.sought().map(|r| (r, e.key.0)));
            for i in e.conn.remotes().filter_map(|r| relay_of(&r)).chain(e.sought()) {
                if let Some(h) = self.relays.get_mut(&i) {
                    h.used = true;
                }
            }
        }
        for (key, p) in &self.peers {
            for i in p.dial.iter().flat_map(|d| &d.relays) {
                sought.insert((*i, key.0));
                visited.insert((*i, key.0));
                if let Some(h) = self.relays.get_mut(i) {
                    h.used = true;
                }
            }
        }
        for (i, h) in &mut self.relays {
            h.relay.forget_unless(|node| sought.contains(&(*i, *node)));
            h.relay.visit_only(|node| visited.contains(&(*i, *node)), now);
        }
        // Some may be needed again.
        for (i, node) in sought {
            if self.relays.get(&i).is_some_and(|h| !h.relay.is_looking_for(&node)) {
                self.find(i, node, now);
            }
        }
        let mut last = Vec::new();
        for h in self.relays.values_mut().filter(|h| !h.own && !h.used) {
            h.relay.close(now);
            while let Some(p) = h.relay.poll(now) {
                last.push(p);
            }
        }
        // Their TCP connections must be closed first, see `take_unused`.
        self.relays.retain(|id, h| {
            let stays = h.own || h.used || !h.relay.is_finished();
            if !stays {
                self.relay_nodes.remove(*id);
            }
            stays
        });
        self.relays.values_mut().for_each(|h| h.used = false);
        self.outgoing.extend(last);
        lock(&self.resolvers).retain(|key, _| self.peers.contains_key(key));
    }

    // Connecting

    /// A connection that just ended does not prevent a new one.
    fn drop_ended(&mut self, key: &Key) {
        if let Some(e) = self.active(key).and_then(|id| self.connections.get(&id))
            && e.conn.error().is_some()
            && let Some(r) = lock(&self.resolvers).get_mut(key)
        {
            r.on_closed(e.attempt);
        }
    }

    fn find(&mut self, relay: u64, node: NodeId, now: Time) {
        if let Some(h) = self.relays.get_mut(&relay) {
            h.relay.find(node, now);
        }
    }

    /// Timers of this peer have changed.
    fn watch_peer(&mut self, key: Key) {
        self.peer_timers.insert(key);
        self.peers_due = Some(Time::ZERO);
    }

    fn active(&self, key: &Key) -> Option<ConnectionId> {
        let attempt = lock(&self.resolvers).get(key)?.active()?;
        self.peers.get(key)?.connections.get(&attempt).copied()
    }

    /// The connection, or `None` while still connecting.
    pub fn poll_connect(
        &mut self,
        node: NodeId,
        protocol: &[u8],
        waker: &Waker,
    ) -> Option<Result<ConnectionId, ConnectError>> {
        let key = (node, protocol.to_vec());
        let result = if self.closed {
            Err(ConnectError::Closed)
        } else if let Some(id) = self.active(&key) {
            let e = self.connections.get_mut(&id).expect("active connections exist");
            e.handles += 1;
            e.released = None;
            Ok(id)
        } else if let Some(d) = self.peers.get_mut(&key).and_then(|p| p.dial.as_mut()) {
            d.waiting.add(waker);
            return None;
        } else {
            let error = self.peers.get(&key).and_then(|p| p.error);
            Err(error.unwrap_or(ConnectError::TimedOut))
        };
        self.on_connect_done(&key);
        Some(result)
    }

    fn on_connect_done(&mut self, key: &Key) {
        if let Some(p) = self.peers.get_mut(key) {
            p.connecting = p.connecting.saturating_sub(1);
            self.forget_if_unused(key);
        }
    }

    /// The next connection that a peer started.
    pub fn accept(&mut self, waker: &Waker) -> Option<Result<ConnectionId, ConnectError>> {
        while let Some(id) = self.incoming.pop_front() {
            if let Some(e) = self.connections.get_mut(&id) {
                e.handles += 1;
                return Some(Ok(id));
            }
        }
        if self.closed {
            return Some(Err(ConnectError::Closed));
        }
        self.accepting.add(waker);
        None
    }

    fn on_established(
        &mut self,
        key: Key,
        attempt: AttemptId,
        remote: Remote,
        e: Established,
        now: Time,
    ) -> Option<ConnectionId> {
        let larger = self.node_id() > key.0;
        let rules = self.rules.clone();
        let (settings, codes) = (self.settings, self.codes.clone());
        let mut conn =
            Connection::new(e.session, larger, remote, &e.params, settings, codes, rules, now)
                .ok()?;
        if self.relay_only {
            conn.forbid_direct();
        }
        conn.set_nics(self.nics.clone(), now);
        conn.look_for_ways(now);
        let id = conn.session_id();
        let entry = Entry {
            conn,
            key: key.clone(),
            attempt,
            active: false,
            handles: 0,
            released: None,
            closed: None,
            quiet_at: None,
            queued: false,
            timer: None,
            relays: Vec::new(),
            named: Vec::new(),
            has_policy: false,
        };
        self.connections.insert(id, entry);
        self.peers.entry(key).or_default().connections.insert(attempt, id);
        self.touch(id);
        self.seek_named(id, now);
        Some(id)
    }

    fn resolve(&mut self, key: &Key, f: impl FnOnce(&mut Resolver) -> Actions, now: Time) {
        let me = self.node_id();
        let actions = {
            let mut all = lock(&self.resolvers);
            let r = all.entry(key.clone()).or_insert_with(|| Resolver::new(&me, &key.0));
            f(r)
        };
        for (attempt, action) in actions {
            let peer = self.peers.get(key);
            let Some(id) = peer.and_then(|p| p.connections.get(&attempt)).copied() else {
                continue;
            };
            let Some(e) = self.connections.get_mut(&id) else { continue };
            match action {
                Action::Signal(s) => e.conn.signal(s, now),
                // If it was in use, the peer has restarted.
                Action::Close if e.active => e.conn.supersede(),
                Action::Close => e.conn.close(UNUSED),
            }
            self.touch(id);
        }
        self.on_resolved_peer(key, now);
    }

    /// Tells the application if there is now a connection to use.
    fn on_resolved_peer(&mut self, key: &Key, now: Time) {
        let Some(id) = self.active(key) else { return };
        let Some(e) = self.connections.get_mut(&id) else { return };
        if std::mem::replace(&mut e.active, true) {
            return;
        }
        if self.candidates.revision > 0
            && let Ok(encoded) = self.candidates.encode()
        {
            e.conn.set_candidates(&encoded, now);
            self.touch(id);
        }
        if let Some(mut d) = self.peers.get_mut(key).and_then(|p| p.dial.take()) {
            d.waiting.wake();
            self.stop_search(&d.relays, key);
        } else if self.incoming.len() >= MAX_INCOMING {
            self.with(id, |c| c.close(TOO_MANY));
        } else {
            self.incoming.push_back(id);
            self.accepting.wake();
        }
    }

    fn on_peer_timers(&mut self, now: Time) {
        let keys: Vec<_> = self.peer_timers.iter().cloned().collect();
        for key in keys {
            let Some(p) = self.peers.get_mut(&key) else {
                self.peer_timers.remove(&key);
                continue;
            };
            let grace = p.grace.take_if(|at| now >= *at);
            let late: Vec<_> = p.inbound.extract_if(.., |(_, at)| now >= *at).collect();
            if grace.is_some() {
                self.resolve(&key, Resolver::on_grace, now);
            }
            for (attempt, _) in late {
                self.resolve(&key, |r| r.on_inbound_expired(attempt), now);
            }
            self.on_dial_timers(&key, now);
            self.forget_if_unused(&key);
        }
        let peers = self.peer_timers.iter().filter_map(|key| self.peers.get(key));
        self.peers_due = peers.filter_map(Peer::next_wakeup).min();
    }

    fn forget_if_unused(&mut self, key: &Key) {
        let Some(p) = self.peers.get(key) else { return };
        if p.next_wakeup().is_none() {
            self.peer_timers.remove(key);
            if p.connections.is_empty() && p.connecting == 0 {
                self.peers.remove(key);
                lock(&self.resolvers).remove(key);
            }
        }
    }

    // Packets

    /// Processes a datagram, or a packet from a TCP connection.
    pub fn receive(&mut self, from: Remote, datagram: &[u8], now: Time) {
        if let Ok(r) = Relayed::decode(datagram) {
            let through = |h: &Home| {
                h.relay.is_online() && h.relay.owns(&from) && h.relay.has_address(r.destination)
            };
            if let Some((i, _)) = self.relays.iter().find(|(_, h)| through(h)) {
                let (local, peer) = (r.destination, r.source);
                let from = Remote::Relayed { relay: *i, local, peer };
                self.on_packet(from, r.packet, now);
            }
            return;
        }
        if let Some(id) = destination(datagram)
            && self.connections.contains_key(&id)
        {
            return self.on_packet(from, datagram, now);
        }
        if let Some(h) = self.relays.values_mut().find(|h| h.relay.owns(&from)) {
            h.relay.receive(from, datagram, now);
            return self.on_relay_changes(now);
        }
        self.on_packet(from, datagram, now);
    }

    fn on_packet(&mut self, from: Remote, packet: &[u8], now: Time) {
        if self.relay_only && relay_of(&from).is_none() {
            return;
        }
        if from.addr().is_some_and(|a| self.nics.is_excluded(a)) {
            return;
        }
        if let Some(id) = destination(packet) {
            let Some(e) = self.connections.get_mut(&id) else {
                return self.send_reset(from, packet, now);
            };
            e.quiet_at = relay_of(&from).map(|_| now + QUIET);
            if let Some(signal) = e.conn.receive(from, packet, now) {
                let (key, attempt) = (e.key.clone(), e.attempt);
                self.resolve(&key, |r| r.on_signal(attempt, signal), now);
            }
            return self.touch(id);
        }
        // An answer to an attempt of ours?
        let dialing = |key: &&Key| {
            let dial = self.peers.get(*key).and_then(|p| p.dial.as_ref());
            dial.is_some_and(|d| d.uses(&from))
        };
        for key in self.peer_timers.iter().filter(dialing).cloned().collect::<Vec<_>>() {
            self.on_dial_packet(&key, from, packet, now);
            self.watch_peer(key);
        }
        let mut all = self.connections.iter_mut();
        if let Some(id) = all.find_map(|(id, e)| e.conn.on_reset(packet).then_some(*id)) {
            return self.touch(id);
        }
        let accepted = self.listener.as_mut().and_then(|l| l.receive(from, packet, now));
        if let Some(a) = accepted {
            let key = (a.established.peer, a.established.alpn.clone());
            if self.on_established(key.clone(), a.attempt, a.remote, a.established, now).is_none() {
                return self.resolve(&key, |r| r.on_inbound_expired(a.attempt), now);
            }
            let p = self.peers.entry(key.clone()).or_default();
            p.grace = Some(now + GRACE);
            p.inbound.push((a.attempt, now + attempt::TIMEOUT * 6 / 5));
            self.watch_peer(key);
        }
    }

    fn send_reset(&mut self, to: Remote, packet: &[u8], now: Time) {
        if now >= self.resets.0 + Duration::from_secs(1) {
            self.resets = (now, 0);
        }
        if self.resets.1 < MAX_RESETS {
            self.resets.1 += 1;
            self.outgoing.extend(reset(&self.key, packet).map(|p| (to, p)));
        }
    }

    // Connections

    /// Lets the application do something with a connection.
    pub fn with<T>(&mut self, id: ConnectionId, f: impl FnOnce(&mut Connection) -> T) -> Option<T> {
        let out = f(&mut self.connections.get_mut(&id)?.conn);
        self.touch(id);
        Some(out)
    }

    /// Changes which paths data takes, for all connections without a policy of their own.
    pub fn set_policy(&mut self, policy: &Policy, now: Time) -> Result<(), InvalidPolicy> {
        self.rules = Arc::new(Rules::new(policy, self.relay_nodes.clone())?);
        let common = self.connections.iter().filter(|(_, e)| !e.has_policy);
        for id in common.map(|(id, _)| *id).collect::<Vec<_>>() {
            let rules = self.rules.clone();
            self.with(id, |c| c.set_policy(rules, now));
            self.seek_named(id, now);
        }
        Ok(())
    }

    /// The same for one connection. `None` returns to the common policy.
    pub fn set_policy_of(
        &mut self,
        id: ConnectionId,
        policy: Option<&Policy>,
        now: Time,
    ) -> Result<(), InvalidPolicy> {
        let rules = match policy {
            Some(p) => Arc::new(Rules::new(p, self.relay_nodes.clone())?),
            None => self.rules.clone(),
        };
        if let Some(e) = self.connections.get_mut(&id) {
            e.has_policy = policy.is_some();
            self.with(id, |c| c.set_policy(rules, now));
            self.seek_named(id, now);
        }
        Ok(())
    }

    /// Looks for the peer at relays that the policy names, as far as this node knows them.
    fn seek_named(&mut self, id: ConnectionId, now: Time) {
        let Some(e) = self.connections.get_mut(&id) else { return };
        let has = |relay: u64| e.conn.remotes().any(|r| relay_of(&r) == Some(relay));
        let (named, any) = (e.conn.named_relays(), e.conn.seeks_exit());
        let is_missing = |(i, h): &(&u64, &Home)| {
            let is_named = named.contains(&h.addr.node) || any && h.own;
            is_named && !h.relay.is_closed() && !has(**i)
        };
        let missing: Vec<_> = self.relays.iter().filter(is_missing).map(|(i, _)| *i).collect();
        e.named.clone_from(&missing);
        let node = e.key.0;
        missing.into_iter().for_each(|relay| self.find(relay, node, now));
    }

    /// How packets of a connection that is in use currently reach the peer.
    pub fn route(&self, id: ConnectionId) -> Option<Route> {
        self.route_of(self.connections.get(&id)?.conn.remote())
    }

    fn route_of(&self, remote: Remote) -> Option<Route> {
        Some(match remote {
            // Relays stay while there are connections through them.
            Remote::Relayed { relay, .. } => Route::Relay(self.relays.get(&relay)?.addr.node),
            Remote::Udp(addr) | Remote::UdpFrom { addr, .. } => Route::Direct(addr),
            Remote::Stream { addr, .. } => Route::DirectTcp(addr),
        })
    }

    /// What happens to the data of the application.
    pub fn traffic(&self, id: ConnectionId, now: Time) -> Option<Vec<Traffic>> {
        Some(self.connections.get(&id)?.conn.traffic(now))
    }

    /// All ways to the peer that work, starting with the one in use.
    pub fn paths(&self, id: ConnectionId) -> Vec<PathInfo> {
        let paths = self.connections.get(&id).into_iter().flat_map(|e| e.conn.paths());
        let info = |p: PathStats| {
            let link = match p.remote {
                Remote::Relayed { relay, local, .. } => {
                    self.relays.get(&relay)?.relay.link_of(local)
                }
                remote => Some(remote),
            };
            let nic = link.and_then(|l| l.socket()).and_then(|s| self.nics.get(s));
            Some(PathInfo {
                route: self.route_of(p.remote)?,
                interface: nic.map(|n| n.name.clone()),
                in_use: p.in_use,
                round_trip_time: p.round_trip_time,
                through_several_relays: self.relay_nodes.is_forwarded(&p.remote),
                max_mbit: self.relay_nodes.limit(&p.remote).map(|rate| rate * 8e-6),
                sent_packets: p.sent_packets,
                lost_packets: p.lost_packets,
            })
        };
        paths.filter_map(info).collect()
    }

    pub fn peer(&self, id: ConnectionId) -> Option<&(NodeId, Vec<u8>)> {
        self.connections.get(&id).map(|e| &e.key)
    }

    /// The application dropped a handle that it got from [`poll_connect`](Self::poll_connect)
    /// or [`accept`](Self::accept). The connection closes when this was the last one
    /// and what was written to finished streams has arrived.
    pub fn release(&mut self, id: ConnectionId, now: Time) {
        if let Some(e) = self.connections.get_mut(&id) {
            e.handles -= 1;
            if e.handles == 0 {
                e.released = Some(now);
                self.touch(id);
            }
        }
    }

    /// Something may have changed, so look for packets to send.
    fn touch(&mut self, id: ConnectionId) {
        if let Some(e) = self.connections.get_mut(&id)
            && !e.queued
        {
            e.queued = true;
            self.ready.push_back(id);
        }
    }

    pub fn close(&mut self, code: u16, now: Time) {
        self.closed = true;
        let used = self.connections.iter().filter(|(_, e)| e.released.is_none());
        for id in used.map(|(id, _)| *id).collect::<Vec<_>>() {
            self.with(id, |c| c.close(code));
        }
        for key in self.peers.keys().cloned().collect::<Vec<_>>() {
            self.end_dial(&key, now);
        }
        self.listener = None;
        self.accepting.wake();
        self.watching_relays.wake();
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Closes connections that still deliver data after [`close`](Self::close).
    pub fn stop_flushing(&mut self) {
        for id in self.connections.keys().copied().collect::<Vec<_>>() {
            self.with(id, |c| c.close(0));
        }
    }

    /// To be called some time after [`close`](Self::close), since the peers must first
    /// learn about it through the relays.
    pub fn leave_relays(&mut self, now: Time) {
        self.relays.values_mut().for_each(|h| h.relay.close(now));
    }

    // Sending

    /// Next packet to send, and where to. Call until it returns `None`, after every
    /// change and at [`next_wakeup`](Self::next_wakeup). `is_free` tells whether a link
    /// can take a packet; call [`on_link_free`](Self::on_link_free) when that changes.
    pub fn poll(
        &mut self,
        now: Time,
        is_free: impl Fn(&Remote) -> bool,
    ) -> Option<(Remote, Vec<u8>)> {
        while let Some((_, id)) = self.timers.first().copied().filter(|(at, _)| now >= *at) {
            self.stop_timer(id);
            self.touch(id);
        }
        if self.peers_due.is_some_and(|at| now >= at) {
            self.on_peer_timers(now);
        }
        if now >= self.next_sweep {
            self.sweep(now);
        }
        self.port.take_if(|p| now >= p.until);
        loop {
            let (to, packet) = self.next_packet(now, &is_free)?;
            if let Some(out) = self.wrap(to, packet) {
                return Some(out);
            }
        }
    }

    fn next_packet(
        &mut self,
        now: Time,
        is_free: &impl Fn(&Remote) -> bool,
    ) -> Option<(Remote, Vec<u8>)> {
        if let Some(p) = self.poll_relays(now) {
            return Some(p);
        }
        if let Some(p) = self.outgoing.pop_front() {
            return Some(p);
        }
        if let Some(p) = self.listener.as_mut().and_then(|l| l.poll(now)) {
            return Some(p);
        }
        while let Some(id) = self.ready.pop_front() {
            let Some(e) = self.connections.get_mut(&id) else { continue };
            let is_free = |remote: &Remote| {
                let link = match remote {
                    Remote::Relayed { relay, local, .. } => {
                        self.relays.get(relay).and_then(|h| h.relay.link_of(*local))
                    }
                    _ => Some(*remote),
                };
                link.is_none_or(|l| is_free(&l))
            };
            if let Some(p) = e.conn.poll(now, &is_free) {
                self.ready.push_back(id);
                return Some(p);
            }
            e.queued = false;
            if e.conn.is_blocked() && !self.blocked.contains(&id) {
                self.blocked.push(id);
            }
            self.after_poll(id, now);
        }
        // A connection may have asked for a check of its relay.
        self.poll_relays(now)
    }

    fn poll_relays(&mut self, now: Time) -> Option<(Remote, Vec<u8>)> {
        let packet = self.relays.values_mut().find_map(|h| h.relay.poll(now));
        self.on_relay_changes(now);
        packet
    }

    fn wrap(&self, to: Remote, packet: Vec<u8>) -> Option<(Remote, Vec<u8>)> {
        let Remote::Relayed { relay, local, peer } = to else { return Some((to, packet)) };
        let link = self.relays.get(&relay)?.relay.link_of(local)?;
        let r = Relayed { destination: peer, source: local, packet: &packet };
        Some((link, r.encode().ok()?))
    }

    fn stop_timer(&mut self, id: ConnectionId) {
        if let Some(e) = self.connections.get_mut(&id)
            && let Some(at) = e.timer.take()
        {
            self.timers.remove(&(at, id));
        }
    }

    /// A connection has nothing to send for now.
    fn after_poll(&mut self, id: ConnectionId, now: Time) {
        self.stop_timer(id);
        let Some(e) = self.connections.get_mut(&id) else { return };
        if let Some(at) = e.released.filter(|_| e.conn.error().is_none())
            && (e.conn.is_flushed() || now >= at + FLUSH_TIMEOUT)
        {
            e.conn.close(0);
            return self.touch(id);
        }
        let open = e.conn.error().is_none();
        let flush = e.released.filter(|_| open).map(|at| at + FLUSH_TIMEOUT);
        let quiet = e.quiet_at.take_if(|at| now >= *at).is_some();
        while let Some(addr) = e.conn.next_tcp(now) {
            self.tasks.push_back(Task::ConnectTcp(Owner::Connection(id), addr));
        }
        if e.active && e.conn.wants_punch(now) {
            self.open_port(now);
            self.punch(id);
        }
        let Some(e) = self.connections.get_mut(&id) else { return };
        let mut wakeup = e.conn.next_wakeup(now).into_iter().chain(flush).chain(e.quiet_at).min();
        if (quiet || e.conn.is_suspicious())
            && let Some(h) = relay_of(&e.conn.remote()).and_then(|i| self.relays.get_mut(&i))
        {
            h.relay.check(now);
        }
        if e.conn.error().is_some() {
            let first = e.closed.is_none();
            let closed = *e.closed.get_or_insert(now);
            let (key, attempt, held) = (e.key.clone(), e.attempt, e.handles > 0);
            if first {
                self.resolve(
                    &key,
                    |r| {
                        r.on_closed(attempt);
                        Vec::new()
                    },
                    now,
                );
            }
            if now >= closed + LINGER {
                // The application can still read what arrived.
                if !held {
                    self.connections.remove(&id);
                    self.incoming.retain(|i| *i != id);
                }
                if let Some(p) = self.peers.get_mut(&key) {
                    p.connections.remove(&attempt);
                    p.inbound.retain(|(a, _)| *a != attempt);
                    self.forget_if_unused(&key);
                }
                return;
            }
            wakeup = wakeup.into_iter().chain([closed + LINGER]).min();
        }
        if let Some(at) = wakeup
            && let Some(e) = self.connections.get_mut(&id)
        {
            e.timer = Some(at);
            self.timers.insert((at, id));
        }
    }

    /// Links that were busy may take packets again.
    pub fn on_link_free(&mut self) {
        for id in std::mem::take(&mut self.blocked) {
            self.touch(id);
        }
    }

    pub fn next_wakeup(&self) -> Time {
        let relays = self.relays.values().filter_map(|h| h.relay.next_wakeup());
        let listener = self.listener.as_ref().and_then(Listener::next_wakeup);
        let ready = (!self.ready.is_empty() || !self.outgoing.is_empty()).then_some(Time::ZERO);
        let timer = self.timers.first().map(|(at, _)| *at);
        let port = self.port.as_ref().map(|p| p.until);
        let others = [listener, self.peers_due, timer, ready, port].into_iter().flatten();
        relays.chain(others).fold(self.next_sweep, Time::min)
    }

    pub fn has_connections(&self) -> bool {
        !self.connections.is_empty()
    }

    /// Whether all connections have ended and nothing is left to send.
    pub fn is_settled(&self) -> bool {
        let ended = self.connections.values().all(|e| e.conn.error().is_some());
        ended && self.ready.is_empty() && self.blocked.is_empty() && self.outgoing.is_empty()
    }
}

/// Number of the relay that packets go through.
fn relay_of(remote: &Remote) -> Option<u64> {
    match remote {
        Remote::Relayed { relay, .. } => Some(*relay),
        _ => None,
    }
}

fn config(
    key: &Arc<SecretKey>,
    protocol: &[u8],
    settings: &Settings,
    codes: &Codes,
) -> Result<handshake::Config, Error> {
    let mut params = settings.encode();
    codes.encode(&mut params);
    handshake::Config::new(key.clone(), Purpose::EndToEnd, protocol)?.with_params(&params)
}

#[cfg(test)]
mod tests;

//! All state of an endpoint, without I/O or a clock.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Waker;
use std::time::Duration;

use plymesh_proto::attempt::{self, Attempt, AttemptId};
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::Refusal;
use plymesh_proto::handshake::{self, Decision, Established, Purpose};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::listener::{Limits, Listener, reset};
use plymesh_proto::session::destination;
use plymesh_proto::simultaneous::{Action, Actions, GRACE, Resolver};
use plymesh_proto::{Error, Relayed, Time};

use crate::addr::{Access, NodeAddr, RelayAddr};
use crate::relay::{Change, Relay, Task};
use crate::transport::{Connection, Settings, Wakers};

/// How long to try connecting to a node.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Time for each way of reaching a node before the next one is tried. It gets longer
/// with every try, for slow connections.
const ROUTE_TIMEOUT: Duration = Duration::from_secs(2);
/// Closed connections stay for this long, to repeat the notice if it got lost.
const LINGER: Duration = Duration::from_secs(3);
/// Connections that are no longer used stay for at most this long to deliver what was
/// written.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections that wait for [`Engine::accept`].
const MAX_INCOMING: usize = 256;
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
            Self::RelayRefused(r) => write!(f, "the relay refused access: {r:?}"),
            Self::OwnAddress => f.write_str("cannot connect to itself"),
            Self::InvalidProtocol => f.write_str("protocol name is too long"),
            Self::Closed => f.write_str("the endpoint was closed"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// How packets of a connection travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Route {
    Direct(SocketAddr),
    /// Through the relay with this ID.
    Relay(NodeId),
}

/// Whether to accept a node, given the application protocol.
pub type Filter = Arc<dyn Fn(&NodeId, &[u8]) -> bool + Send + Sync>;

pub struct Options {
    pub key: Arc<SecretKey>,
    /// Protocols accepted from others.
    pub protocols: Vec<Vec<u8>>,
    pub filter: Filter,
    pub relays: Vec<(RelayAddr, Vec<Access>)>,
    pub settings: Settings,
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
}

/// Connecting to a node on behalf of the application.
struct Dial {
    addr: NodeAddr,
    relays: Vec<u64>,
    deadline: Time,
    current: Option<Current>,
    tries: u32,
    /// Found by asking the relays.
    routes: VecDeque<Remote>,
    direct: VecDeque<SocketAddr>,
    /// Do not start an attempt before, and none to a direct address.
    not_before: Time,
    direct_at: Time,
    waiting: Wakers,
}

struct Current {
    remote: Remote,
    attempt: Attempt,
    /// When to try another way if there is one.
    until: Time,
}

impl Dial {
    fn next_wakeup(&self) -> Time {
        let direct = (!self.direct.is_empty()).then_some(self.direct_at);
        let next = if self.routes.is_empty() { direct } else { Some(self.not_before) };
        let next = next.map(|at| at.max(self.not_before));
        let at = match &self.current {
            Some(c) => c.attempt.next_wakeup().min(next.map_or(Time::MAX, |at| at.max(c.until))),
            None => next.unwrap_or(Time::MAX),
        };
        at.min(self.deadline)
    }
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

type Resolvers = Arc<Mutex<HashMap<Key, Resolver>>>;

pub struct Engine {
    key: Arc<SecretKey>,
    settings: Settings,
    listener: Option<Listener>,
    resolvers: Resolvers,
    relays: BTreeMap<u64, Home>,
    next_relay: u64,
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
                let config = config(&key, b"", &options.settings)?.accepting(options.protocols)?;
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
        let mut engine = Self {
            key,
            settings: options.settings,
            listener,
            resolvers,
            relays: BTreeMap::new(),
            next_relay: 0,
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
        if !access.iter().all(Access::is_valid) {
            return Err(Error::TooLarge);
        }
        let relay = Relay::new(self.key.clone(), addr.node, access, now)?;
        let id = self.next_relay;
        self.next_relay += 1;
        self.relays.insert(id, Home { addr, relay, own, used: true });
        Ok(id)
    }

    pub fn relay_hosts(&self, relay: u64) -> Vec<String> {
        self.relays.get(&relay).map(|h| h.addr.hosts.clone()).unwrap_or_default()
    }

    /// Relays at which others can reach this node now.
    pub fn online_relays(&self) -> Vec<RelayAddr> {
        let online = self.relays.values().filter(|h| h.own && h.relay.is_online());
        online.map(|h| h.addr.clone()).collect()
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

    /// Calls the waker when a relay is connected, disconnected or refuses access.
    pub fn watch_relays(&mut self, waker: &Waker) {
        self.watching_relays.add(waker);
    }

    pub fn next_task(&mut self) -> Option<(u64, Task)> {
        self.relays.iter_mut().find_map(|(i, h)| Some((*i, h.relay.next_task()?)))
    }

    pub fn on_resolved(&mut self, relay: u64, addrs: Vec<SocketAddr>, now: Time) {
        if let Some(h) = self.relays.get_mut(&relay) {
            h.relay.on_resolved(addrs, now);
        }
    }

    /// Returns whether the connection is still needed.
    pub fn on_tcp_connected(&mut self, relay: u64, remote: Remote, now: Time) -> bool {
        let Some(h) = self.relays.get_mut(&relay) else { return false };
        h.relay.on_tcp_connected(remote, now);
        true
    }

    pub fn on_disconnected(&mut self, remote: &Remote, now: Time) {
        self.relays.values_mut().for_each(|h| h.relay.on_disconnected(remote, now));
        self.on_relay_changes(now);
    }

    /// TCP connections to close.
    pub fn take_unused(&mut self) -> Vec<Remote> {
        self.relays.values_mut().flat_map(|h| h.relay.take_unused()).collect()
    }

    fn on_relay_changes(&mut self, now: Time) {
        let mut changes = Vec::new();
        for (i, h) in &mut self.relays {
            while let Some(c) = h.relay.next_change() {
                changes.push((*i, c));
            }
        }
        for (relay, change) in changes {
            match change {
                Change::Online => {
                    // Whatever was on its way through this relay is lost.
                    let through = |e: &Entry| relay_of(&e.conn.remote()) == Some(relay);
                    let affected = self.connections.iter_mut().filter(|(_, e)| through(e));
                    let affected: Vec<_> = affected
                        .map(|(id, e)| {
                            e.conn.on_interrupted(now);
                            *id
                        })
                        .collect();
                    affected.into_iter().for_each(|id| self.touch(id));
                }
                Change::Offline => {}
                Change::Refused => self.end_refused(now),
                Change::Found { node, local, peer } => {
                    let route = Remote::Relayed { relay, local, peer };
                    for (key, p) in &mut self.peers {
                        if let Some(d) = p.dial.as_mut().filter(|_| key.0 == node) {
                            d.routes.push_back(route);
                            self.peers_due = Some(Time::ZERO);
                        }
                    }
                }
            }
            // The link has changed.
            self.on_link_free();
            self.watching_relays.wake();
        }
    }

    /// Does not wait for nodes that can only be reached through relays that refuse access.
    fn end_refused(&mut self, now: Time) {
        let mut refused = Vec::new();
        for (key, p) in &mut self.peers {
            let Some(d) = p.dial.as_ref().filter(|d| d.addr.direct.is_empty()) else { continue };
            let mut all = d.relays.iter().map(|i| self.relays.get(i)?.relay.refusal());
            if let Some(Some(first)) = all.next()
                && all.all(|r| r.is_some())
            {
                p.error = Some(ConnectError::RelayRefused(first));
                refused.push(key.clone());
            }
        }
        refused.iter().for_each(|key| self.end_dial(key, now));
    }

    /// Forgets what is no longer needed.
    fn sweep(&mut self, now: Time) {
        self.next_sweep = now + SWEEP_INTERVAL;
        for e in self.connections.values() {
            if let Some(h) = relay_of(&e.conn.remote()).and_then(|i| self.relays.get_mut(&i)) {
                h.used = true;
            }
        }
        for i in self.peers.values().filter_map(|p| p.dial.as_ref()).flat_map(|d| &d.relays) {
            if let Some(h) = self.relays.get_mut(i) {
                h.used = true;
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
        self.relays.retain(|_, h| h.own || h.used || !h.relay.is_finished());
        self.relays.values_mut().for_each(|h| h.used = false);
        self.outgoing.extend(last);
        lock(&self.resolvers).retain(|key, _| self.peers.contains_key(key));
    }

    // Connecting

    /// Starts connecting unless a connection exists or is being made. Then call
    /// [`poll_connect`](Self::poll_connect), and [`cancel_connect`](Self::cancel_connect)
    /// if the result is no longer needed.
    pub fn connect(
        &mut self,
        mut addr: NodeAddr,
        protocol: &[u8],
        now: Time,
    ) -> Result<(), ConnectError> {
        if self.closed {
            return Err(ConnectError::Closed);
        }
        if addr.node == self.node_id() {
            return Err(ConnectError::OwnAddress);
        }
        if protocol.is_empty() || protocol.len() > 255 {
            return Err(ConnectError::InvalidProtocol);
        }
        let key = (addr.node, protocol.to_vec());
        self.drop_ended(&key);
        if let Some(id) = self.active(&key)
            && let Some(e) = self.connections.get_mut(&id)
        {
            // It was about to be closed.
            e.released = None;
        }
        if self.active(&key).is_some() || self.peers.get(&key).is_some_and(|p| p.dial.is_some()) {
            self.peers.entry(key).or_default().connecting += 1;
            return Ok(());
        }
        if addr.relays.is_empty() && addr.direct.is_empty() {
            // Others use the same relays, as a rule.
            addr.relays.extend(self.relays.values().filter(|h| h.own).map(|h| h.addr.clone()));
        }
        if addr.relays.is_empty() && addr.direct.is_empty() {
            return Err(ConnectError::NoAddress);
        }
        let mut relays = Vec::new();
        for r in addr.relays.clone() {
            if let Ok(i) = self.add_relay(r, vec![Access::Listed], false, now) {
                self.find(i, addr.node, now);
                relays.push(i);
            }
        }
        let dial = Dial {
            direct: addr.direct.iter().copied().collect(),
            direct_at: if relays.is_empty() { now } else { now + ROUTE_TIMEOUT },
            addr,
            relays,
            deadline: now + CONNECT_TIMEOUT,
            current: None,
            tries: 0,
            routes: VecDeque::new(),
            not_before: now,
            waiting: Wakers::default(),
        };
        let p = self.peers.entry(key.clone()).or_default();
        p.dial = Some(dial);
        p.error = None;
        p.connecting += 1;
        self.watch_peer(key);
        self.end_refused(now);
        Ok(())
    }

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

    /// The application gave up waiting.
    pub fn cancel_connect(&mut self, node: NodeId, protocol: &[u8], now: Time) {
        let key = (node, protocol.to_vec());
        self.on_connect_done(&key);
        if self.peers.get(&key).is_none_or(|p| p.connecting > 0) {
            return;
        }
        self.end_dial(&key, now);
        if let Some(id) = self.active(&key)
            && !self.incoming.contains(&id)
            && self.connections.get(&id).is_some_and(|e| e.handles == 0)
        {
            // It was made just now, and nobody will ever use it.
            self.with(id, |c| c.close(UNUSED));
        }
        self.forget_if_unused(&key);
    }

    fn end_dial(&mut self, key: &Key, now: Time) {
        let Some(mut d) = self.peers.get_mut(key).and_then(|p| p.dial.take()) else { return };
        self.stop_search(&d.relays, key);
        if let Some(c) = d.current {
            self.resolve(key, |r| r.on_failed(c.attempt.id()), now);
        }
        d.waiting.wake();
    }

    /// Other protocols may still be searching for the same node.
    fn stop_search(&mut self, relays: &[u64], key: &Key) {
        if self.peers.iter().any(|(k, p)| k.0 == key.0 && p.dial.is_some()) {
            return;
        }
        for i in relays {
            if let Some(h) = self.relays.get_mut(i) {
                h.relay.forget(&key.0);
            }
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
        let conn =
            Connection::new(e.session, larger, remote, &e.params, self.settings, now).ok()?;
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
        };
        self.connections.insert(id, entry);
        self.peers.entry(key).or_default().connections.insert(attempt, id);
        self.touch(id);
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
        self.on_resolved_peer(key);
    }

    /// Tells the application if there is now a connection to use.
    fn on_resolved_peer(&mut self, key: &Key) {
        let Some(id) = self.active(key) else { return };
        let Some(e) = self.connections.get_mut(&id) else { return };
        if std::mem::replace(&mut e.active, true) {
            return;
        }
        if let Some(mut d) = self.peers.get_mut(key).and_then(|p| p.dial.take()) {
            d.waiting.wake();
            self.stop_search(&d.relays, key);
        } else if self.incoming.len() >= MAX_INCOMING {
            e.conn.close(TOO_MANY);
            self.touch(id);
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

    fn on_dial_timers(&mut self, key: &Key, now: Time) {
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
        if now >= d.deadline {
            return self.end_dial(key, now);
        }
        let others = !d.routes.is_empty() || !d.direct.is_empty() && now >= d.direct_at;
        let failed = d.current.take_if(|c| c.attempt.is_expired(now) || others && now >= c.until);
        if let Some(c) = failed {
            self.on_attempt_failed(key, c.attempt.id(), now);
        }
        self.start_attempt(key, now);
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
        if let Some(c) = &mut d.current {
            while let Some(p) = c.attempt.poll(now) {
                self.outgoing.push_back((c.remote, p));
            }
        }
    }

    fn on_attempt_failed(&mut self, key: &Key, id: AttemptId, now: Time) {
        self.resolve(key, |r| r.on_failed(id), now);
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
        if d.routes.is_empty() && d.direct.is_empty() {
            // Start over with everything that is known.
            d.direct.extend(&d.addr.direct);
            d.direct_at = now + GRACE;
            d.not_before = now;
            let relays = d.relays.clone();
            relays.into_iter().for_each(|i| self.find(i, key.0, now));
        }
    }

    /// Tries the next way of reaching a node if it is time.
    fn start_attempt(&mut self, key: &Key, now: Time) {
        let me = self.node_id();
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
        let direct = !d.direct.is_empty() && now >= d.direct_at;
        if d.current.is_some() || now < d.not_before || d.routes.is_empty() && !direct {
            return;
        }
        let mut all = lock(&self.resolvers);
        let resolver = all.entry(key.clone()).or_insert_with(|| Resolver::new(&me, &key.0));
        if !resolver.is_idle() {
            // The peer is connecting, too. See whether that works.
            d.not_before = now + GRACE;
            return;
        }
        let attempt =
            config(&self.key, &key.1, &self.settings).and_then(|c| Attempt::connect(c, key.0, now));
        let Ok(attempt) = attempt else {
            d.not_before = now + GRACE;
            return;
        };
        let next = d.routes.pop_front().or_else(|| d.direct.pop_front().map(Remote::Udp));
        let Some(remote) = next else { return };
        resolver.connect(attempt.id());
        d.tries += 1;
        d.current = Some(Current { remote, attempt, until: now + ROUTE_TIMEOUT * d.tries });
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
            let through =
                |h: &Home| h.relay.link() == Some(from) && h.relay.has_address(r.destination);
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
        if let Some(id) = destination(packet) {
            let Some(e) = self.connections.get_mut(&id) else {
                return self.send_reset(from, packet, now);
            };
            e.quiet_at = relay_of(&from).map(|_| now + QUIET);
            if let Some(signal) = e.conn.receive(packet, now) {
                let (key, attempt) = (e.key.clone(), e.attempt);
                self.resolve(&key, |r| r.on_signal(attempt, signal), now);
            }
            return self.touch(id);
        }
        // An answer to an attempt of ours?
        let dialing = self.peer_timers.iter().find(|key| {
            let dial = self.peers.get(key).and_then(|p| p.dial.as_ref());
            dial.and_then(|d| d.current.as_ref()).is_some_and(|c| c.remote == from)
        });
        if let Some(key) = dialing.cloned() {
            self.on_dial_packet(&key, packet, now);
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

    fn on_dial_packet(&mut self, key: &Key, packet: &[u8], now: Time) {
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
        let Some(c) = &mut d.current else { return };
        let (id, from) = (c.attempt.id(), c.remote);
        match c.attempt.receive(packet, now) {
            Ok(Some(e)) => {
                // Confirms the last packets. If this gets lost, the peer repeats them
                // for a while, without any effect.
                while let Some(p) = c.attempt.poll(now) {
                    self.outgoing.push_back((from, p));
                }
                d.current = None;
                let standing = e.standing;
                if self.on_established(key.clone(), id, from, e, now).is_some() {
                    self.resolve(key, |r| r.on_completed(id, standing), now);
                } else {
                    self.on_attempt_failed(key, id, now);
                }
            }
            Ok(None) => {}
            Err(_) => {
                d.current = None;
                self.on_attempt_failed(key, id, now);
            }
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

    /// How packets of a connection that is in use currently reach the peer.
    pub fn route(&self, id: ConnectionId) -> Option<Route> {
        Some(match self.connections.get(&id)?.conn.remote() {
            // Relays stay while there are connections through them.
            Remote::Relayed { relay, .. } => Route::Relay(self.relays.get(&relay)?.addr.node),
            Remote::Udp(addr) | Remote::Stream { addr, .. } => Route::Direct(addr),
        })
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
            let remote = e.conn.remote();
            let link = match relay_of(&remote) {
                Some(i) => self.relays.get(&i).and_then(|h| h.relay.link()),
                None => Some(remote),
            };
            if link.is_some_and(|l| !is_free(&l)) {
                // Stays queued until the link is free.
                self.blocked.push(id);
                continue;
            }
            if let Some(p) = e.conn.poll(now) {
                self.ready.push_back(id);
                return Some((remote, p));
            }
            e.queued = false;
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
        let link = self.relays.get(&relay)?.relay.link()?;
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
        let mut wakeup = e.conn.next_wakeup().into_iter().chain(flush).chain(e.quiet_at).min();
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
        self.ready.extend(self.blocked.drain(..));
    }

    pub fn next_wakeup(&self) -> Time {
        let relays = self.relays.values().filter_map(|h| h.relay.next_wakeup());
        let listener = self.listener.as_ref().and_then(Listener::next_wakeup);
        let ready = (!self.ready.is_empty() || !self.outgoing.is_empty()).then_some(Time::ZERO);
        let timer = self.timers.first().map(|(at, _)| *at);
        let others = [listener, self.peers_due, timer, ready].into_iter().flatten();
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
) -> Result<handshake::Config, Error> {
    handshake::Config::new(key.clone(), Purpose::EndToEnd, protocol)?
        .with_params(&settings.encode())
}

#[cfg(test)]
mod tests;

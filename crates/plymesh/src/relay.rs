//! This node's connection to a relay, without I/O or a clock.
//!
//! UDP is tried first. If there is no answer, TCP is tried as well, and whichever works
//! first is used. After an interruption everything starts again, and because the relay
//! assigns the same addresses, connections to other nodes just continue.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{
    self, Candidate, Document, FromRelay, Refusal, ToRelay, Transport, close, split,
};
use plymesh_proto::handshake::{Config, Purpose};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::session::{Event, PathId, Session, destination};
use plymesh_proto::{Error, RelayAddress, Time};

use crate::addr::Access;
use crate::nics::Nics;

/// Time UDP has before TCP is tried, too.
const UDP_HEAD_START: Duration = Duration::from_secs(1);
/// Between trying several addresses of the same relay.
const STAGGER: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ADDRESSES: usize = 4;
/// Requests are repeated until they are answered.
const RESEND: Duration = Duration::from_millis(500);
/// Lookups of nodes that are not connected are repeated less often.
const LOOKUP_AGAIN: Duration = Duration::from_secs(1);
/// After the relay refused one registration, for example because it was full.
const REGISTER_AGAIN: Duration = Duration::from_secs(30);
/// The relay forgets nodes it does not hear from for a minute.
const PING_INTERVAL: Duration = Duration::from_secs(15);
/// While waiting for the answer.
const PING_AGAIN: Duration = Duration::from_secs(1);
const MAX_PINGS: u32 = 4;
/// After this many, other network interfaces are tried, too.
const PINGS_BEFORE_MOVING: u32 = 2;
const MIN_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(15);

/// Something only the I/O layer can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// Find the IP addresses of the relay's host names.
    Resolve,
    ConnectTcp(SocketAddr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Registered. Connections through this relay can continue.
    Online,
    Offline,
    /// The relay sees this node at another address than before.
    Observed,
    Refused,
    /// A node that was looked up is connected to the relay.
    Found {
        node: NodeId,
        local: RelayAddress,
        peer: RelayAddress,
    },
}

struct Registration {
    access: Access,
    request: u32,
    /// When to send the request (again).
    due: Option<Time>,
    address: Option<RelayAddress>,
    refused: Option<Refusal>,
}

/// A way to the relay over a network interface that is not in use. The relay tells which
/// address it sees there, and the session can move there if necessary.
struct Other {
    remote: Remote,
    observed: Option<Candidate>,
    next_ping: Time,
    /// Without an answer.
    pings: u32,
}

struct Online {
    remote: Remote,
    others: Vec<Other>,
    /// The session has moved to another interface, and the relay did not confirm it yet.
    moving: bool,
    session: Session,
    path: PathId,
    /// Requests for each registered address, and when to repeat them.
    lookups: HashMap<u32, (NodeId, RelayAddress, Time)>,
    next_ping: Time,
    /// Without an answer.
    pings: u32,
    announced: bool,
    /// This node's address as the relay sees it.
    observed: Option<Candidate>,
}

enum State {
    Waiting {
        until: Time,
    },
    Resolving {
        until: Time,
    },
    Connecting {
        started: Time,
        /// Not tried yet.
        ways: VecDeque<Remote>,
        next_way: Time,
        addrs: Vec<SocketAddr>,
        /// Of these, how many were tried over TCP.
        tcp: usize,
        next_tcp: Time,
    },
    Online(Box<Online>),
}

pub struct Relay {
    node: NodeId,
    config: Config,
    nics: Arc<Nics>,
    registrations: Vec<Registration>,
    state: State,
    attempts: Vec<(Remote, Attempt)>,
    /// Nodes to find.
    wanted: Vec<NodeId>,
    failures: u32,
    next_request: u32,
    tasks: VecDeque<Task>,
    changes: VecDeque<Change>,
    outgoing: VecDeque<(Remote, Vec<u8>)>,
    /// TCP connections that are no longer needed.
    unused: Vec<Remote>,
}

impl Relay {
    pub fn new(
        key: Arc<SecretKey>,
        node: NodeId,
        access: Vec<Access>,
        nics: Arc<Nics>,
        now: Time,
    ) -> Result<Self, Error> {
        let registrations = access.into_iter().map(|access| Registration {
            access,
            request: 0,
            due: None,
            address: None,
            refused: None,
        });
        Ok(Self {
            node,
            config: Config::new(key, Purpose::Relay, control::RELAY_PROTOCOL)?,
            nics,
            registrations: registrations.collect(),
            state: State::Waiting { until: now },
            attempts: Vec::new(),
            wanted: Vec::new(),
            failures: 0,
            next_request: 0,
            tasks: VecDeque::new(),
            changes: VecDeque::new(),
            outgoing: VecDeque::new(),
            unused: Vec::new(),
        })
    }

    /// Where to send packets that the relay shall pass on.
    pub fn link(&self) -> Option<Remote> {
        match &self.state {
            State::Online(o) if o.announced => Some(o.remote),
            _ => None,
        }
    }

    /// Where packets from this node's UDP sockets seem to come from.
    pub fn observed(&self) -> Vec<SocketAddr> {
        let State::Online(o) = &self.state else { return Vec::new() };
        let first = o.observed.filter(|_| o.remote.is_udp());
        let all = first.into_iter().chain(o.others.iter().filter_map(|w| w.observed));
        all.filter(|c| c.transport == Transport::Udp).map(|c| c.addr).collect()
    }

    pub fn is_online(&self) -> bool {
        self.link().is_some()
    }

    /// Why the relay does not let this node in, if it is connected but was refused.
    pub fn refusal(&self) -> Option<Refusal> {
        if self.registrations.iter().any(|r| r.address.is_some()) {
            return None;
        }
        self.registrations.iter().find_map(|r| r.refused)
    }

    pub fn has_address(&self, address: RelayAddress) -> bool {
        self.registrations.iter().any(|r| r.address == Some(address))
    }

    pub fn owns(&self, remote: &Remote) -> bool {
        let attempt = || self.attempts.iter().any(|(r, _)| r == remote);
        let online =
            |o: &Online| o.remote == *remote || o.others.iter().any(|w| w.remote == *remote);
        matches!(&self.state, State::Online(o) if online(o)) || attempt()
    }

    pub fn next_task(&mut self) -> Option<Task> {
        self.tasks.pop_front()
    }

    pub fn next_change(&mut self) -> Option<Change> {
        self.changes.pop_front()
    }

    pub fn take_unused(&mut self) -> Vec<Remote> {
        std::mem::take(&mut self.unused)
    }

    // Connecting

    pub fn on_resolved(&mut self, mut addrs: Vec<SocketAddr>, now: Time) {
        if !matches!(self.state, State::Resolving { .. }) {
            return;
        }
        addrs.truncate(MAX_ADDRESSES);
        if addrs.is_empty() {
            return self.fail(now);
        }
        let ways = self.nics.all_ways(addrs.iter().copied()).into();
        let next_tcp = now + UDP_HEAD_START;
        self.state =
            State::Connecting { started: now, ways, next_way: now, addrs, tcp: 0, next_tcp };
    }

    pub fn on_tcp_connected(&mut self, remote: Remote, now: Time) {
        match self.state {
            State::Connecting { .. } => self.start_attempt(remote, now),
            _ => self.unused.push(remote),
        }
    }

    fn start_attempt(&mut self, remote: Remote, now: Time) {
        if let Ok(a) = Attempt::connect(self.config.clone(), self.node, now) {
            self.attempts.push((remote, a));
        }
    }

    /// A TCP connection ended.
    pub fn on_disconnected(&mut self, remote: &Remote, now: Time) {
        self.attempts.retain(|(r, _)| r != remote);
        if matches!(&self.state, State::Online(o) if o.remote == *remote) {
            self.fail(now);
        }
        self.unused.retain(|r| r != remote);
    }

    /// Sets the network interfaces to use. The session moves if the one in use is gone.
    pub fn set_nics(&mut self, nics: Arc<Nics>, now: Time) {
        self.nics = nics;
        self.attempts.retain(|(r, _)| self.nics.has_socket_of(r));
        match &mut self.state {
            State::Connecting { ways, addrs, .. } => {
                ways.retain(|r| self.nics.has_socket_of(r));
                for r in self.nics.all_ways(addrs.iter().copied()) {
                    let tried = self.attempts.iter().any(|(known, _)| *known == r);
                    if !tried && !ways.contains(&r) {
                        ways.push_back(r);
                    }
                }
            }
            State::Online(o) => {
                let ways = o.remote.addr().filter(|_| o.remote.is_udp());
                let ways = ways.map_or(Vec::new(), |a| self.nics.ways(a));
                o.others.retain(|w| ways.contains(&w.remote));
                for remote in ways {
                    if remote != o.remote && !o.others.iter().any(|w| w.remote == remote) {
                        o.others.push(Other { remote, observed: None, next_ping: now, pings: 0 });
                    }
                }
                if self.nics.has_socket_of(&o.remote) {
                    return;
                }
                match o.others.first().map(|w| w.remote) {
                    Some(to) => self.use_way(to, now),
                    None => self.retry_at(now),
                }
            }
            _ => {}
        }
    }

    /// Continues the session over another interface. The relay notices this when it gets
    /// packets from there, and then asks whether they are genuine.
    fn use_way(&mut self, to: Remote, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        let Some(i) = o.others.iter().position(|w| w.remote == to) else { return };
        let new = o.others.swap_remove(i);
        let old = std::mem::replace(&mut o.remote, new.remote);
        let observed = std::mem::replace(&mut o.observed, new.observed);
        if self.nics.has_socket_of(&old) {
            let next_ping = now + PING_INTERVAL;
            o.others.push(Other { remote: old, observed, next_ping, pings: 0 });
        }
        (o.moving, o.pings, o.next_ping) = (true, 0, now);
        self.changes.push_back(Change::Observed);
    }

    /// Tries again after some time, which grows with every failure in a row.
    fn fail(&mut self, now: Time) {
        let backoff = (MIN_BACKOFF * (1 << self.failures.min(8))).min(MAX_BACKOFF);
        self.failures += 1;
        self.retry_at(now + backoff);
    }

    fn retry_at(&mut self, until: Time) {
        let attempts = std::mem::take(&mut self.attempts).into_iter().map(|(r, _)| r);
        self.unused.extend(attempts.filter(|r| matches!(r, Remote::Stream { .. })));
        if let State::Online(o) = std::mem::replace(&mut self.state, State::Waiting { until }) {
            if matches!(o.remote, Remote::Stream { .. }) {
                self.unused.push(o.remote);
            }
            if o.announced {
                self.changes.push_back(Change::Offline);
            }
        }
    }

    fn on_connected(&mut self, remote: Remote, mut session: Session, now: Time) {
        let Ok(path) = session.open_path() else { return self.fail(now) };
        self.attempts.retain(|(r, _)| *r != remote);
        let others = std::mem::take(&mut self.attempts).into_iter().map(|(r, _)| r);
        self.unused.extend(others.filter(|r| matches!(r, Remote::Stream { .. })));
        for r in &mut self.registrations {
            self.next_request += 1;
            (r.request, r.due, r.refused) = (self.next_request, Some(now), None);
        }
        let ways = remote.addr().filter(|_| remote.is_udp());
        let ways = ways.map_or(Vec::new(), |a| self.nics.ways(a));
        let others = ways.into_iter().filter(|r| *r != remote);
        let others =
            others.map(|remote| Other { remote, observed: None, next_ping: now, pings: 0 });
        self.state = State::Online(Box::new(Online {
            remote,
            others: others.collect(),
            moving: false,
            session,
            path,
            lookups: HashMap::new(),
            next_ping: now + PING_INTERVAL,
            pings: 0,
            announced: false,
            observed: None,
        }));
    }

    // Lookups

    /// Searches until the node was found or [`forget`](Self::forget) is called.
    pub fn find(&mut self, node: NodeId, now: Time) {
        if !self.wanted.contains(&node) {
            self.wanted.push(node);
        }
        self.start_lookups(now);
    }

    pub fn forget(&mut self, node: &NodeId) {
        self.wanted.retain(|n| n != node);
        if let State::Online(o) = &mut self.state {
            o.lookups.retain(|_, (n, ..)| n != node);
        }
    }

    fn start_lookups(&mut self, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        for node in &self.wanted {
            for address in self.registrations.iter().filter_map(|r| r.address) {
                if !o.lookups.values().any(|(n, from, _)| n == node && *from == address) {
                    self.next_request += 1;
                    o.lookups.insert(self.next_request, (*node, address, now));
                }
            }
        }
    }

    // Packets

    /// Processes a packet from the relay that is not for another session.
    pub fn receive(&mut self, remote: Remote, packet: &[u8], now: Time) {
        if let State::Online(o) = &mut self.state {
            if destination(packet) == Some(o.session.local_id()) {
                return self.on_session_packet(remote, packet, now);
            }
            if o.session.on_reset(packet) {
                // The relay restarted. It is certainly there, so do not wait.
                return self.retry_at(now);
            }
        }
        let Some((_, a)) = self.attempts.iter_mut().find(|(r, _)| *r == remote) else { return };
        match a.receive(packet, now) {
            Ok(Some(e)) => {
                // Lets the relay know that its last packets arrived.
                while let Some(p) = a.poll(now) {
                    self.outgoing.push_back((remote, p));
                }
                self.on_connected(remote, e.session, now);
            }
            Ok(None) => {}
            Err(_) => {
                self.attempts.retain(|(r, _)| *r != remote);
            }
        }
    }

    fn on_session_packet(&mut self, from: Remote, packet: &[u8], now: Time) {
        let State::Online(o) = &mut self.state else { return };
        let Ok(received) = o.session.open(packet, now) else {
            if o.session.is_closed(now) {
                self.retry_at(now);
            }
            return;
        };
        if from != o.remote {
            // Something works there, unlike here. What the relay sends is only a question
            // whether to move the session.
            if o.pings < PINGS_BEFORE_MOVING || !o.others.iter().any(|w| w.remote == from) {
                return;
            }
            self.use_way(from, now);
        } else if o.pings > 0 && !o.moving {
            o.pings = 0;
            o.next_ping = now + PING_INTERVAL;
        }
        match received.event {
            Event::Closed(close::REPLACED) => {
                // Another program uses the same key. Do not take turns quickly.
                self.failures = self.failures.max(5);
                self.fail(now);
            }
            Event::Closed(_) => self.fail(now),
            Event::Data(data) => {
                if let Ok(Some(msg)) = FromRelay::decode(&data) {
                    self.on_message(msg, now);
                }
            }
            _ => {}
        }
    }

    fn on_message(&mut self, msg: FromRelay, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        match msg {
            FromRelay::Registered { request, address, observed, .. } => {
                let waiting = |r: &&mut Registration| r.request == request && r.due.is_some();
                let Some(r) = self.registrations.iter_mut().find(waiting) else { return };
                (r.due, r.address, r.refused) = (None, Some(address), None);
                self.failures = 0;
                o.observed = Some(observed);
                if !o.announced {
                    o.announced = true;
                    self.changes.push_back(Change::Online);
                }
                self.start_lookups(now);
            }
            FromRelay::Found { request, address } => {
                let Some((node, local, _)) = o.lookups.get(&request).copied() else { return };
                if let Some(peer) = address {
                    self.forget(&node);
                    self.changes.push_back(Change::Found { node, local, peer });
                } else if let Some((_, _, due)) = o.lookups.get_mut(&request) {
                    *due = now + LOOKUP_AGAIN;
                }
            }
            FromRelay::Refused { request, reason } => {
                o.lookups.remove(&request);
                if let Some(r) = self.registrations.iter_mut().find(|r| r.request == request) {
                    // The relay remembers its answer to this request.
                    self.next_request += 1;
                    r.request = self.next_request;
                    (r.refused, r.due) = (Some(reason), Some(now + REGISTER_AGAIN));
                    self.changes.push_back(Change::Refused);
                }
            }
            FromRelay::Removed { address, reason } => {
                o.lookups.retain(|_, (_, from, _)| *from != address);
                for r in self.registrations.iter_mut().filter(|r| r.address == Some(address)) {
                    self.next_request += 1;
                    (r.request, r.address) = (self.next_request, None);
                    (r.refused, r.due) = (Some(reason), Some(now));
                    self.changes.push_back(Change::Refused);
                }
            }
            FromRelay::Ping { nonce } => {
                let moving = o.moving;
                self.send(&ToRelay::Pong { nonce }, now);
                if moving {
                    // The answer to this tells that the relay has accepted it.
                    self.send(&ToRelay::Ping { nonce: nonce_of(None) }, now);
                }
            }
            FromRelay::Pong { nonce, observed } => {
                let old = if nonce == nonce_of(None) {
                    if std::mem::take(&mut o.moving) {
                        (o.pings, o.next_ping) = (0, now + PING_INTERVAL);
                        if o.announced {
                            self.changes.push_back(Change::Online);
                        }
                    }
                    o.observed.replace(observed)
                } else {
                    let socket = |w: &&mut Other| nonce_of(Some(&w.remote)) == nonce;
                    let Some(w) = o.others.iter_mut().find(socket) else { return };
                    w.pings = 0;
                    w.next_ping = now + PING_INTERVAL;
                    w.observed.replace(observed)
                };
                if o.announced && old != Some(observed) {
                    self.changes.push_back(Change::Observed);
                }
            }
            FromRelay::Accepted { .. } => {}
        }
    }

    fn send(&mut self, msg: &ToRelay, now: Time) {
        if let State::Online(o) = &self.state {
            self.send_to(o.remote, msg, now);
        }
    }

    fn send_to(&mut self, to: Remote, msg: &ToRelay, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        if let Some(p) = msg.encode().ok().and_then(|m| o.session.seal(o.path, &m, now).ok()) {
            self.outgoing.push_back((to, p));
        }
    }

    /// Connections get no answers, maybe because the relay is unreachable.
    pub fn check(&mut self, now: Time) {
        if let State::Online(o) = &mut self.state
            && o.pings == 0
        {
            // Not more often than while waiting for an answer.
            o.next_ping =
                o.next_ping.min(now.max(o.next_ping.saturating_sub(PING_INTERVAL) + PING_AGAIN));
        }
    }

    /// Leaves the relay.
    pub fn close(&mut self, now: Time) {
        if let State::Online(o) = &mut self.state {
            o.session.close(0);
            if let Ok(Some(p)) = o.session.poll(o.path, now) {
                self.outgoing.push_back((o.remote, p));
            }
        }
        self.retry_at(Time::MAX);
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Waiting { until: Time::MAX })
    }

    /// Whether nothing is left to do after [`close`](Self::close).
    pub fn is_finished(&self) -> bool {
        self.is_closed() && self.unused.is_empty() && self.outgoing.is_empty()
    }

    /// Next packet to send. Call until it returns `None`, after every change and at
    /// [`next_wakeup`](Self::next_wakeup).
    pub fn poll(&mut self, now: Time) -> Option<(Remote, Vec<u8>)> {
        self.on_timers(now);
        if let Some(p) = self.outgoing.pop_front() {
            return Some(p);
        }
        for (remote, a) in &mut self.attempts {
            if let Some(p) = a.poll(now) {
                return Some((*remote, p));
            }
        }
        if let State::Online(o) = &mut self.state
            && let Ok(Some(p)) = o.session.poll(o.path, now)
        {
            return Some((o.remote, p));
        }
        None
    }

    fn on_timers(&mut self, now: Time) {
        match &mut self.state {
            State::Waiting { until } if now >= *until => {
                self.state = State::Resolving { until: now + CONNECT_TIMEOUT };
                self.tasks.push_back(Task::Resolve);
            }
            State::Resolving { until } if now >= *until => self.fail(now),
            State::Connecting { started, ways, addrs, tcp, next_way, next_tcp } => {
                if now >= *started + CONNECT_TIMEOUT {
                    return self.fail(now);
                }
                let mut start = Vec::new();
                while now >= *next_way
                    && let Some(r) = ways.pop_front()
                {
                    start.push(r);
                    *next_way = now + STAGGER;
                }
                while now >= *next_tcp
                    && let Some(a) = addrs.get(*tcp).copied()
                {
                    self.tasks.push_back(Task::ConnectTcp(a));
                    *tcp += 1;
                    *next_tcp = now + STAGGER;
                }
                start.into_iter().for_each(|r| self.start_attempt(r, now));
            }
            State::Online(_) => self.on_online_timers(now),
            _ => {}
        }
    }

    fn on_online_timers(&mut self, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        if o.session.is_closed(now) {
            return self.retry_at(now);
        }
        let mut messages = Vec::new();
        for r in self.registrations.iter_mut().filter(|r| r.due.is_some_and(|at| now >= at)) {
            r.due = Some(now + RESEND);
            let request = r.request;
            match &r.access {
                Access::Listed => {
                    messages.push(ToRelay::Register { request, access: control::Access::Listed });
                }
                Access::Token(t) => {
                    let access = control::Access::Token(t.clone().into_bytes());
                    messages.push(ToRelay::Register { request, access });
                }
                Access::Certificate(c) => {
                    messages.extend(split(request, Document::Certificate, c).unwrap_or_default());
                }
            }
        }
        for (request, (node, from, due)) in &mut o.lookups {
            if now >= *due {
                *due = now + RESEND;
                messages.push(ToRelay::Lookup { request: *request, from: *from, node: *node });
            }
        }
        if now >= o.next_ping {
            if o.pings == MAX_PINGS {
                // It may be reachable in another way.
                return self.retry_at(now);
            }
            o.pings += 1;
            o.next_ping = now + PING_AGAIN;
            messages.push(ToRelay::Ping { nonce: nonce_of(None) });
            if o.pings == PINGS_BEFORE_MOVING {
                o.others.iter_mut().for_each(|w| w.next_ping = now);
            }
        }
        let mut pings = Vec::new();
        for w in o.others.iter_mut().filter(|w| now >= w.next_ping) {
            // Soon again if it was just lost, but this way may also lead nowhere.
            w.next_ping = now + (PING_AGAIN * (1 << w.pings.min(4))).min(PING_INTERVAL);
            w.pings += 1;
            if w.pings > MAX_PINGS && w.observed.take().is_some() {
                self.changes.push_back(Change::Observed);
            }
            pings.push(w.remote);
        }
        messages.iter().for_each(|m| self.send(m, now));
        for to in pings {
            self.send_to(to, &ToRelay::Ping { nonce: nonce_of(Some(&to)) }, now);
        }
    }

    pub fn next_wakeup(&self) -> Option<Time> {
        if !self.outgoing.is_empty() {
            return Some(Time::ZERO);
        }
        let attempts = self.attempts.iter().map(|(_, a)| a.next_wakeup()).min();
        let state = match &self.state {
            State::Waiting { until } | State::Resolving { until } => Some(*until),
            State::Connecting { started, ways, addrs, tcp, next_way, next_tcp } => {
                let way = (!ways.is_empty()).then_some(*next_way);
                let tcp = (*tcp < addrs.len()).then_some(*next_tcp);
                [Some(*started + CONNECT_TIMEOUT), way, tcp].into_iter().flatten().min()
            }
            State::Online(o) => {
                let registrations = self.registrations.iter().filter_map(|r| r.due);
                let lookups = o.lookups.values().map(|(_, _, due)| *due);
                registrations
                    .chain(lookups)
                    .chain(o.session.next_wakeup())
                    .chain([o.next_ping])
                    .chain(o.others.iter().map(|w| w.next_ping))
                    .min()
            }
        };
        state.into_iter().chain(attempts).min().filter(|at| *at < Time::MAX)
    }
}

/// Tells apart what the relay sees at each socket: zero is for the one in use.
fn nonce_of(remote: Option<&Remote>) -> u64 {
    remote.map_or(0, |r| 1 + r.socket().map_or(0, |s| 1 + u64::from(s)))
}

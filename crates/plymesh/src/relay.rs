//! This node's connection to a relay, without I/O or a clock.
//!
//! UDP is tried first. If there is no answer, TCP is tried as well and then WebSocket, and
//! whichever works first is used. If there is an HTTP proxy, it is tried together with
//! WebSocket, even if the names of the relay cannot be resolved. After an interruption everything starts again, and
//! because the relay assigns the same addresses, connections to other nodes just continue.
//!
//! Without UDP, nodes cannot find direct paths, and a lost TCP packet holds up all others.
//! So while the session uses something else, UDP is tried again and again, and the session
//! moves there without an interruption.
//!
//! Some NATs spread the packets of a node over several public addresses. To find them, a
//! few packets are sent to the relay from other ports, and it tells where they came from.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{
    self, Candidate, Document, FromRelay, Limit, Refusal, ToRelay, Transport, close, feature,
    padding_for, split,
};
use plymesh_proto::handshake::{Config, Established, Purpose};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::session::{Event, PathId, Session, destination};
use plymesh_proto::{Error, MAX_PACKET, RelayAddress, Time};

use crate::addr::Access;
use crate::nics::Nics;

mod ways;

pub use ways::Address;
use ways::Extra;

/// Time UDP has before TCP is tried, too, and TCP before WebSocket.
const HEAD_START: Duration = Duration::from_secs(1);
/// Between trying several addresses of the same relay.
const STAGGER: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The time for UDP if everything else has failed already.
const UDP_TIMEOUT: Duration = Duration::from_secs(4);
/// The same for an answer on a connection that was made. Some networks let them be made,
/// but nothing arrives.
const STREAM_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ADDRESSES: usize = 4;
/// Requests are repeated until they are answered.
const RESEND: Duration = Duration::from_millis(500);
/// Lookups of nodes that are not connected are repeated less often.
const LOOKUP_AGAIN: Duration = Duration::from_secs(1);
/// After a long time.
const MAX_LOOKUP_PAUSE: Duration = Duration::from_secs(60);
/// After the relay refused one registration, for example because it was full.
const REGISTER_AGAIN: Duration = Duration::from_secs(30);
/// The same for guests. Their host may come a moment later.
const GUEST_AGAIN: Duration = Duration::from_secs(2);
const MAX_GUEST_PAUSE: Duration = Duration::from_secs(60);
/// Before trying a credential again that has expired, which only helps if that was a mistake.
const EXPIRED_AGAIN: Duration = Duration::from_secs(600);
/// The relay may have to ask someone else before it answers.
const MAX_CREDENTIAL_RESEND: Duration = Duration::from_secs(2);
/// The relay forgets nodes it does not hear from for a minute.
const PING_INTERVAL: Duration = Duration::from_secs(15);
/// While waiting for the answer.
const PING_AGAIN: Duration = Duration::from_secs(1);
const MAX_PINGS: u32 = 4;
/// After this many, other network interfaces are tried, too.
const PINGS_BEFORE_MOVING: u32 = 2;
/// Between attempts to return to UDP, once several have failed.
const UDP_INTERVAL: Duration = Duration::from_secs(60);
/// Before the first attempt if UDP has just failed, doubled each time.
const MIN_UDP_PAUSE: Duration = Duration::from_secs(30);
const MAX_UDP_PAUSE: Duration = Duration::from_secs(600);
/// Packets from other ports that look for public addresses, and how often. With two
/// addresses, one of them remains unknown once in 256 times.
const SCOUTS: usize = 4;
const SCOUT_ROUNDS: u32 = 2;
const SCOUT_PAUSE: Duration = Duration::from_secs(1);
/// Before looking again, if the address changes often.
const SCOUT_AGAIN: Duration = Duration::from_secs(60);
const MAX_PUBLIC: usize = 4;
const MIN_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(15);

/// Something only the I/O layer can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// Find the IP addresses of the relay's host names.
    Resolve,
    ConnectTcp(SocketAddr),
    ConnectWebSocket(SocketAddr),
    /// The same through a proxy, given the position in the list of the relay's hosts.
    ConnectByProxy(usize),
    /// Send each of these packets from a port that is not used for anything else, on the
    /// same network interface. Answers to them arrive elsewhere.
    SendFromNewPorts(Remote, Vec<Vec<u8>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Registered. Connections through this relay can continue.
    Online,
    Offline,
    /// The relay sees this node at another address than before.
    Observed,
    /// The answer to [`Relay::ask_for_port`].
    Port(SocketAddr),
    Refused,
    /// The relay has said whether guests may come.
    Hosting,
    /// A node that was looked up is not there.
    Missing,
    /// This node has other addresses there, or packets from them take another way.
    Addresses,
    /// How much this node may send from one of its addresses.
    Limited {
        local: RelayAddress,
        limit: Limit,
    },
    /// A node that was looked up is connected to the relay.
    Found {
        node: NodeId,
        local: RelayAddress,
        peer: RelayAddress,
    },
}

/// What a registration is for.
#[derive(Clone, PartialEq, Eq)]
enum Reason {
    /// Others can reach this node.
    Own(Access),
    /// Only to reach this one, which lets everybody do that.
    Guest(NodeId),
}

/// Lets others reach this node that have no access to the relay.
struct Hosting {
    request: u32,
    due: Option<Time>,
    on: bool,
    answer: Option<Result<(), Refusal>>,
}

struct Registration {
    reason: Reason,
    request: u32,
    /// When to send the request (again).
    due: Option<Time>,
    address: Option<RelayAddress>,
    refused: Option<Refusal>,
    /// Since when it has been refused, for guests.
    failing: Option<Time>,
    /// How often the request was sent.
    tries: u32,
    hosting: Option<Hosting>,
}

impl Registration {
    fn new(reason: Reason) -> Self {
        let (due, address, refused, hosting) = (None, None, None, None);
        Self { reason, request: 0, due, address, refused, failing: None, tries: 0, hosting }
    }

    fn is_own(&self) -> bool {
        matches!(self.reason, Reason::Own(_))
    }

    /// The relay has answered.
    fn is_settled(&self) -> bool {
        self.address.is_some() || self.refused.is_some()
    }

    /// Whether this is the way to look for a node.
    fn leads_to(&self, node: &NodeId) -> bool {
        match &self.reason {
            Reason::Own(_) => true,
            Reason::Guest(host) => host == node,
        }
    }

    /// The relay remembers its answer to a request, so each needs its own number.
    fn restart(&mut self, next_request: &mut u32, due: Time) {
        *next_request += 1;
        (self.request, self.due, self.tries) = (*next_request, Some(due), 0);
    }

    fn is_expired(&self) -> bool {
        self.refused == Some(Refusal::CredentialExpired)
    }
}

/// A revocation list that the relay should know.
struct Upload {
    list: Vec<u8>,
    request: u32,
    due: Time,
}

/// A way to the relay over UDP that is not in use, because the session uses another network
/// interface or no UDP at all. The relay tells which address it sees there, and the session
/// can move there.
struct Other {
    remote: Remote,
    observed: Option<Candidate>,
    next_ping: Time,
    /// Without an answer.
    pings: u32,
}

/// The search for the public addresses of the NAT that a socket is behind.
struct Scouting {
    to: Remote,
    /// The first one is that of the socket itself.
    found: Vec<IpAddr>,
    started: Time,
    /// Still to come, and when.
    rounds: u32,
    next: Time,
}

struct Lookup {
    node: NodeId,
    /// The address of this node.
    from: RelayAddress,
    due: Time,
    /// It was not there the last time.
    is_missing: bool,
}

struct Online {
    remote: Remote,
    /// Where to try UDP, unless nobody knows the relay's address.
    addr: Option<SocketAddr>,
    others: Vec<Other>,
    /// Those of them with addresses of their own.
    extras: Vec<Extra>,
    /// The relay supports that.
    knows_ways: bool,
    /// The same for credentials.
    knows_credentials: bool,
    /// The session has moved to another way, and the relay did not confirm it yet.
    moving: bool,
    /// A TCP connection that is no longer in use. The relay closes it when everything it
    /// has sent there was delivered.
    leaving: Option<Remote>,
    /// Since when the session uses UDP or not.
    since: Time,
    session: Session,
    path: PathId,
    /// Requests for each registered address, and when to repeat them.
    lookups: HashMap<u32, Lookup>,
    next_ping: Time,
    /// Without an answer.
    pings: u32,
    announced: bool,
    /// This node's address as the relay sees it.
    observed: Option<Candidate>,
    /// For each socket.
    scouting: Vec<Scouting>,
}

impl Online {
    /// The address of this node on each way over UDP.
    fn seen(&self) -> impl Iterator<Item = (Remote, SocketAddr)> {
        let own = self.observed.filter(|_| self.remote.is_udp()).map(|c| (self.remote, c));
        let others = self.others.iter().filter_map(|w| Some((w.remote, w.observed?)));
        let all = own.into_iter().chain(others);
        all.filter(|(_, c)| c.transport == Transport::Udp).map(|(r, c)| (r, c.addr))
    }

    /// Looks for further public addresses of sockets for which this was not done yet.
    fn scout(&mut self, now: Time) {
        for (to, addr) in self.seen().collect::<Vec<_>>() {
            // With IPv6, there is usually no NAT.
            if !addr.is_ipv4() {
                continue;
            }
            match self.scouting.iter_mut().find(|s| s.to.socket() == to.socket()) {
                Some(s) if s.found[0] == addr.ip() => {}
                Some(s) => {
                    // Probably another network, unless this one is known already.
                    match s.found.iter().position(|ip| *ip == addr.ip()) {
                        Some(i) => s.found.swap(0, i),
                        None => s.found = vec![addr.ip()],
                    }
                    (s.rounds, s.next) = (SCOUT_ROUNDS, now.max(s.started + SCOUT_AGAIN));
                }
                None => self.scouting.push(Scouting {
                    to,
                    found: vec![addr.ip()],
                    started: now,
                    rounds: SCOUT_ROUNDS,
                    next: now,
                }),
            }
        }
    }
}

enum State {
    Waiting {
        until: Time,
    },
    Resolving {
        until: Time,
        /// When to start without an answer.
        proxy_at: Time,
    },
    Connecting {
        started: Time,
        /// When to give up.
        until: Time,
        /// Not tried yet.
        ways: VecDeque<Remote>,
        next_way: Time,
        /// Empty if they are not known (yet), and only the proxy is left.
        addrs: Vec<SocketAddr>,
        /// Connections to make, in order.
        streams: VecDeque<(Time, Task)>,
    },
    Online(Box<Online>),
}

pub struct Relay {
    node: NodeId,
    config: Config,
    nics: Arc<Nics>,
    /// Look for further public addresses, which only direct paths need.
    pub scouts: bool,
    registrations: Vec<Registration>,
    /// Sent one after another once there is a registration with a permit.
    uploads: Vec<Upload>,
    /// Whether guests may come.
    hosts: bool,
    /// Nodes to visit as a guest if there is no other way.
    visited: Vec<NodeId>,
    state: State,
    attempts: Vec<(Remote, Attempt)>,
    /// Nodes to look for, and since when.
    wanted: Vec<(NodeId, Time)>,
    failures: u32,
    /// TCP and WebSocket connections that are being made.
    opening: usize,
    /// When the newest of them was made.
    opened: Time,
    /// The last session needed something other than UDP, so do not wait for UDP next time.
    without_udp: bool,
    /// Hosts to reach through the proxy, if there is one.
    proxied: usize,
    /// The names of the relay are being resolved.
    resolving: bool,
    /// How long to leave UDP alone, if it did not work for long the last time.
    udp_pause: Duration,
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
        proxied: usize,
        now: Time,
    ) -> Result<Self, Error> {
        Ok(Self {
            node,
            config: Config::new(key, Purpose::Relay, control::RELAY_PROTOCOL)?
                .with_params(&feature::encode(&[feature::LIMITS]))?,
            nics,
            scouts: true,
            registrations: access.into_iter().map(|a| Registration::new(Reason::Own(a))).collect(),
            uploads: Vec::new(),
            hosts: false,
            visited: Vec::new(),
            state: State::Waiting { until: now },
            attempts: Vec::new(),
            wanted: Vec::new(),
            failures: 0,
            opening: 0,
            opened: Time::ZERO,
            without_udp: false,
            proxied: proxied.min(MAX_ADDRESSES),
            resolving: false,
            udp_pause: Duration::ZERO,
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

    /// The same for packets from one of the node's addresses.
    pub fn link_of(&self, local: RelayAddress) -> Option<Remote> {
        match &self.state {
            State::Online(o) if o.announced => Some(o.link_of(local)),
            _ => None,
        }
    }

    /// Where packets from this node's UDP sockets seem to come from.
    pub fn observed(&self) -> Vec<SocketAddr> {
        let State::Online(o) = &self.state else { return Vec::new() };
        o.seen().map(|(_, addr)| addr).collect()
    }

    /// Where else they may seem to come from for others than the relay, if the NAT has
    /// several addresses and keeps the port.
    pub fn alternatives(&self) -> Vec<SocketAddr> {
        let State::Online(o) = &self.state else { return Vec::new() };
        let mut out = Vec::new();
        for (to, addr) in o.seen() {
            let same = |s: &&Scouting| s.to.socket() == to.socket();
            let found = o.scouting.iter().find(same).into_iter().flat_map(|s| &s.found);
            let others = found.filter(|ip| **ip != addr.ip());
            out.extend(others.map(|ip| SocketAddr::new(*ip, addr.port())));
        }
        out
    }

    pub fn is_online(&self) -> bool {
        self.link().is_some()
    }

    /// Why the relay does not let this node in, if it is connected but was refused.
    pub fn refusal(&self) -> Option<Refusal> {
        let mut own = self.registrations.iter().filter(|r| r.is_own());
        if own.clone().any(|r| r.address.is_some()) {
            return None;
        }
        own.find_map(|r| r.refused)
    }

    /// The same for reaching a certain node.
    pub fn refusal_for(&self, node: &NodeId) -> Option<Refusal> {
        let own = self.refusal();
        if own.is_none() || !self.visited.contains(node) {
            return own;
        }
        let mut guests = self.registrations.iter().filter(|r| r.reason == Reason::Guest(*node));
        match guests.find_map(|r| r.refused)? {
            // The node does not have guests, or is not there.
            Refusal::NotRegistered => own,
            reason => Some(reason),
        }
    }

    /// Whether the relay wants a new credential.
    pub fn is_expired(&self) -> bool {
        self.registrations.iter().any(Registration::is_expired)
    }

    /// Replaces the reasons why this node may use the relay. The addresses stay if possible.
    pub fn set_access(&mut self, access: Vec<Access>, now: Time) {
        let mut old: Vec<_> = self.registrations.extract_if(.., |r| r.is_own()).collect();
        let mut take = |fits: &dyn Fn(&Access) -> bool| {
            let fits = |r: &Registration| matches!(&r.reason, Reason::Own(a) if fits(a));
            old.iter().position(fits).map(|i| old.swap_remove(i))
        };
        let same: Vec<_> = access.iter().map(|a| take(&|old| old == a)).collect();
        for (access, same) in access.into_iter().zip(same) {
            let kind = std::mem::discriminant(&access);
            self.registrations.push(same.unwrap_or_else(|| {
                let mut r = take(&|old| std::mem::discriminant(old) == kind)
                    .unwrap_or_else(|| Registration::new(Reason::Own(access.clone())));
                (r.reason, r.refused) = (Reason::Own(access), None);
                r.restart(&mut self.next_request, now);
                r
            }));
        }
        let own: Vec<_> = self.registrations.iter().filter_map(|r| r.address).collect();
        match &mut self.state {
            State::Online(o) => {
                o.lookups.retain(|_, l| own.contains(&l.from));
                self.on_registrations_changed(now);
            }
            State::Waiting { until } if *until != Time::MAX => *until = now,
            _ => {}
        }
    }

    /// Replaces the revocation lists that the relay should know.
    pub fn set_revocations(&mut self, lists: Vec<Vec<u8>>, now: Time) {
        let mut old = std::mem::take(&mut self.uploads);
        for list in lists {
            let known = old.iter().position(|u| u.list == list).map(|i| old.swap_remove(i));
            self.uploads.push(known.unwrap_or_else(|| {
                self.next_request += 1;
                Upload { list, request: self.next_request, due: now }
            }));
        }
    }

    /// Sends them again, because the relay may have forgotten them, or did not know this node.
    fn restart_uploads(&mut self, now: Time) {
        for u in &mut self.uploads {
            self.next_request += 1;
            (u.request, u.due) = (self.next_request, now);
        }
    }

    // Guests

    /// Whether nodes without access to the relay may reach this one.
    pub fn set_hosting(&mut self, on: bool, now: Time) {
        if std::mem::replace(&mut self.hosts, on) != on {
            for r in &mut self.registrations {
                r.hosting = None;
            }
            self.update_hosting(true, now);
        }
    }

    /// What the relay said about that, as soon as it is known.
    pub fn hosting(&self) -> Option<Result<(), Refusal>> {
        let own = || self.registrations.iter().filter(|r| r.is_own());
        let answers = own().filter_map(|r| r.hosting.as_ref()?.answer);
        if answers.clone().any(|a| a.is_ok()) {
            return Some(Ok(()));
        }
        let is_settled = |r: &Registration| match &r.hosting {
            Some(h) => h.answer.is_some(),
            None => r.refused.is_some(),
        };
        let first = answers.clone().find_map(Result::err).or(self.refusal());
        first.filter(|_| own().all(is_settled)).map(Err)
    }

    /// Tells the relay for registrations that it was not told about.
    fn update_hosting(&mut self, has_changed: bool, now: Time) {
        let on = self.hosts;
        for r in &mut self.registrations {
            let is_open = r.is_own() && r.address.is_some();
            if is_open && r.hosting.is_none() && (on || has_changed) {
                self.next_request += 1;
                let request = self.next_request;
                r.hosting = Some(Hosting { request, due: Some(now), on, answer: None });
            }
        }
    }

    /// The relay has answered.
    fn on_hosting(&mut self, request: u32, answer: Result<(), Refusal>, now: Time) {
        let mut all = self.registrations.iter_mut().filter_map(|r| r.hosting.as_mut());
        let Some(h) = all.find(|h| h.request == request) else { return };
        h.answer = Some(answer);
        h.due = None;
        if answer.is_err() && h.on {
            // The relay repeats its answer to the same request.
            self.next_request += 1;
            (h.request, h.due) = (self.next_request, Some(now + REGISTER_AGAIN));
        }
        self.changes.push_back(Change::Hosting);
    }

    /// Looks for this node as its guest, too, if it cannot be found otherwise.
    pub fn visit(&mut self, node: NodeId, now: Time) {
        if !self.visited.contains(&node) {
            self.visited.push(node);
            self.update_visits(now);
        }
    }

    /// Is not a guest of others any more.
    pub fn visit_only(&mut self, is_wanted: impl Fn(&NodeId) -> bool, now: Time) {
        self.visited.retain(&is_wanted);
        let is_over =
            |r: &mut Registration| matches!(&r.reason, Reason::Guest(host) if !is_wanted(host));
        let over: Vec<_> = self.registrations.extract_if(.., is_over).collect();
        if over.is_empty() {
            return;
        }
        for address in over.into_iter().filter_map(|r| r.address) {
            if let State::Online(o) = &mut self.state {
                o.lookups.retain(|_, l| l.from != address);
            }
            self.send(&ToRelay::Leave { address }, now);
        }
        self.on_registrations_changed(now);
    }

    /// Becomes a guest where everything else did not lead to the node.
    fn update_visits(&mut self, now: Time) {
        let State::Online(o) = &self.state else { return };
        if !self.registrations.iter().filter(|r| r.is_own()).all(Registration::is_settled) {
            return;
        }
        for host in &self.visited {
            let reason = Reason::Guest(*host);
            let own = self.registrations.iter().filter(|r| r.is_own()).filter_map(|r| r.address);
            let is_missing = |from: RelayAddress| {
                o.lookups.values().any(|l| l.node == *host && l.from == from && l.is_missing)
            };
            if self.registrations.iter().any(|r| r.reason == reason)
                || !own.into_iter().all(is_missing)
            {
                continue;
            }
            let mut new = Registration::new(reason);
            new.restart(&mut self.next_request, now);
            self.registrations.push(new);
        }
    }

    pub fn has_address(&self, address: RelayAddress) -> bool {
        self.registrations.iter().any(|r| r.address == Some(address))
            || matches!(&self.state, State::Online(o) if o.has_extra(address))
    }

    pub fn owns(&self, remote: &Remote) -> bool {
        let attempt = || self.attempts.iter().any(|(r, _)| r == remote);
        let online = |o: &Online| {
            let mut all = o.others.iter().map(|w| w.remote).chain(o.leaving);
            o.remote == *remote || all.any(|r| r == *remote)
        };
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
        self.resolving = false;
        addrs.truncate(MAX_ADDRESSES);
        match &mut self.state {
            State::Resolving { .. } if addrs.is_empty() && self.proxied == 0 => self.fail(now),
            State::Resolving { .. } => self.start_connecting(addrs, Vec::new(), now),
            // The proxy was faster.
            State::Connecting { addrs: known, streams, .. } if known.is_empty() => {
                if addrs.is_empty() {
                    return self.check_attempts(now);
                }
                let started = std::mem::take(streams).into();
                self.start_connecting(addrs, started, now);
            }
            State::Online(o) if o.addr.is_none() => {
                o.addr = addrs.first().copied();
                self.set_nics(self.nics.clone(), now);
            }
            _ => {}
        }
    }

    /// Without addresses, only the proxy is used. `streams` are those that are left from an
    /// earlier call, which has started the proxy.
    fn start_connecting(
        &mut self,
        addrs: Vec<SocketAddr>,
        mut streams: Vec<(Time, Task)>,
        now: Time,
    ) {
        let ways = self.nics.all_ways(addrs.iter().copied()).into();
        let head_start = if self.without_udp { Duration::ZERO } else { HEAD_START };
        if !matches!(self.state, State::Connecting { .. }) {
            let start = if addrs.is_empty() { now } else { now + head_start * 2 };
            let proxied = (0..self.proxied).zip(0..);
            streams.extend(proxied.map(|(h, i)| (start + STAGGER * i, Task::ConnectByProxy(h))));
        }
        for (a, i) in addrs.iter().zip(0..) {
            let at = now + head_start + STAGGER * i;
            streams.push((at, Task::ConnectTcp(*a)));
            streams.push((at + head_start, Task::ConnectWebSocket(*a)));
        }
        streams.sort_by_key(|(at, _)| *at);
        let streams = streams.into();
        let until = now + CONNECT_TIMEOUT;
        self.state = State::Connecting { started: now, until, ways, next_way: now, addrs, streams };
    }

    /// A TCP or WebSocket connection was made.
    pub fn on_tcp_connected(&mut self, remote: Remote, now: Time) {
        self.opening -= 1;
        match self.state {
            State::Connecting { .. } => {
                self.opened = now;
                self.start_attempt(remote, now);
                self.check_attempts(now);
            }
            _ => self.unused.push(remote),
        }
    }

    /// A TCP or WebSocket connection could not be made.
    pub fn on_tcp_failed(&mut self, now: Time) {
        self.opening -= 1;
        self.check_attempts(now);
    }

    /// Starts all over soon if there is little left to wait for. Often the relay is just
    /// restarting.
    fn check_attempts(&mut self, now: Time) {
        let State::Connecting { started, until, streams, addrs, .. } = &mut self.state else {
            return;
        };
        if !streams.is_empty() || self.opening > 0 || self.resolving {
            return;
        }
        // Perhaps the network is just slow.
        let more = 1 + self.failures.min(2);
        let udp = match self.without_udp {
            _ if addrs.is_empty() => now,
            false => *started + UDP_TIMEOUT * more,
            // After some failures, perhaps UDP is what works now.
            true => *started + HEAD_START * self.failures.saturating_sub(1).min(3),
        };
        let waiting = self.attempts.iter().any(|(r, _)| !r.is_udp());
        let stream = if waiting { self.opened + STREAM_TIMEOUT * more } else { now };
        *until = udp.max(stream).max(now);
    }

    fn end_attempts(&mut self, which: impl Fn(&Remote, &Attempt) -> bool, now: Time) {
        let ended = self.attempts.extract_if(.., |(r, a)| which(r, a)).map(|(r, _)| r);
        let before = self.unused.len();
        self.unused.extend(ended.filter(|r| !r.is_udp()));
        if self.unused.len() > before {
            self.check_attempts(now);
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
        if let State::Online(o) = &mut self.state {
            o.leaving.take_if(|r| r == remote);
            if o.remote == *remote {
                self.fail(now);
            }
        }
        self.unused.retain(|r| r != remote);
        self.check_attempts(now);
    }

    /// Sets the network interfaces to use. The session moves if the one in use is gone.
    pub fn set_nics(&mut self, nics: Arc<Nics>, now: Time) {
        self.nics = nics;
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
                let ways = o.addr.map_or(Vec::new(), |a| self.nics.ways(a));
                o.others.retain(|w| ways.contains(&w.remote));
                o.scouting.retain(|s| self.nics.has_socket_of(&s.to));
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

    /// The computer has other addresses than before, so UDP may work now.
    pub fn on_new_network(&mut self, now: Time) {
        self.udp_pause = Duration::ZERO;
        if let State::Online(o) = &mut self.state
            && !o.remote.is_udp()
        {
            o.others.iter_mut().for_each(|w| (w.pings, w.next_ping) = (0, now));
        }
        self.check(now);
    }

    /// Continues the session on another way. The relay notices this when it gets packets
    /// from there, and then asks whether they are genuine.
    fn use_way(&mut self, to: Remote, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        let Some(i) = o.others.iter().position(|w| w.remote == to) else { return };
        let new = o.others.swap_remove(i);
        let old = std::mem::replace(&mut o.remote, new.remote);
        let observed = std::mem::replace(&mut o.observed, new.observed);
        if !old.is_udp() {
            (o.leaving, o.since) = (Some(old), now);
        } else if self.nics.has_socket_of(&old) {
            let next_ping = now + PING_INTERVAL;
            o.others.push(Other { remote: old, observed, next_ping, pings: 0 });
        }
        (o.moving, o.pings, o.next_ping) = (true, 0, now);
        self.changes.extend([Change::Observed, Change::Addresses]);
    }

    /// Tries again after some time, which grows with every failure in a row.
    fn fail(&mut self, now: Time) {
        let backoff = (MIN_BACKOFF * (1 << self.failures.min(8))).min(MAX_BACKOFF);
        self.failures += 1;
        self.retry_at(now + backoff);
    }

    fn retry_at(&mut self, mut until: Time) {
        let mut own = self.registrations.iter().filter(|r| r.is_own()).peekable();
        if own.peek().is_some() && own.all(Registration::is_expired) {
            until = until.saturating_add(EXPIRED_AGAIN);
        }
        let attempts = std::mem::take(&mut self.attempts).into_iter().map(|(r, _)| r);
        self.unused.extend(attempts.filter(|r| matches!(r, Remote::Stream { .. })));
        if let State::Online(o) = std::mem::replace(&mut self.state, State::Waiting { until }) {
            let streams = [Some(o.remote), o.leaving].into_iter().flatten();
            self.unused.extend(streams.filter(|r| matches!(r, Remote::Stream { .. })));
            if o.announced {
                self.changes.extend([Change::Offline, Change::Addresses]);
            }
        }
    }

    fn on_connected(&mut self, remote: Remote, e: Established, now: Time) {
        let mut session = e.session;
        let knows = |feature| feature::is_in(&e.params, feature);
        let Ok(path) = session.open_path() else { return self.fail(now) };
        self.attempts.retain(|(r, _)| *r != remote);
        let others = std::mem::take(&mut self.attempts).into_iter().map(|(r, _)| r);
        self.unused.extend(others.filter(|r| matches!(r, Remote::Stream { .. })));
        for r in &mut self.registrations {
            r.restart(&mut self.next_request, now);
            // The relay may have forgotten who hosts guests.
            (r.refused, r.hosting) = (None, None);
        }
        self.without_udp = !remote.is_udp();
        let next_ping = if remote.is_udp() { now } else { now + self.udp_pause };
        // A connection through a proxy has the address of the proxy.
        let addr = match &self.state {
            State::Connecting { addrs, .. } => {
                remote.addr().filter(|a| addrs.contains(a)).or(addrs.first().copied())
            }
            _ => remote.addr(),
        };
        let ways = addr.map_or(Vec::new(), |a| self.nics.ways(a));
        let others = ways.into_iter().filter(|r| *r != remote);
        let others = others.map(|remote| Other { remote, observed: None, next_ping, pings: 0 });
        self.state = State::Online(Box::new(Online {
            remote,
            addr,
            others: others.collect(),
            extras: Vec::new(),
            knows_ways: knows(feature::WAYS),
            knows_credentials: knows(feature::CREDENTIALS),
            moving: false,
            leaving: None,
            since: now,
            session,
            path,
            lookups: HashMap::new(),
            next_ping: now + PING_INTERVAL,
            pings: 0,
            announced: false,
            observed: None,
            scouting: Vec::new(),
        }));
    }

    // Lookups

    /// Searches until the node was found or [`forget`](Self::forget) is called.
    pub fn find(&mut self, node: NodeId, now: Time) {
        match self.wanted.iter_mut().find(|(n, _)| *n == node) {
            Some((_, since)) => *since = now,
            None => self.wanted.push((node, now)),
        }
        if let State::Online(o) = &mut self.state {
            for l in o.lookups.values_mut().filter(|l| l.node == node) {
                l.due = l.due.min(now + LOOKUP_AGAIN);
            }
        }
        self.start_lookups(now);
    }

    pub fn is_looking_for(&self, node: &NodeId) -> bool {
        self.wanted.iter().any(|(n, _)| n == node)
    }

    /// Whether the relay has said that it cannot reach this node.
    pub fn lacks(&self, node: &NodeId) -> bool {
        let State::Online(o) = &self.state else { return false };
        let mut own = self.registrations.iter().filter(|r| r.leads_to(node));
        if self.visited.contains(node) && !own.any(|r| !r.is_own() && r.refused.is_some()) {
            return false;
        }
        let mut all = o.lookups.values().filter(|l| l.node == *node).peekable();
        all.peek().is_some() && all.all(|l| l.is_missing)
    }

    pub fn forget(&mut self, node: &NodeId) {
        self.forget_unless(|n| n != node);
    }

    /// Ends the search for all other nodes.
    pub fn forget_unless(&mut self, is_wanted: impl Fn(&NodeId) -> bool) {
        self.wanted.retain(|(n, _)| is_wanted(n));
        if let State::Online(o) = &mut self.state {
            o.lookups.retain(|_, l| is_wanted(&l.node));
        }
    }

    fn start_lookups(&mut self, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        for (node, _) in &self.wanted {
            let ways = self.registrations.iter().filter(|r| r.leads_to(node));
            for address in ways.filter_map(|r| r.address) {
                if !o.lookups.values().any(|l| l.node == *node && l.from == address) {
                    self.next_request += 1;
                    let new = Lookup { node: *node, from: address, due: now, is_missing: false };
                    o.lookups.insert(self.next_request, new);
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
                self.on_connected(remote, e, now);
            }
            Ok(None) => {}
            Err(_) => self.end_attempts(|r, _| *r == remote, now),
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
        let msg = match &received.event {
            Event::Data(data) => FromRelay::decode(data).ok().flatten(),
            _ => None,
        };
        // These are not about the session, which stays where it is.
        match msg {
            Some(FromRelay::Challenge { way, token }) => {
                return self.on_challenge(from, way, token, now);
            }
            Some(FromRelay::Attached { way, address, extra }) => {
                return self.on_attached(from, way, (address, extra), now);
            }
            _ => {}
        }
        if from != o.remote {
            // What the relay sends on another way is only a question whether to move the
            // session. Do so if nothing arrives here, or if that way is UDP at last and lets
            // the largest packets through.
            let is_better = !o.remote.is_udp() && packet.len() >= MAX_PACKET;
            if o.others.iter().any(|w| w.remote == from) {
                if !is_better && o.pings < PINGS_BEFORE_MOVING {
                    return;
                }
                self.use_way(from, now);
            } else if o.leaving != Some(from) {
                return;
            }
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
            _ => {
                if let Some(msg) = msg {
                    self.on_message(msg, now);
                }
            }
        }
    }

    fn on_message(&mut self, msg: FromRelay, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        match msg {
            FromRelay::Registered { request, address, observed, limit, .. } => {
                let waiting = |r: &&mut Registration| r.request == request && r.due.is_some();
                let Some(r) = self.registrations.iter_mut().find(waiting) else { return };
                (r.due, r.address, r.refused, r.failing) = (None, Some(address), None, None);
                // The new reason may not allow guests.
                r.hosting.take_if(|h| h.on);
                let is_member = matches!(r.reason, Reason::Own(Access::Permit(_)));
                // Earlier versions do not tell.
                let limit = limit.unwrap_or(Limit { rate: 0, is_shared: false });
                self.changes.push_back(Change::Limited { local: address, limit });
                self.failures = 0;
                o.observed = Some(observed);
                if !o.announced {
                    o.announced = true;
                    self.changes.push_back(Change::Online);
                }
                if self.scouts {
                    o.scout(now);
                }
                o.add_extras(&self.nics, now);
                self.on_registrations_changed(now);
                self.start_lookups(now);
                self.update_hosting(false, now);
                self.update_visits(now);
                if is_member {
                    self.restart_uploads(now);
                }
            }
            FromRelay::Found { request, address } => {
                let Some(l) = o.lookups.get_mut(&request) else { return };
                let (node, local) = (l.node, l.from);
                if let Some(peer) = address {
                    self.forget(&node);
                    self.changes.push_back(Change::Found { node, local, peer });
                } else {
                    if !std::mem::replace(&mut l.is_missing, true) {
                        self.changes.push_back(Change::Missing);
                    }
                    // The longer it takes, the less often.
                    let since = self.wanted.iter().find(|(n, _)| *n == node).map(|(_, at)| *at);
                    let time = now.saturating_sub(since.unwrap_or(now));
                    l.due = now + (time / 20).clamp(LOOKUP_AGAIN, MAX_LOOKUP_PAUSE);
                    self.update_visits(now);
                }
            }
            FromRelay::Refused { request, reason } => {
                o.lookups.remove(&request);
                self.on_uploaded(request, false, now);
                self.on_hosting(request, Err(reason), now);
                if let Some(r) = self.registrations.iter_mut().find(|r| r.request == request) {
                    let pause = match &r.reason {
                        Reason::Own(_) => REGISTER_AGAIN,
                        // The longer it takes, the less often.
                        Reason::Guest(_) => {
                            let time = now.saturating_sub(*r.failing.get_or_insert(now));
                            (time / 20).clamp(GUEST_AGAIN, MAX_GUEST_PAUSE)
                        }
                    };
                    r.restart(&mut self.next_request, now + pause);
                    r.refused = Some(reason);
                    if r.is_expired() {
                        r.due = None;
                    }
                    self.changes.push_back(Change::Refused);
                    self.update_visits(now);
                }
            }
            FromRelay::Removed { address, reason } => {
                o.lookups.retain(|_, l| l.from != address);
                for r in self.registrations.iter_mut().filter(|r| r.address == Some(address)) {
                    let pause = if r.is_own() { Duration::ZERO } else { GUEST_AGAIN };
                    r.restart(&mut self.next_request, now + pause);
                    (r.address, r.refused, r.hosting) = (None, Some(reason), None);
                    self.changes.push_back(Change::Refused);
                }
                self.on_registrations_changed(now);
            }
            FromRelay::Ping { nonce, .. } => {
                let moving = o.moving;
                self.send(&ToRelay::Pong { nonce }, now);
                if moving {
                    // The answer to this tells that the relay has accepted it.
                    self.send(&ToRelay::Ping { nonce: nonce_of(None), padding: 0 }, now);
                }
            }
            FromRelay::Pong { nonce, observed } if nonce & SCOUT != 0 => {
                let asked = |s: &&mut Scouting| nonce_of(Some(&s.to)) | SCOUT == nonce;
                let Some(s) = o.scouting.iter_mut().find(asked) else { return };
                let ip = observed.addr.ip();
                let is_new = observed.transport == Transport::Udp && !s.found.contains(&ip);
                if is_new && ip.is_ipv4() && s.found.len() < MAX_PUBLIC {
                    s.found.push(ip);
                    if o.announced {
                        self.changes.push_back(Change::Observed);
                    }
                }
            }
            FromRelay::Pong { nonce, observed } if nonce == PORT => {
                // Without a port, another program has passed on the connection.
                if observed.transport == Transport::Tcp && observed.addr.port() != 0 {
                    self.changes.push_back(Change::Port(observed.addr));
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
                if self.scouts {
                    o.scout(now);
                }
                o.add_extras(&self.nics, now);
                if o.announced && old != Some(observed) {
                    self.changes.push_back(Change::Observed);
                }
            }
            FromRelay::Accepted { request } => {
                self.on_uploaded(request, true, now);
                self.on_hosting(request, Ok(()), now);
            }
            // These are handled elsewhere.
            FromRelay::Challenge { .. } | FromRelay::Attached { .. } => {}
        }
    }

    fn on_uploaded(&mut self, request: u32, is_accepted: bool, now: Time) {
        let Some(u) = self.uploads.iter_mut().find(|u| u.request == request) else { return };
        u.due = if is_accepted { Time::MAX } else { now + REGISTER_AGAIN };
        if !is_accepted {
            // The relay repeats its answer to the same request.
            self.next_request += 1;
            u.request = self.next_request;
        }
    }

    /// The one to send now. The relay only puts one together at a time.
    fn next_upload(&self) -> Option<&Upload> {
        let is_member = |r: &Registration| {
            let is_permit = matches!(r.reason, Reason::Own(Access::Permit(_)));
            r.address.is_some() && r.due.is_none() && is_permit
        };
        let is_busy = self.registrations.iter().any(|r| r.due.is_some() && r.refused.is_none());
        let is_ready = !is_busy && self.registrations.iter().any(is_member);
        self.uploads.iter().filter(|_| is_ready).min_by_key(|u| u.due)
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

    /// To find out where a TCP connection of this node seems to come from: the packet must be
    /// sent on a new one to the address. The answer is [`Change::Port`].
    pub fn ask_for_port(&mut self, now: Time) -> Option<(SocketAddr, Vec<u8>)> {
        let State::Online(o) = &mut self.state else { return None };
        let addr = o.addr.filter(|_| o.announced)?;
        let ping = ToRelay::Ping { nonce: PORT, padding: 0 }.encode().ok()?;
        Some((addr, o.session.seal(o.path, &ping, now).ok()?))
    }

    /// Connections get no answers, maybe because the relay is unreachable.
    pub fn check(&mut self, now: Time) {
        if let State::Online(o) = &mut self.state
            && o.pings == 0
        {
            // Not more often than while waiting for an answer.
            o.next_ping =
                o.next_ping.min(now.max(o.next_ping.saturating_sub(PING_INTERVAL) + PING_AGAIN));
            o.check_extras(now);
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
        self.end_attempts(|_, a| a.is_expired(now), now);
        match &mut self.state {
            State::Waiting { until } if now >= *until => {
                let head_start = if self.without_udp { STAGGER } else { HEAD_START };
                let proxy_at = if self.proxied > 0 { now + head_start } else { Time::MAX };
                self.state = State::Resolving { until: now + CONNECT_TIMEOUT, proxy_at };
                self.resolving = true;
                self.tasks.push_back(Task::Resolve);
            }
            State::Resolving { proxy_at, .. } if now >= *proxy_at => {
                self.start_connecting(Vec::new(), Vec::new(), now);
                self.on_timers(now);
            }
            State::Resolving { until, .. } if now >= *until => self.fail(now),
            State::Connecting { until, ways, next_way, streams, .. } => {
                if now >= *until {
                    return self.fail(now);
                }
                let mut start = Vec::new();
                while now >= *next_way
                    && let Some(r) = ways.pop_front()
                {
                    start.push(r);
                    *next_way = now + STAGGER;
                }
                while let Some((_, task)) = streams.pop_front_if(|(at, _)| now >= *at) {
                    self.tasks.push_back(task);
                    self.opening += 1;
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
            r.tries += 1;
            let request = r.request;
            match &r.reason {
                Reason::Own(Access::Listed) => {
                    messages.push(ToRelay::Register { request, access: control::Access::Listed });
                }
                Reason::Own(Access::Token(t)) => {
                    let access = control::Access::Token(t.clone().into_bytes());
                    messages.push(ToRelay::Register { request, access });
                }
                Reason::Own(Access::Permit(p)) => {
                    messages.extend(split(request, Document::Permit, p).unwrap_or_default());
                }
                Reason::Own(Access::Credential(c)) if o.knows_credentials => {
                    let pause = RESEND * (1 << (r.tries - 1).min(4));
                    r.due = Some(now + pause.min(MAX_CREDENTIAL_RESEND));
                    let parts = split(request, Document::Credential, c.as_bytes());
                    messages.extend(parts.unwrap_or_default());
                }
                Reason::Own(Access::Credential(_)) => {
                    (r.refused, r.due) = (Some(Refusal::NotAllowed), None);
                    self.changes.push_back(Change::Refused);
                }
                Reason::Guest(host) => {
                    let access = control::Access::Guest(*host);
                    messages.push(ToRelay::Register { request, access });
                }
            }
        }
        for r in &mut self.registrations {
            if let (Some(address), Some(h)) = (r.address, &mut r.hosting)
                && h.due.is_some_and(|at| now >= at)
            {
                h.due = Some(now + RESEND);
                messages.push(ToRelay::Host { request: h.request, address, on: h.on });
            }
        }
        let upload = self.next_upload().filter(|u| now >= u.due).map(|u| u.request);
        if let Some(u) = self.uploads.iter_mut().find(|u| Some(u.request) == upload) {
            u.due = now + RESEND;
            let parts = split(u.request, Document::RevocationList, &u.list);
            messages.extend(parts.unwrap_or_default());
        }
        let State::Online(o) = &mut self.state else { return };
        for (request, l) in &mut o.lookups {
            if now >= l.due {
                l.due = now + RESEND;
                messages.push(ToRelay::Lookup { request: *request, from: l.from, node: l.node });
            }
        }
        if now >= o.next_ping {
            if o.pings == MAX_PINGS {
                if o.remote.is_udp() {
                    let long = now >= o.since + MAX_UDP_PAUSE;
                    let pause = if long { Duration::ZERO } else { self.udp_pause * 2 };
                    self.udp_pause = pause.clamp(MIN_UDP_PAUSE, MAX_UDP_PAUSE);
                }
                // It may be reachable in another way.
                return self.retry_at(now);
            }
            o.pings += 1;
            o.next_ping = now + PING_AGAIN;
            messages.push(ToRelay::Ping { nonce: nonce_of(None), padding: 0 });
            if o.pings == PINGS_BEFORE_MOVING {
                o.others.iter_mut().for_each(|w| w.next_ping = now);
            }
        }
        // Only UDP that lets the largest packets through is worth leaving TCP for.
        let (interval, padding) = match o.remote.is_udp() {
            true => (PING_INTERVAL, 0),
            false => (UDP_INTERVAL, padding_for(MAX_PACKET)),
        };
        let mut pings = Vec::new();
        for w in o.others.iter_mut().filter(|w| now >= w.next_ping) {
            // Soon again if it was just lost, but this way may also lead nowhere.
            w.next_ping = now + (PING_AGAIN * (1 << w.pings.min(6))).min(interval);
            w.pings += 1;
            if w.pings > MAX_PINGS && w.observed.take().is_some() {
                self.changes.push_back(Change::Observed);
            }
            pings.push(w.remote);
        }
        for s in o.scouting.iter_mut().filter(|s| s.rounds > 0 && now >= s.next) {
            match s.rounds == SCOUT_ROUNDS {
                true => {
                    s.started = now;
                    s.found.truncate(1);
                }
                // What was not found again is gone.
                false => self.changes.push_back(Change::Observed),
            }
            (s.rounds, s.next) = (s.rounds - 1, now + SCOUT_PAUSE);
            let ping = ToRelay::Ping { nonce: nonce_of(Some(&s.to)) | SCOUT, padding: 0 };
            let Ok(ping) = ping.encode() else { continue };
            let packets = (0..SCOUTS).filter_map(|_| o.session.seal(o.path, &ping, now).ok());
            self.tasks.push_back(Task::SendFromNewPorts(s.to, packets.collect()));
        }
        messages.iter().for_each(|m| self.send(m, now));
        for to in pings {
            let nonce = nonce_of(Some(&to));
            self.send_to(to, &ToRelay::Ping { nonce, padding }, now);
        }
        self.update_extras(now);
    }

    pub fn next_wakeup(&self) -> Option<Time> {
        if !self.outgoing.is_empty() {
            return Some(Time::ZERO);
        }
        let attempts = self.attempts.iter().map(|(_, a)| a.next_wakeup()).min();
        let state = match &self.state {
            State::Waiting { until } => Some(*until),
            State::Resolving { until, proxy_at } => Some(*until.min(proxy_at)),
            State::Connecting { until, ways, next_way, streams, .. } => {
                let way = (!ways.is_empty()).then_some(*next_way);
                let stream = streams.front().map(|(at, _)| *at);
                [Some(*until), way, stream].into_iter().flatten().min()
            }
            State::Online(o) => {
                let registrations = self.registrations.iter().filter_map(|r| r.due);
                let hosting = self.registrations.iter().filter(|r| r.address.is_some());
                let hosting = hosting.filter_map(|r| r.hosting.as_ref()?.due);
                let lookups = o.lookups.values().map(|l| l.due);
                registrations
                    .chain(hosting)
                    .chain(lookups)
                    .chain(self.next_upload().map(|u| u.due))
                    .chain(o.session.next_wakeup())
                    .chain([o.next_ping])
                    .chain(o.extras_due())
                    .chain(o.others.iter().map(|w| w.next_ping))
                    .chain(o.scouting.iter().filter(|s| s.rounds > 0).map(|s| s.next))
                    .min()
            }
        };
        state.into_iter().chain(attempts).min().filter(|at| *at < Time::MAX)
    }
}

/// Marks answers to packets from other ports.
const SCOUT: u64 = 1 << 63;
/// The same for a port for TCP.
const PORT: u64 = 1 << 62;

/// Tells apart what the relay sees at each socket: zero is for the one in use.
fn nonce_of(remote: Option<&Remote>) -> u64 {
    remote.map_or(0, |r| 1 + r.socket().map_or(0, |s| 1 + u64::from(s)))
}

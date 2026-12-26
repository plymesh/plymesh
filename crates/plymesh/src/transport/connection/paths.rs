//! Which way packets take.
//!
//! Both sides decide on their own. There is one main path: a direct UDP path is preferred to
//! a direct TCP one, and that to a relay. Others of the same kind help when there is more to
//! send than it can take, and the rest stays as a fallback.
//!
//! Without an answer in time, a path is not used until there is one, and others repeat what
//! was sent on it. After the second time it has to prove first that it works again.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{Candidates, Transport};
use plymesh_proto::session::{MAX_PAYLOAD, PathId};
use plymesh_proto::{RelayAddress, Time};

use super::super::frame::{Frame, Violation, put_ack};
use super::super::path::{Content, Control, Outcome, Path, Receiving};
use super::super::probe::pause;
use super::traffic::Carriers;
use super::{Connection, ConnectionError, IN_USE, PathStats};
use crate::nics::Nics;

/// Paths that are kept in addition to the one in use.
const MAX_SPARE_PATHS: usize = 8;
/// Addresses to which this side makes TCP connections.
const MAX_TCP_TARGETS: usize = 8;
/// Answers to challenges that wait for being sent.
const MAX_ANSWERS: usize = 16;
/// How often paths that are not in use are checked, as long as there is something to send
/// or to receive. Otherwise only as often as the connection is kept alive.
const MEASURE_INTERVAL: Duration = Duration::from_secs(5);
/// The application is active for this long after the last data.
const ACTIVE: Duration = Duration::from_secs(30);
/// Addresses of the peer that are remembered.
const MAX_ADDRESSES: usize = 32;
/// After finding a path, how long to look for an equal one that is faster.
const COMPARE: Duration = Duration::from_secs(2);
/// Time UDP has before TCP is tried, too, and between attempts at first.
const TCP_DELAY: Duration = Duration::from_secs(2);

/// Kinds of paths in the order of preference.
pub(super) fn rank(remote: &Remote) -> u8 {
    match remote {
        Remote::Udp(_) | Remote::UdpFrom { .. } => 0,
        Remote::Stream { .. } => 1,
        Remote::Relayed { .. } => 2,
    }
}

/// What a path is used for at the moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    /// Everything.
    Lead,
    /// Only what keeps the connection going.
    Control,
    /// All data of the application, because the policy does not let the lead have it.
    Data,
    /// Data of streams that would arrive later otherwise. With `only_new`, faster paths take
    /// everything that has to be sent again.
    Help { only_new: bool },
    /// Finding out whether it works, with data that is also sent on another path.
    Probe,
    /// Only acknowledgements, and finding out whether it works.
    None,
}

impl Role {
    /// Whether the path takes data as long as there is any.
    pub fn has_data(self) -> bool {
        matches!(self, Self::Lead | Self::Data | Self::Help { .. })
    }

    pub fn has_controls(self) -> bool {
        matches!(self, Self::Lead | Self::Control)
    }
}

/// What one path does.
#[derive(Debug, Clone, Copy)]
pub(super) struct Turn {
    pub path: usize,
    pub role: Role,
    /// Only for what others cannot take.
    pub is_spare: bool,
}

/// An address of the peer that needs a TCP connection first.
#[derive(Debug, Clone, Copy)]
pub(super) struct TcpTarget {
    addr: SocketAddr,
    pub next: Time,
    tries: u32,
}

/// Connecting over TCP when both sides are behind a NAT: both have to do it at the same time.
#[derive(Debug, Default)]
pub(super) struct Punching {
    /// When this side starts the next time, if there is no direct path until then.
    pub next: Option<Time>,
    tries: u32,
    /// Where the peer is ready, and since when, unless this was used.
    peer: Option<(SocketAddr, Time)>,
    /// The peer waits for a port of this side.
    owes: bool,
    /// The last port the peer was told.
    told: Option<SocketAddr>,
}

/// How long to look for a direct path in other ways first.
const PUNCH_DELAY: Duration = Duration::from_secs(5);
/// Between attempts, at first.
const PUNCH_PAUSE: Duration = Duration::from_secs(60);
const MAX_PUNCH_TRIES: u32 = 3;
/// How long the port of the peer is of use.
const PEER_PORT_TIME: Duration = Duration::from_secs(10);

impl Connection {
    /// Tells the peer where this side might be reached. `list` is a [`Candidates`]
    /// message with a higher revision than before.
    pub fn set_candidates(&mut self, list: &[u8], now: Time) {
        if self.error.is_none() {
            self.candidates = list.to_vec();
            self.controls.insert(Control::Candidates);
            self.prober.restart(now);
        }
    }

    pub(super) fn on_candidates(&mut self, data: &[u8], now: Time) -> Result<(), Violation> {
        let list = Candidates::decode(data).map_err(|_| Violation("invalid candidates"))?;
        // `None` is for something from a later version.
        let Some(list) = list.filter(|l| self.peer_revision < Some(l.revision)) else {
            return Ok(());
        };
        self.peer_revision = Some(list.revision);
        let addrs = |kind| list.list.iter().filter(move |c| c.transport == kind).map(|c| c.addr);
        let known: Vec<_> = std::mem::take(&mut self.tcp);
        self.addrs = addrs(Transport::Udp).take(MAX_ADDRESSES).collect();
        self.try_addresses(now);
        let nics = self.nics.clone();
        for a in addrs(Transport::Tcp).filter(|a| !nics.is_excluded(*a)) {
            self.add_tcp(a, now);
        }
        if let Some(a) = addrs(Transport::TcpPunch).find(|a| !nics.is_excluded(*a)) {
            (self.punching.peer, self.punching.owes) = (Some((a, now)), true);
        }
        for t in &mut self.tcp {
            if let Some(old) = known.iter().find(|k| k.addr == t.addr) {
                *t = *old;
            }
        }
        Ok(())
    }

    /// Tries all ways to the known addresses of the peer, and forgets others.
    fn try_addresses(&mut self, now: Time) {
        let ways = self.nics.all_ways(self.addrs.iter().copied());
        self.prober.retain(|r| !r.is_udp() || ways.contains(r));
        for r in ways {
            self.add_remote(r, now);
        }
    }

    /// Sets the network interfaces to use. Paths over those that are gone end at once.
    pub fn set_nics(&mut self, nics: Arc<Nics>, now: Time) {
        self.nics = nics;
        self.forget_lines();
        let known = self.prober.remotes().chain(self.remotes());
        let gone: Vec<_> = known.filter(|r| !self.nics.has_socket_of(r)).collect();
        for r in gone {
            self.on_disconnected(&r, now);
        }
        self.try_addresses(now);
    }

    /// This node has other addresses at a relay. Those that are `gone` lead nowhere.
    pub fn on_links_changed(&mut self, relay: u64, gone: &[RelayAddress], now: Time) {
        self.forget_lines();
        let is_gone = |r: &Remote| {
            matches!(r, Remote::Relayed { relay: i, local, .. }
                if *i == relay && gone.contains(local))
        };
        let known = self.prober.remotes().chain(self.remotes());
        for r in known.filter(is_gone).collect::<Vec<_>>() {
            self.on_disconnected(&r, now);
        }
        self.look_for_ways(now);
    }

    /// Like `add_further_ways` for all paths.
    pub fn look_for_ways(&mut self, now: Time) {
        for r in self.remotes().collect::<Vec<_>>() {
            self.add_further_ways(&r, now);
        }
    }

    /// Tries the same way to the peer over other interfaces of this node.
    fn add_further_ways(&mut self, remote: &Remote, now: Time) {
        for r in self.selection.rules.relays.further_ways(remote) {
            if !self.prober.contains(&r) {
                self.add_remote(r, now);
            }
        }
    }

    /// The interface that packets to a remote leave through, if it is known.
    pub(super) fn socket_of(&self, remote: &Remote) -> Option<u32> {
        self.selection.rules.relays.link(remote).unwrap_or(*remote).socket()
    }

    /// Whether a path through a relay helps because it uses another relay or other interfaces.
    fn is_other_way(&self, remote: &Remote) -> bool {
        let Remote::Relayed { relay, local, peer } = *remote else { return false };
        let through = |r: Remote| match r {
            Remote::Relayed { relay: i, local, peer } if i == relay => Some((local, peer)),
            _ => None,
        };
        let works = || self.paths().filter_map(|p| through(p.remote));
        if works().next().is_none() {
            return self.wants_relay();
        }
        let socket = self.socket_of(remote);
        let is_direct = |p: PathStats| rank(&p.remote) == 0 && p.remote.socket() == socket;
        let is_new = self.selection.rules.relays.is_extra(relay, local)
            && works().all(|(l, _)| l != local)
            && !self.paths().any(is_direct);
        // Even if one interface fails on each side, they have a path that does not fail.
        let main = through(self.main().remote);
        let is_apart = |(l, p)| main.is_some_and(|m| m.0 != l && m.1 != p);
        is_new
            || works().all(|(_, p)| p != peer)
            || is_apart((local, peer)) && !works().any(is_apart)
    }

    /// Whether another relay should be found, if there is one: a direct path needs one in case
    /// it fails, and without a direct path, there should be two.
    pub fn wants_relay(&self) -> bool {
        let mut has_direct = false;
        let mut first = None;
        for p in self.paths() {
            match p.remote {
                Remote::Relayed { relay, .. } if first.is_some_and(|f| f != relay) => return false,
                Remote::Relayed { relay, .. } => first = Some(relay),
                _ => has_direct = true,
            }
        }
        first.is_none() || !has_direct
    }

    /// Whether the peer was found there. It may not be there any more.
    pub fn knows_relay(&self, relay: u64) -> bool {
        let is_there = |r: Remote| matches!(r, Remote::Relayed { relay: i, .. } if i == relay);
        self.prober.remotes().chain(self.remotes()).any(is_there)
    }

    /// Like [`add_remote`](Self::add_remote) for a UDP address and all interfaces.
    pub fn add_udp(&mut self, addr: SocketAddr, now: Time) {
        if !self.addrs.contains(&addr) && self.addrs.len() < MAX_ADDRESSES {
            self.addrs.push(addr);
        }
        for r in self.nics.ways(addr) {
            self.add_remote(r, now);
        }
    }

    /// Checks whether the peer can be reached there, and then uses it if it is better.
    pub fn add_remote(&mut self, remote: Remote, now: Time) {
        if self.error.is_none() && (!self.relay_only || rank(&remote) == 2) {
            self.prober.add(remote, true, now);
        }
    }

    /// Like [`add_remote`](Self::add_remote) for an address the peer accepts TCP at.
    pub fn add_tcp(&mut self, addr: SocketAddr, now: Time) {
        let known = self.tcp.iter().any(|t| t.addr == addr);
        let useful = self.error.is_none() && !self.relay_only;
        if !known && useful && self.tcp.len() < MAX_TCP_TARGETS {
            self.tcp.push(TcpTarget { addr, next: now + TCP_DELAY, tries: 0 });
        }
    }

    /// Never sends anything to the peer directly.
    pub fn forbid_direct(&mut self) {
        self.relay_only = true;
    }

    /// An address to which a TCP connection should be made now. If that succeeds, pass it
    /// to [`add_remote`](Self::add_remote).
    pub fn next_tcp(&mut self, now: Time) -> Option<SocketAddr> {
        if !self.wants_tcp() {
            return None;
        }
        let t = self.tcp.iter_mut().find(|t| now >= t.next)?;
        t.next = now + pause(5 * TCP_DELAY, t.tries);
        t.tries += 1;
        Some(t.addr)
    }

    /// Whether this node should find out now which port others see for a TCP connection.
    pub fn wants_punch(&mut self, now: Time) -> bool {
        if self.relay_only || !self.wants_tcp() {
            self.punching = Punching::default();
            return false;
        }
        let p = &mut self.punching;
        p.peer = p.peer.filter(|(_, at)| now < *at + PEER_PORT_TIME);
        let next = p.next.get_or_insert(now + PUNCH_DELAY);
        let is_due = now >= *next;
        if is_due || p.peer.is_some() {
            *next = now + PUNCH_PAUSE * (1 << p.tries.min(MAX_PUNCH_TRIES));
        }
        p.tries += u32::from(is_due);
        p.owes |= is_due;
        is_due || p.peer.is_some()
    }

    /// Whether the peer must be told that this side is ready at this port.
    pub fn owes_port(&mut self, port: SocketAddr) -> bool {
        std::mem::take(&mut self.punching.owes) && self.punching.told.replace(port) != Some(port)
    }

    /// Like [`set_candidates`](Self::set_candidates) for a list that only has a port more.
    pub fn tell_port(&mut self, list: Vec<u8>) {
        self.candidates = list;
        self.controls.insert(Control::Candidates);
    }

    /// The port of the peer to connect to now, from the one that the peer was told.
    pub fn take_punch(&mut self, is_usable: impl Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        self.punching.peer.take_if(|(a, _)| is_usable(a)).map(|(a, _)| a)
    }

    pub(super) fn wants_tcp(&self) -> bool {
        let is_direct = |p: &Path| p.usable && !p.is_suspicious() && rank(&p.remote) < 2;
        self.error.is_none() && !self.paths.iter().any(is_direct)
    }

    /// A TCP connection has ended, or the socket for an address was closed.
    pub fn on_disconnected(&mut self, remote: &Remote, now: Time) {
        self.prober.remove(remote);
        match self.paths.iter().position(|p| p.remote == *remote) {
            None => {}
            Some(0) => match self.fallback(now) {
                Some(i) => self.leave_path(i, now),
                None => {
                    // There is nothing better. Whatever works next is used.
                    self.paths[0].usable = false;
                    self.on_interrupted(|r| r == remote, now);
                }
            },
            Some(i) => {
                let outcome = self.paths[i].on_interrupted(now);
                self.remove_path(i);
                self.process(outcome, now);
            }
        }
    }

    /// Whether it helps to know if this address works. For new ones, the peer may need this
    /// side to try as well.
    pub(super) fn is_wanted(&self, remote: &Remote, is_new: bool, now: Time) -> bool {
        let (new, current) = (rank(remote), rank(&self.main().remote));
        !self.main().usable
            || self.main().is_suspicious()
            || new < current
            || new == current && now < self.chosen_at + COMPARE
            || new == 2 && !self.paths[1..].iter().any(|p| p.usable && rank(&p.remote) == 2)
            // Every interface should have one, of this node and also of the peer.
            || new == 0 && !self.paths().any(|p| {
                rank(&p.remote) == 0 && p.remote.socket() == remote.socket()
            })
            || new == 0 && is_new && !self.paths().any(|p| p.remote.addr() == remote.addr())
            || self.is_sought(remote)
            || new == 2 && self.is_other_way(remote)
            // It could help again.
            || new == current
                && now < self.last_data + ACTIVE
                && self.paths.iter().any(|p| p.remote == *remote && !p.usable)
    }

    pub(super) fn on_path_works(&mut self, remote: Remote, rtt: Duration, now: Time) {
        let i = match self.paths.iter().position(|p| p.remote == remote) {
            Some(0) => {
                self.paths[0].usable = true;
                return;
            }
            Some(i) => i,
            None => {
                self.make_space(now);
                let Ok(id) = self.session.open_path() else { return };
                self.paths.push(Path::new(id, remote, self.settings.congestion, now));
                self.paths.len() - 1
            }
        };
        self.add_further_ways(&remote, now);
        let p = &mut self.paths[i];
        (p.usable, p.last_received, p.measured_at) = (true, now, now);
        p.rtt.update(rtt, Duration::ZERO);
        let p = &self.paths[i];
        let (new, current) = (rank(&remote), rank(&self.main().remote));
        let slow = match self.main().rtt.is_known() {
            true => self.main().rtt.min(),
            // At least as long as there has been no answer.
            false => now.saturating_sub(self.main().measured_at),
        };
        let fast = p.rtt.min();
        let much = |rtt: Duration| rtt + rtt / 2 + Duration::from_millis(5);
        let faster = match (self.is_bound(&remote), self.is_bound(&self.main().remote)) {
            (true, false) => fast < much(slow),
            (false, true) => much(fast) < slow,
            _ => fast + slow / 5 + Duration::from_millis(1) < slow,
        };
        if !self.main().usable || self.main().is_suspicious() {
            self.leave_path(i, now);
        } else if new < current || new == current && faster {
            self.use_path(i, now);
        }
    }

    /// Whether it is certain which interface the path uses, if there are several.
    fn is_bound(&self, remote: &Remote) -> bool {
        remote.socket().is_some() || self.nics.list.is_empty()
    }

    /// Whether the path probably works. A direct one that was silent for longer may have been
    /// closed by a NAT.
    pub(super) fn is_fresh(&self, p: &Path, now: Time) -> bool {
        let fresh = 2 * self.measure_interval(now) + MEASURE_INTERVAL;
        p.usable && (rank(&p.remote) == 2 || now < p.last_received + fresh)
    }

    /// The best path to use if the current one does not work.
    pub(super) fn fallback(&self, now: Time) -> Option<usize> {
        let spare = self.paths.iter().enumerate().skip(1).filter(|(_, p)| self.is_fresh(p, now));
        // The peer may have left the path before, and with it others to the same address.
        let is_silent = |p: &Path| p.last_received <= self.main().last_received;
        spare
            .min_by_key(|(_, p)| {
                let is_bound = self.is_bound(&p.remote);
                (p.is_probing(), rank(&p.remote), !is_bound, is_silent(p), p.rtt.min())
            })
            .map(|(i, _)| i)
    }

    /// Uses another path because the current one is broken.
    fn leave_path(&mut self, i: usize, now: Time) {
        let old = self.main().remote;
        self.paths[0].usable = false;
        let outcome = self.paths[0].on_interrupted(now);
        self.process(outcome, now);
        self.use_path(i, now);
        self.prober.on_failed(&old, now);
        if matches!(old, Remote::Stream { .. }) && !self.prober.contains(&old) {
            // The TCP connection has ended, so this can never work again.
            if let Some(i) = self.paths.iter().position(|p| p.remote == old) {
                self.remove_path(i);
            }
        }
    }

    fn use_path(&mut self, i: usize, now: Time) {
        self.paths.swap(0, i);
        self.paths[0].resume(now);
        self.chosen_at = now;
    }

    /// The path for everything that should arrive soon.
    pub(super) fn lead(&self, now: Time) -> usize {
        let works = |p: &Path| p.usable && !p.is_probing();
        match self.fallback(now) {
            Some(i) if !works(self.main()) && works(&self.paths[i]) => i,
            _ => 0,
        }
    }

    /// All paths that may have something to do for a class. Those for data come in the order
    /// in which they are used.
    pub(super) fn turns(&self, class: usize, lead: usize, carriers: &Carriers) -> Vec<Turn> {
        let turn = |path: usize, role: Role| Turn { path, role, is_spare: false };
        // Then there is only something to repeat, which any path may do.
        let is_idle = self.is_idle(class);
        let mut out = Vec::with_capacity(self.paths.len() + 2);
        let first = carriers.paths.first().map(|(i, _)| *i);
        let carries = |i: usize| carriers.paths.iter().any(|(c, _)| *c == i);
        for (i, p) in self.paths.iter().enumerate() {
            if i != lead && p.is_probe_due() && !carries(i) && self.may_carry(class, p) {
                out.push(turn(i, Role::Probe));
            }
        }
        out.push(turn(lead, if first == Some(lead) { Role::Lead } else { Role::Control }));
        for (i, is_spare) in &carriers.paths {
            let helps = first != Some(*i);
            let is_useless = match carriers.twice {
                // Without a copy on the first path it would only be a slower one.
                true => !self.flows[class].may_copy(),
                false => self.is_paused(&self.paths[*i]),
            };
            if helps && !is_idle && is_useless || !helps && *i == lead {
                continue;
            }
            let has_all = !helps || carriers.twice && !is_useless;
            let role = if has_all { Role::Data } else { Role::Help { only_new: true } };
            out.push(Turn { path: *i, role, is_spare: *is_spare });
        }
        out
    }

    /// What to send on a path now, so that it arrives earlier than if only faster paths took
    /// all that is waiting. They have this bandwidth together. A spare one waits until they
    /// cannot take everything.
    pub(super) fn help(
        &self,
        class: usize,
        i: usize,
        first: usize,
        faster: f64,
        is_spare: bool,
    ) -> Role {
        if self.is_idle(class) {
            // It can still repeat something, but that is no reason to use a spare one.
            return if is_spare { Role::None } else { Role::Help { only_new: false } };
        }
        let earlier = self.paths[i].delay().saturating_sub(self.paths[first].delay());
        let mut meanwhile = (earlier.as_secs_f64() * faster) as u64 + 1;
        if is_spare {
            meanwhile += self.overflow(faster);
        }
        let (lost, all) = self.waiting(class, meanwhile);
        match all >= meanwhile {
            true => Role::Help { only_new: lost <= meanwhile },
            false => Role::None,
        }
    }

    /// Whether there is anything to send twice, now or later.
    pub(super) fn may_repeat(&self, class: usize) -> bool {
        let is_own = |id: u64| self.streams.get(&id).is_some_and(|s| s.load.class == class);
        self.paths.len() > 1
            && (!self.flows[class].copies.is_empty()
                || self.paths.iter().any(|p| p.overdue_at(class, is_own).is_some()))
    }

    /// Repeats what is still on its way on other paths, if it probably got lost or arrives
    /// earlier on this one. There is nothing else to do, so either this is the end, or the
    /// peer cannot take more before it has that.
    pub(super) fn overtake(&mut self, class: usize, i: usize, now: Time) -> bool {
        if self.paths.len() < 2 || !self.has_room(class, i, now) {
            return false;
        }
        let own = |id: &u64| self.streams.get(id).is_some_and(|s| s.load.class == class);
        if (0..self.paths.len())
            .all(|o| o == i || self.paths[o].overdue_at(class, |id| own(&id)).is_none())
        {
            return false;
        }
        let limit = self.allowed_at(i, now).filter(|at| now < *at);
        let streams = &self.streams;
        let is_own = |id: u64| streams.get(&id).is_some_and(|s| s.load.class == class);
        if let Some(at) = self.paths[i].paced_until(now).max(limit) {
            let is_due = |p: &Path| p.overdue_at(class, is_own).is_some_and(|at| now >= at);
            if (0..self.paths.len()).any(|o| o != i && is_due(&self.paths[o])) {
                self.paths[i].send_at = Some(at);
            }
            return false;
        }
        let arrival = now + self.paths[i].delay();
        for other in (0..self.paths.len()).filter(|o| *o != i) {
            let lost = self.paths[other].overtake(class, arrival, now, is_own);
            if !lost.is_empty() {
                self.process(Outcome { lost, ..Outcome::default() }, now);
                return true;
            }
        }
        false
    }

    /// When [`overtake`](Self::overtake) has something to do.
    pub(super) fn overtake_at(&self, now: Time) -> Option<Time> {
        if self.paths.len() < 2 {
            return None;
        }
        let idle = (0..self.flows.len()).filter(|c| self.is_idle(*c));
        idle.filter_map(|c| self.overtake_class_at(c, now)).min()
    }

    fn overtake_class_at(&self, class: usize, now: Time) -> Option<Time> {
        let is_own = |id: u64| self.streams.get(&id).is_some_and(|s| s.load.class == class);
        if self.paths.iter().all(|p| p.overdue_at(class, is_own).is_none()) {
            return None;
        }
        let carriers = self.carriers(class, self.lead(now), now).paths;
        let is_free = |i: usize| !self.paths[i].blocked && self.has_room(class, i, now);
        let due = |(i, p): (usize, &Path)| {
            let mut others = carriers.iter().filter(|(o, is_spare)| *o != i && !is_spare);
            p.overdue_at(class, is_own).filter(|_| others.any(|(o, _)| is_free(*o)))
        };
        self.paths.iter().enumerate().filter_map(due).filter(|at| *at > now).min()
    }

    /// The path that acknowledges packets from there: the way they came, if it works. The
    /// main path may not work, which this side does not notice while it has no data to send.
    /// Besides, it tells the peer how well its paths work.
    pub(super) fn ack_path(&self, r: &Receiving) -> Option<usize> {
        let Some(from) = r.from() else { return Some(0) };
        match self.paths.iter().position(|p| p.remote == from) {
            Some(i) if i == 0 || self.paths[i].usable => Some(i),
            // That way may lead in one direction only.
            Some(_) => Some(0),
            None => r.is_crowded().then_some(0),
        }
    }

    pub(super) fn is_ack_due(&self, i: usize, now: Time) -> bool {
        let mut due = self.receiving.values().filter(|r| r.ack_at().is_some_and(|at| now >= at));
        due.any(|r| self.ack_path(r) == Some(i))
    }

    /// Of the paths that the peer uses.
    pub(super) fn longest_round_trip(&self, now: Time) -> Duration {
        let used = self.paths.iter().skip(1).filter(|p| p.last_received + IN_USE > now);
        used.map(|p| p.rtt.get()).fold(self.main().rtt.get(), Duration::max)
    }

    fn measure_interval(&self, now: Time) -> Duration {
        match now < self.last_data + ACTIVE {
            true => MEASURE_INTERVAL,
            false => self.settings.keep_alive.max(MEASURE_INTERVAL),
        }
    }

    /// When to check whether a path that is not in use still works.
    pub(super) fn measure_at(&self, p: &Path, now: Time) -> Option<Time> {
        (p.usable && !p.is_waiting()).then_some(p.measured_at + self.measure_interval(now))
    }

    /// A packet that only finds out how well a path works that is not in use.
    pub(super) fn next_measurement(&mut self, now: Time) -> Option<(Remote, Vec<u8>)> {
        let due = |p: &Path| self.measure_at(p, now).is_some_and(|at| now >= at);
        let p = self.paths[1..].iter().position(due)? + 1;
        let p = &mut self.paths[p];
        p.measured_at = now;
        let mut payload = Vec::new();
        Frame::Ping.encode(&mut payload);
        let number = self.session.next_number(p.id)?;
        let packet = self.session.seal(p.id, &payload, now).ok()?;
        // Nothing has to be repeated if it gets lost.
        p.on_sent(number, packet.len(), vec![Content::Datagram], now);
        Some((p.remote, packet))
    }

    /// Not for the main one.
    fn remove_path(&mut self, i: usize) {
        let p = self.paths.swap_remove(i);
        self.stats.lost_packets += p.lost_packets;
        self.session.close_path(p.id);
    }

    fn make_space(&mut self, now: Time) {
        while self.paths.len() > MAX_SPARE_PATHS {
            let oldest = |(_, p): &(usize, &Path)| (p.usable, p.last_received);
            let spare = self.paths.iter().enumerate().skip(1);
            let Some((i, _)) = spare.min_by_key(oldest) else { return };
            let outcome = self.paths[i].on_interrupted(now);
            self.prober.remove(&self.paths[i].remote);
            self.remove_path(i);
            self.process(outcome, now);
        }
    }

    /// A packet was received.
    pub(super) fn on_arrival(&mut self, from: Remote, now: Time) {
        match self.paths.iter_mut().position(|p| p.remote == from) {
            Some(0) => {
                self.paths[0].last_received = now;
                self.paths[0].on_received(now);
            }
            Some(i) if self.paths[i].usable => self.paths[i].last_received = now,
            // The address of the peer has changed, or it found this way first.
            _ => self.prober.add(from, false, now),
        }
    }

    pub(super) fn on_challenge(&mut self, from: Remote, token: u64) {
        if self.answers.len() < MAX_ANSWERS {
            self.answers.push_back((from, token));
        }
    }

    pub(super) fn on_path_timers(&mut self, now: Time) {
        for i in 1..self.paths.len() {
            if self.paths[i].blocked {
                continue;
            }
            let outcome = self.paths[i].on_timeout(true, now);
            self.process(outcome, now);
            if self.paths[i].is_suspicious() {
                let outcome = self.paths[i].on_interrupted(now);
                self.process(outcome, now);
                self.paths[i].usable = false;
                self.prober.on_failed(&self.paths[i].remote, now);
            }
        }
        // While the link takes no packets, silence means nothing, unless there is another.
        let fallback = self.fallback(now);
        if !self.main().blocked || fallback.is_some() {
            let others = fallback.is_some_and(|i| !self.paths[i].is_probing());
            let outcome = self.paths[0].on_timeout(others, now);
            self.process(outcome, now);
        }
        if self.main().is_suspicious()
            && let Some(i) = fallback
        {
            self.leave_path(i, now);
        }
        // Nothing works, so paths that failed before are worth another try now.
        let is_lost = self.main().is_suspicious();
        if is_lost && !std::mem::replace(&mut self.is_lost, is_lost) {
            self.prober.restart(now);
        }
        self.is_lost = is_lost;
    }

    /// Something for an address that may not work.
    pub(super) fn next_probe(&mut self, now: Time) -> Option<(Remote, Vec<u8>)> {
        let mut out = Vec::new();
        if let Some((to, token)) = self.answers.pop_front() {
            Frame::Answer(token).encode(&mut out);
            return Some((to, out));
        }
        let mut prober = std::mem::take(&mut self.prober);
        let challenge = prober.poll(now, |r, is_new| self.is_wanted(r, is_new, now));
        self.prober = prober;
        let c = challenge?;
        // Kind, token and length take 11 bytes.
        let padding = if c.large { MAX_PAYLOAD - 11 } else { 0 };
        Frame::Challenge { token: c.token, padding }.encode(&mut out);
        Some((c.remote, out))
    }

    pub(super) fn seal_probe(
        &mut self,
        to: Remote,
        payload: &[u8],
        now: Time,
    ) -> Option<(Remote, Vec<u8>)> {
        let path = self.probe_path()?;
        match self.session.seal(path, payload, now) {
            Ok(packet) => Some((to, self.count(&to, packet, now))),
            Err(_) => {
                self.end(ConnectionError::Expired, None);
                None
            }
        }
    }

    /// Where to acknowledge packets from remotes that are not known to work, and whether that
    /// is enough.
    fn ack_elsewhere(&self, r: &Receiving) -> Option<(Remote, bool)> {
        let from = r.from()?;
        match self.paths.iter().position(|p| p.remote == from) {
            Some(i) if i == 0 || self.paths[i].usable => None,
            Some(_) => Some((from, false)),
            None => (!r.is_crowded()).then_some((from, true)),
        }
    }

    pub(super) fn next_ack_elsewhere(&mut self, now: Time) -> Option<(PathId, Remote, Vec<u8>)> {
        let due = |r: &Receiving| r.ack_at().is_some_and(|at| now >= at);
        let (peer_path, to, enough) = self.receiving.iter().find_map(|(p, r)| {
            let (to, enough) = self.ack_elsewhere(r).filter(|_| due(r))?;
            (enough || !r.is_copied()).then_some((*p, to, enough))
        })?;
        let path = match self.paths.iter().find(|p| p.remote == to) {
            Some(p) => p.id,
            None => self.probe_path()?,
        };
        let r = self.receiving.get_mut(&peer_path)?;
        let (ranges, _, delay) = if enough { r.acknowledge(now) } else { r.copy(now) }?;
        let mut out = Vec::new();
        put_ack(&mut out, peer_path, ranges, delay.as_micros() as u64);
        Some((path, to, out))
    }

    fn probe_path(&mut self) -> Option<PathId> {
        if self.probe_path.is_none() {
            self.probe_path = self.session.open_path().ok();
        }
        self.probe_path
    }
}

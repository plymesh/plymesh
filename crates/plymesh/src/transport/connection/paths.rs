//! Which way packets take. One path is used at a time, and others stay as a fallback.
//!
//! Both sides decide on their own: a direct UDP path is preferred to a direct TCP one, and
//! that to a relay. Without answers on the path in use, the next best one is used at once,
//! and the broken one has to prove first that it works again.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{Candidates, Transport};
use plymesh_proto::session::{MAX_PAYLOAD, PathId};

use super::super::frame::{Frame, Violation, put_ack};
use super::super::path::{Content, Control, Path, Receiving};
use super::super::probe::pause;
use super::{Connection, ConnectionError};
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
/// The same after a check had no answer.
const MEASURE_AGAIN: Duration = Duration::from_secs(1);
/// Checks without an answer after which a path counts as broken.
const MAX_MISSES: u32 = 3;
/// The application is active for this long after the last data.
const ACTIVE: Duration = Duration::from_secs(30);
/// Addresses of the peer that are remembered.
const MAX_ADDRESSES: usize = 32;
/// After finding a path, how long to look for an equal one that is faster.
const COMPARE: Duration = Duration::from_secs(2);
/// Time UDP has before TCP is tried, too, and between attempts at first.
const TCP_DELAY: Duration = Duration::from_secs(2);

/// Kinds of paths in the order of preference.
fn rank(remote: &Remote) -> u8 {
    match remote {
        Remote::Udp(_) | Remote::UdpFrom { .. } => 0,
        Remote::Stream { .. } => 1,
        Remote::Relayed { .. } => 2,
    }
}

/// An address of the peer that needs a TCP connection first.
#[derive(Debug, Clone, Copy)]
pub(super) struct TcpTarget {
    addr: SocketAddr,
    pub next: Time,
    tries: u32,
}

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
        for a in addrs(Transport::Tcp) {
            self.add_tcp(a, now);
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
        let known = self.prober.remotes().chain(self.remotes());
        let gone: Vec<_> = known.filter(|r| !self.nics.has_socket_of(r)).collect();
        for r in gone {
            self.on_disconnected(&r, now);
        }
        self.try_addresses(now);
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

    pub(super) fn wants_tcp(&self) -> bool {
        let is_direct = |p: &Path| p.usable && !p.is_suspicious() && rank(&p.remote) < 2;
        self.error.is_none() && !is_direct(&self.path) && !self.spare.iter().any(is_direct)
    }

    /// A TCP connection has ended, or the socket for an address was closed.
    pub fn on_disconnected(&mut self, remote: &Remote, now: Time) {
        self.prober.remove(remote);
        if let Some(i) = self.spare.iter().position(|p| p.remote == *remote) {
            let outcome = self.spare[i].on_interrupted(now);
            self.remove_spare(i);
            self.process(outcome);
        } else if self.path.remote == *remote {
            match self.fallback(now) {
                Some(i) => self.leave_path(i, now),
                None => {
                    // There is nothing better. Whatever works next is used.
                    self.path.usable = false;
                    self.on_interrupted(|r| r == remote, now);
                }
            }
        }
    }

    /// Whether it helps to know if this address works. For new ones, the peer may need this
    /// side to try as well.
    pub(super) fn is_wanted(&self, remote: &Remote, is_new: bool, now: Time) -> bool {
        let (new, current) = (rank(remote), rank(&self.path.remote));
        !self.path.usable
            || self.path.is_suspicious()
            || new < current
            || new == current && now < self.chosen_at + COMPARE
            || new == 2 && !self.spare.iter().any(|p| p.usable && rank(&p.remote) == 2)
            // Every interface should have one, of this node and also of the peer.
            || new == 0 && !self.paths().any(|p| {
                rank(&p.remote) == 0 && p.remote.socket() == remote.socket()
            })
            || new == 0 && is_new && !self.paths().any(|p| p.remote.addr() == remote.addr())
    }

    pub(super) fn on_path_works(&mut self, remote: Remote, rtt: Duration, now: Time) {
        if self.path.remote == remote {
            self.path.usable = true;
            return;
        }
        let i = match self.spare.iter().position(|p| p.remote == remote) {
            Some(i) => i,
            None => {
                self.make_space(now);
                let Ok(id) = self.session.open_path() else { return };
                self.spare.push(Path::new(id, remote, self.settings.congestion, now));
                self.spare.len() - 1
            }
        };
        let p = &mut self.spare[i];
        (p.usable, p.last_received, p.measured_at, p.misses) = (true, now, now, 0);
        p.rtt.update(rtt, Duration::ZERO);
        let (new, current) = (rank(&remote), rank(&self.path.remote));
        let (fast, slow) = (p.rtt.min(), self.path.rtt.min());
        let much = |rtt: Duration| rtt + rtt / 2 + Duration::from_millis(5);
        let faster = match (self.is_bound(&remote), self.is_bound(&self.path.remote)) {
            (true, false) => fast < much(slow),
            (false, true) => much(fast) < slow,
            _ => fast + slow / 5 + Duration::from_millis(1) < slow,
        };
        if !self.path.usable || self.path.is_suspicious() {
            self.leave_path(i, now);
        } else if new < current || new == current && faster {
            self.use_path(i, now);
        }
    }

    /// Whether it is certain which interface the path uses, if there are several.
    fn is_bound(&self, remote: &Remote) -> bool {
        remote.socket().is_some() || self.nics.list.is_empty()
    }

    /// The best path to use if the current one does not work.
    pub(super) fn fallback(&self, now: Time) -> Option<usize> {
        // A direct path that was silent for longer may have been closed by a NAT.
        let fresh = 2 * self.measure_interval(now) + MEASURE_INTERVAL;
        let usable = |p: &Path| p.usable && (rank(&p.remote) == 2 || now < p.last_received + fresh);
        let spare = self.spare.iter().enumerate().filter(|(_, p)| usable(p));
        // The peer may have left the path before, and with it others to the same address.
        let is_silent = |p: &Path| p.last_received <= self.path.last_received;
        spare
            .min_by_key(|(_, p)| {
                (rank(&p.remote), !self.is_bound(&p.remote), is_silent(p), p.rtt.min())
            })
            .map(|(i, _)| i)
    }

    /// Uses another path because the current one is broken.
    fn leave_path(&mut self, i: usize, now: Time) {
        let old = self.path.remote;
        self.path.usable = false;
        let outcome = self.path.on_interrupted(now);
        self.process(outcome);
        self.use_path(i, now);
        self.prober.on_failed(&old, now);
        if matches!(old, Remote::Stream { .. }) && !self.prober.contains(&old) {
            // The TCP connection has ended, so this can never work again.
            if let Some(i) = self.spare.iter().position(|p| p.remote == old) {
                self.remove_spare(i);
            }
        }
    }

    fn use_path(&mut self, i: usize, now: Time) {
        std::mem::swap(&mut self.path, &mut self.spare[i]);
        self.path.resume(now);
        self.chosen_at = now;
        self.paced_until = None;
    }

    fn measure_interval(&self, now: Time) -> Duration {
        match now < self.last_data + ACTIVE {
            true => MEASURE_INTERVAL,
            false => self.settings.keep_alive.max(MEASURE_INTERVAL),
        }
    }

    /// When to check whether a path that is not in use still works.
    pub(super) fn measure_at(&self, p: &Path, now: Time) -> Option<Time> {
        let interval = match p.misses {
            0 => self.measure_interval(now),
            _ => MEASURE_AGAIN,
        };
        (p.usable && !p.is_waiting()).then_some(p.measured_at + interval)
    }

    /// A packet that only finds out how well a path works that is not in use.
    pub(super) fn next_measurement(&mut self, now: Time) -> Option<(Remote, Vec<u8>)> {
        let due = |p: &Path| self.measure_at(p, now).is_some_and(|at| now >= at);
        let i = self.spare.iter().position(due)?;
        let p = &mut self.spare[i];
        // Until the answer arrives.
        p.misses += 1;
        p.measured_at = now;
        let mut payload = Vec::new();
        Frame::Ping.encode(&mut payload);
        let number = self.session.next_number(p.id)?;
        let packet = self.session.seal(p.id, &payload, now).ok()?;
        // Nothing has to be repeated if it gets lost.
        p.on_sent(number, packet.len(), vec![Content::Datagram], now);
        Some((p.remote, packet))
    }

    fn remove_spare(&mut self, i: usize) {
        let p = self.spare.swap_remove(i);
        self.stats.lost_packets += p.lost_packets;
        self.session.close_path(p.id);
    }

    fn make_space(&mut self, now: Time) {
        while self.spare.len() >= MAX_SPARE_PATHS {
            let oldest = |(_, p): &(usize, &Path)| (p.usable, p.last_received);
            let Some((i, _)) = self.spare.iter().enumerate().min_by_key(oldest) else { return };
            let outcome = self.spare[i].on_interrupted(now);
            self.prober.remove(&self.spare[i].remote);
            self.remove_spare(i);
            self.process(outcome);
        }
    }

    /// A packet was received.
    pub(super) fn on_arrival(&mut self, from: Remote, now: Time) {
        if self.path.remote == from {
            self.path.last_received = now;
            return self.path.on_received(now);
        }
        match self.spare.iter_mut().find(|p| p.remote == from) {
            Some(p) if p.usable => p.last_received = now,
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
        for i in 0..self.spare.len() {
            let outcome = self.spare[i].on_timeout_unused(now);
            self.process(outcome);
        }
        for i in 0..self.spare.len() {
            let p = &self.spare[i];
            if p.misses >= MAX_MISSES && self.measure_at(p, now).is_some_and(|at| now >= at) {
                let p = &mut self.spare[i];
                (p.usable, p.misses) = (false, 0);
                self.prober.on_failed(&p.remote, now);
            }
        }
        // While the link takes no packets, silence means nothing, unless there is another.
        if !self.blocked || self.fallback(now).is_some() {
            let outcome = self.path.on_timeout(now);
            self.process(outcome);
        }
        if self.path.is_probing()
            && let Some(i) = self.fallback(now)
        {
            // One probe can get lost, but not if packets arrive on another path meanwhile.
            let p = &self.spare[i];
            let is_equal = rank(&p.remote) <= rank(&self.path.remote);
            let is_left = is_equal && p.last_received > self.path.last_received;
            if self.path.is_suspicious() || is_left {
                self.leave_path(i, now);
            }
        }
        // Nothing works, so paths that failed before are worth another try now.
        let is_lost = self.path.is_suspicious();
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
            Ok(packet) => Some((to, self.count(packet))),
            Err(_) => {
                self.end(ConnectionError::Expired, None);
                None
            }
        }
    }

    /// Where to acknowledge packets that did not come from the path in use: on the way they
    /// came. The path in use may not work, which this side does not notice while it has no
    /// data to send. Besides, it tells the peer how well its paths work.
    ///
    /// The second value tells whether this is enough. If that way did not work before, it
    /// may lead in one direction only.
    pub(super) fn ack_elsewhere(&self, r: &Receiving) -> Option<(Remote, bool)> {
        let from = r.from().filter(|from| *from != self.path.remote && !r.is_crowded())?;
        let known = self.spare.iter().find(|p| p.remote == from);
        Some((from, known.is_none_or(|p| p.usable)))
    }

    pub(super) fn next_ack_elsewhere(&mut self, now: Time) -> Option<(PathId, Remote, Vec<u8>)> {
        let due = |r: &Receiving| r.ack_at().is_some_and(|at| now >= at);
        let (peer_path, to, enough) = self.receiving.iter().find_map(|(p, r)| {
            let (to, enough) = self.ack_elsewhere(r).filter(|_| due(r))?;
            (enough || !r.is_copied()).then_some((*p, to, enough))
        })?;
        let path = match self.spare.iter().find(|p| p.remote == to) {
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

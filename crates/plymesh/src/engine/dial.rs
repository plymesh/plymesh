//! Connecting to a node on behalf of the application.
//!
//! All ways of reaching the node are tried at almost the same time. The first one with an
//! answer is used, since only one attempt may reveal who this node is. The others go on
//! if that one does not succeed.

use std::net::SocketAddr;
use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::attempt::{self, Attempt, AttemptId};
use plymesh_proto::carrier::Remote;
use plymesh_proto::identity::NodeId;
use plymesh_proto::simultaneous::GRACE;

use super::{CONNECT_TIMEOUT, ConnectError, Engine, Entry, Home, Key, Owner, UNUSED, config};
use crate::addr::{Access, NodeAddr};
use crate::nics::Nics;
use crate::transport::Wakers;

/// Between trying several addresses.
const STAGGER: Duration = Duration::from_millis(50);
/// Time UDP has before TCP is tried, too.
const TCP_DELAY: Duration = Duration::from_secs(1);
/// How long an attempt that got an answer has for completing, at first.
const ROUTE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_ADDRESSES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    To(Remote),
    /// Needs a TCP connection first.
    Tcp(SocketAddr),
}

struct Try {
    way: Way,
    remote: Remote,
    attempt: Attempt,
}

pub struct Dial {
    pub addr: NodeAddr,
    pub relays: Vec<u64>,
    /// Those of them that were not given, but may know how to reach the node.
    others: Vec<u64>,
    deadline: Time,
    /// What to try, and when.
    due: Vec<(Time, Way)>,
    tries: Vec<Try>,
    /// The attempt that got an answer first, and when to look at the others again.
    pub chosen: Option<(AttemptId, Time)>,
    failures: u32,
    pub waiting: Wakers,
}

impl Dial {
    fn new(addr: NodeAddr, relays: Vec<u64>, others: Vec<u64>, nics: &Nics, now: Time) -> Self {
        let udp = nics.all_ways(addr.direct.iter().copied()).into_iter().map(Way::To);
        let mut due: Vec<_> =
            (0..).zip(udp.take(MAX_ADDRESSES)).map(|(i, w)| (now + STAGGER * i, w)).collect();
        let start = if due.is_empty() { now } else { now + TCP_DELAY };
        let tcp = addr.tcp.iter().take(MAX_ADDRESSES).map(|a| Way::Tcp(*a));
        due.extend((0..).zip(tcp).map(|(i, w)| (start + STAGGER * i, w)));
        Self {
            addr,
            relays,
            others,
            deadline: now + CONNECT_TIMEOUT,
            due,
            tries: Vec::new(),
            chosen: None,
            failures: 0,
            waiting: Wakers::default(),
        }
    }

    pub fn is_relay_only(&self) -> bool {
        self.addr.direct.is_empty() && self.addr.tcp.is_empty()
    }

    /// The node was found at a relay.
    pub fn add_route(&mut self, route: Remote, now: Time) {
        let known = |w: &Way| *w == Way::To(route);
        if !self.due.iter().any(|(_, w)| known(w)) && !self.tries.iter().any(|t| known(&t.way)) {
            self.due.push((now, Way::To(route)));
        }
    }

    pub fn uses(&self, remote: &Remote) -> bool {
        self.tries.iter().any(|t| t.remote == *remote)
    }

    fn next_way(&mut self, now: Time) -> Option<Way> {
        let i = self.due.iter().position(|(at, _)| now >= *at)?;
        Some(self.due.swap_remove(i).1)
    }

    /// Stops an attempt, and tries the same way again later.
    fn give_up(&mut self, i: usize, now: Time) -> AttemptId {
        let t = self.tries.swap_remove(i);
        self.due.push((now + GRACE, t.way));
        t.attempt.id()
    }

    pub fn next_wakeup(&self) -> Time {
        let waiting = |t: &&Try| self.chosen.is_none_or(|(id, _)| t.attempt.id() == id);
        let tries = self.tries.iter().filter(waiting).map(|t| t.attempt.next_wakeup());
        let due = self.due.iter().map(|(at, _)| *at).min();
        let next = match self.chosen {
            Some((_, until)) if self.tries.len() > 1 => Some(until),
            Some((_, until)) => due.map(|at| at.max(until)),
            None => due,
        };
        tries.chain(next).fold(self.deadline, Time::min)
    }
}

impl Engine {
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
        if self.relay_only {
            addr.direct.clear();
            addr.tcp.clear();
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
        let is_empty =
            |a: &NodeAddr| a.relays.is_empty() && a.direct.is_empty() && a.tcp.is_empty();
        if is_empty(&addr) {
            // Others use the same relays, as a rule.
            addr.relays.extend(self.relays.values().filter(|h| h.own).map(|h| h.addr.clone()));
        }
        if is_empty(&addr) {
            return Err(ConnectError::NoAddress);
        }
        let mut relays = Vec::new();
        for r in addr.relays.clone() {
            if let Ok(i) = self.add_relay(r, vec![Access::Listed], false, now) {
                if let Some(h) = self.relays.get_mut(&i) {
                    h.relay.visit(addr.node, now);
                }
                self.find(i, addr.node, now);
                relays.push(i);
            }
        }
        // This node's own relays may exchange packets with those.
        let is_other = |(i, h): &(&u64, &Home)| h.own && !relays.contains(i);
        let others: Vec<_> = match relays.is_empty() {
            true => Vec::new(),
            false => self.relays.iter().filter(is_other).map(|(i, _)| *i).collect(),
        };
        others.iter().for_each(|i| self.find(*i, addr.node, now));
        relays.extend(&others);
        let dial = Dial::new(addr, relays, others, &self.nics, now);
        let p = self.peers.entry(key.clone()).or_default();
        p.dial = Some(dial);
        p.error = None;
        p.connecting += 1;
        self.watch_peer(key);
        self.end_refused(now);
        Ok(())
    }

    /// Does not wait for nodes that can only be reached through relays that refuse access.
    pub(super) fn end_refused(&mut self, now: Time) {
        let mut refused = Vec::new();
        for (key, p) in &mut self.peers {
            let Some(d) = p.dial.as_ref().filter(|d| d.is_relay_only()) else { continue };
            let refusal = |i: &u64| self.relays.get(i)?.relay.refusal_for(&key.0);
            let given = d.relays.iter().filter(|i| !d.others.contains(i));
            let mut all = given.map(refusal);
            let is_useless = |i: &u64| {
                refusal(i).is_some() || self.relays.get(i).is_none_or(|h| h.relay.lacks(&key.0))
            };
            if let Some(Some(first)) = all.next()
                && all.all(|r| r.is_some())
                && d.others.iter().all(is_useless)
            {
                p.error = Some(ConnectError::RelayRefused(first));
                refused.push(key.clone());
            }
        }
        refused.iter().for_each(|key| self.end_dial(key, now));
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

    pub(super) fn end_dial(&mut self, key: &Key, now: Time) {
        let Some(mut d) = self.peers.get_mut(key).and_then(|p| p.dial.take()) else { return };
        self.stop_search(&d.relays, key);
        if let Some((id, _)) = d.chosen {
            self.resolve(key, |r| r.on_failed(id), now);
        }
        d.waiting.wake();
    }

    /// Others may still be searching for the same node.
    pub(super) fn stop_search(&mut self, relays: &[u64], key: &Key) {
        if self.peers.iter().any(|(k, p)| k.0 == key.0 && p.dial.is_some()) {
            return;
        }
        for i in relays {
            let seeks = |e: &Entry| e.key.0 == key.0 && e.sought().any(|r| r == *i);
            if self.connections.values().any(seeks) {
                continue;
            }
            if let Some(h) = self.relays.get_mut(i) {
                h.relay.forget(&key.0);
            }
        }
    }

    pub(super) fn on_dial_timers(&mut self, key: &Key, now: Time) {
        let Some(p) = self.peers.get_mut(key) else { return };
        let Some(d) = p.dial.as_mut() else { return };
        if now >= d.deadline {
            let is_online = |i: &u64| self.relays.get(i).is_some_and(|h| h.relay.is_online());
            if d.is_relay_only() && !d.relays.is_empty() && !d.relays.iter().any(is_online) {
                p.error = Some(ConnectError::RelayUnreachable);
            }
            return self.end_dial(key, now);
        }
        if let Some((id, until)) = d.chosen {
            let others = d.tries.len() > 1 || d.due.iter().any(|(at, _)| now >= *at);
            let i = d.tries.iter().position(|t| t.attempt.id() == id);
            let i = i.filter(|i| d.tries[*i].attempt.is_expired(now) || others && now >= until);
            if let Some(i) = i {
                self.on_attempt_failed(key, i, now);
            }
        }
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
        if d.chosen.is_none() {
            while let Some(i) = d.tries.iter().position(|t| t.attempt.is_expired(now)) {
                d.give_up(i, now);
            }
            let mut tcp = Vec::new();
            while let Some(way) = d.next_way(now) {
                match way {
                    Way::To(remote) => {
                        let config = config(&self.key, &key.1, &self.settings, &self.codes);
                        match config.and_then(|c| Attempt::connect(c, key.0, now)) {
                            Ok(attempt) => d.tries.push(Try { way, remote, attempt }),
                            Err(_) => d.due.push((now + GRACE, way)),
                        }
                    }
                    Way::Tcp(addr) => {
                        // In case nothing comes of it.
                        d.due.push((now + attempt::TIMEOUT, way));
                        tcp.push(addr);
                    }
                }
            }
            tcp.into_iter().for_each(|a| self.connect_tcp(Owner::Dial(key.clone()), a));
        }
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
        for t in &mut d.tries {
            if d.chosen.is_none_or(|(id, _)| t.attempt.id() == id) {
                while let Some(p) = t.attempt.poll(now) {
                    self.outgoing.push_back((t.remote, p));
                }
            }
        }
    }

    fn on_attempt_failed(&mut self, key: &Key, i: usize, now: Time) {
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
        let id = d.give_up(i, now);
        if d.chosen.take_if(|(chosen, _)| *chosen == id).is_some() {
            d.failures += 1;
            self.resolve(key, |r| r.on_failed(id), now);
        }
    }

    /// Returns whether the TCP connection is still needed.
    pub(super) fn on_dial_connected(&mut self, key: &Key, remote: Remote, now: Time) -> bool {
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return false };
        let Some(way) = remote.addr().map(Way::Tcp) else { return false };
        let config = config(&self.key, &key.1, &self.settings, &self.codes);
        let Ok(attempt) = config.and_then(|c| Attempt::connect(c, key.0, now)) else {
            return false;
        };
        d.due.retain(|(_, w)| *w != way);
        d.tries.push(Try { way, remote, attempt });
        self.watch_peer(key.clone());
        true
    }

    pub(super) fn on_dial_disconnected(&mut self, remote: &Remote, now: Time) {
        let affected = |p: &super::Peer| p.dial.as_ref().is_some_and(|d| d.uses(remote));
        let keys: Vec<_> = self.peers.iter().filter(|(_, p)| affected(p)).collect();
        for key in keys.into_iter().map(|(k, _)| k.clone()).collect::<Vec<_>>() {
            let dial = self.peers.get(&key).and_then(|p| p.dial.as_ref());
            if let Some(i) = dial.and_then(|d| d.tries.iter().position(|t| t.remote == *remote)) {
                self.on_attempt_failed(&key, i, now);
            }
            self.watch_peer(key);
        }
    }

    /// The network interfaces have changed.
    pub(super) fn on_dial_nics(&mut self, now: Time) {
        let dials = self.peers.values().filter_map(|p| p.dial.as_ref());
        let used: Vec<_> = dials.flat_map(|d| &d.tries).map(|t| t.remote).collect();
        for r in used {
            if !self.nics.has_socket_of(&r) {
                self.on_dial_disconnected(&r, now);
            }
        }
        for (key, p) in &mut self.peers {
            let Some(d) = &mut p.dial else { continue };
            let gone = |w: &Way| matches!(w, Way::To(r) if !self.nics.has_socket_of(r));
            d.due.retain(|(_, w)| !gone(w));
            for r in
                self.nics.all_ways(d.addr.direct.iter().copied()).into_iter().take(MAX_ADDRESSES)
            {
                d.add_route(r, now);
            }
            self.peer_timers.insert(key.clone());
            self.peers_due = Some(Time::ZERO);
        }
    }

    pub(super) fn on_dial_packet(&mut self, key: &Key, from: Remote, packet: &[u8], now: Time) {
        let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
        let Some(i) = d.tries.iter().position(|t| t.remote == from) else { return };
        let t = &mut d.tries[i];
        let id = t.attempt.id();
        match d.chosen {
            Some((chosen, _)) if chosen != id => return,
            Some(_) => {}
            // The peer is connecting, too. See whether that works.
            None if super::lock(&self.resolvers).get(key).is_some_and(|r| !r.is_idle()) => return,
            None => {}
        }
        let result = t.attempt.receive(packet, now);
        if d.chosen.is_none() && t.attempt.is_answered() {
            d.chosen = Some((id, now + ROUTE_TIMEOUT * (1 << d.failures.min(4))));
            self.resolve(
                key,
                |r| {
                    r.connect(id);
                    Vec::new()
                },
                now,
            );
        }
        match result {
            Ok(Some(e)) => {
                let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) else { return };
                // Confirms the last packets. If this gets lost, the peer repeats them
                // for a while, without any effect.
                while let Some(p) = d.tries[i].attempt.poll(now) {
                    self.outgoing.push_back((from, p));
                }
                let routes = d.tries.iter().map(|t| t.way).chain(d.due.iter().map(|(_, w)| *w));
                let routes: Vec<_> = routes.collect();
                let relays = d.relays.clone();
                let standing = e.standing;
                let Some(conn) = self.on_established(key.clone(), id, from, e, now) else {
                    return self.on_attempt_failed(key, i, now);
                };
                self.keep_ways(conn, routes, relays, now);
                self.resolve(key, |r| r.on_completed(id, standing), now);
                // Unless the peer's session is used.
                if let Some(d) = self.peers.get_mut(key).and_then(|p| p.dial.as_mut()) {
                    d.chosen = None;
                    d.tries.swap_remove(i);
                }
            }
            Ok(None) => {}
            Err(_) => self.on_attempt_failed(key, i, now),
        }
    }

    /// The new connection may find a better path, or need another one later.
    fn keep_ways(&mut self, id: u64, ways: Vec<Way>, relays: Vec<u64>, now: Time) {
        let Some(e) = self.connections.get_mut(&id) else { return };
        for way in ways {
            match way {
                Way::To(remote) => match remote.addr().filter(|_| remote.is_udp()) {
                    Some(addr) => e.conn.add_udp(addr, now),
                    None => e.conn.add_remote(remote, now),
                },
                Way::Tcp(addr) => e.conn.add_tcp(addr, now),
            }
        }
        e.relays = relays;
    }
}

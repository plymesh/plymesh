//! Other relays with which this one exchanges packets, so that nodes can reach each other
//! although each is only connected to one of them.
//!
//! Every relay address begins with a tag of the relay that has assigned it. So a packet
//! shows by itself which relay it has to go to, and no relay can claim an address that
//! belongs to another one. A packet from another relay only goes to nodes that are connected
//! here, and never on to a third relay.
//!
//! Both relays have to be configured to share a group. The newest revocation lists of the
//! networks they share are kept the same.

mod dial;

use std::collections::VecDeque;
use std::time::Duration;

use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{Assembler, close};
use plymesh_proto::handshake::{Config, Established};
use plymesh_proto::identity::NodeId;
use plymesh_proto::membership::{NetworkId, RevocationList};
use plymesh_proto::peering::Message;
use plymesh_proto::session::{Event, PathId, Session, destination};
use plymesh_proto::{Forwarded, RelayTag, Relayed, Time};
use tracing::{debug, info, warn};

use super::{Core, Count, Group};
use crate::bucket::Bucket;
use crate::limits::Packet;
use dial::Dial;
pub use dial::{Target, Task};

const PING_INTERVAL: Duration = Duration::from_secs(5);
/// While waiting for the answer.
const PING_AGAIN: Duration = Duration::from_secs(1);
const MAX_PINGS: u32 = 4;
/// If both relays connect at the same time, both keep the session that was started by the
/// one with the lower ID.
const RACE: Duration = Duration::from_secs(10);
/// Packets may still arrive on the way the last session has used.
const OVERLAP: Duration = Duration::from_secs(10);
const ASK_AGAIN: Duration = Duration::from_secs(1);
/// In case something has changed that the other relay did not tell.
const ASK_ANYWAY: Duration = Duration::from_secs(60);

/// Another relay, and what may be exchanged with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSettings {
    /// For logs and metrics.
    pub name: String,
    pub node: NodeId,
    /// Host names or IP addresses, each with a port. If there are none, the other relay has
    /// to connect.
    pub hosts: Vec<String>,
    pub groups: Vec<Group>,
    /// Bytes per second in each direction, or zero for no limit.
    pub rate: u64,
}

/// How much was exchanged with another relay since the start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerUsage {
    pub sent: Count,
    pub received: Count,
}

/// The state of the session with another relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo<'a> {
    pub name: &'a str,
    pub remote: Option<Remote>,
    pub round_trip_time: Option<Duration>,
    pub rate: u64,
    pub usage: PeerUsage,
}

struct Link {
    session: Session,
    path: PathId,
    remote: Remote,
    /// By this relay.
    initiated: bool,
    since: Time,
    next_ping: Time,
    /// Without an answer.
    pings: u32,
    nonce: u64,
    asked: Time,
}

impl Link {
    fn new(remote: Remote, e: Established, initiated: bool, now: Time) -> Option<Self> {
        let mut session = e.session;
        let path = session.open_path().ok()?;
        Some(Self {
            session,
            path,
            remote,
            initiated,
            since: now,
            next_ping: now,
            pings: 0,
            nonce: 0,
            asked: now,
        })
    }

    fn send(&mut self, msg: &Message, now: Time, out: &mut VecDeque<(Remote, Vec<u8>)>) {
        let sealed = msg.encode().and_then(|m| self.session.seal(self.path, &m, now));
        out.extend(sealed.ok().map(|p| (self.remote, p)));
    }

    /// Sends what the session itself wants to send.
    fn flush(&mut self, now: Time, out: &mut VecDeque<(Remote, Vec<u8>)>) {
        while let Ok(Some(p)) = self.session.poll(self.path, now) {
            out.push_back((self.remote, p));
        }
    }

    fn close(mut self, code: u16, now: Time, out: &mut VecDeque<(Remote, Vec<u8>)>) {
        self.session.close(code);
        self.flush(now, out);
    }
}

/// What the other relay said about a group.
struct Share {
    group: Group,
    /// Sequence number of its newest revocation list, once known.
    theirs: Option<u64>,
    refused: bool,
    due: Time,
    /// A list that is arriving.
    list: Option<(u64, Assembler)>,
}

pub(super) struct Peer {
    settings: PeerSettings,
    pub tag: RelayTag,
    /// Sessions that this relay has started win over others.
    prefers_own: bool,
    link: Option<Link>,
    /// Accepted, but the other relay has not used it yet.
    waiting: Option<Link>,
    previous: Option<(Remote, Time)>,
    dial: Dial,
    shares: Vec<Share>,
    pub outgoing: Bucket,
    pub incoming: Bucket,
    messages: Bucket,
    lookups: Bucket,
    round_trip_time: Option<Duration>,
    pub usage: PeerUsage,
}

impl Peer {
    fn new(i: usize, settings: PeerSettings, own: &NodeId, config: &Config, now: Time) -> Self {
        let share =
            |g: &Group| Share { group: *g, theirs: None, refused: false, due: now, list: None };
        let (node, hosts) = (settings.node, settings.hosts.clone());
        Self {
            tag: (&node).into(),
            prefers_own: *own < node,
            link: None,
            waiting: None,
            previous: None,
            dial: Dial::new(i, node, hosts, config.clone(), now),
            shares: settings.groups.iter().map(share).collect(),
            outgoing: Bucket::bytes(settings.rate, now),
            incoming: Bucket::bytes_received(settings.rate, now),
            messages: Bucket::new(2000.0, 4000.0, now),
            lookups: Bucket::new(500.0, 1000.0, now),
            round_trip_time: None,
            usage: PeerUsage::default(),
            settings,
        }
    }

    pub fn shares(&self, group: &Group) -> bool {
        self.settings.groups.contains(group)
    }

    /// Where to send packets.
    pub fn remote(&self) -> Option<Remote> {
        self.link.as_ref().map(|l| l.remote)
    }

    /// Whether packets from this address come from the other relay.
    pub fn sends_from(&self, remote: &Remote, now: Time) -> bool {
        self.remote() == Some(*remote)
            || self.previous.is_some_and(|(r, until)| r == *remote && now < until)
    }

    pub fn uses(&self, remote: &Remote) -> bool {
        self.remote() == Some(*remote)
            || self.waiting.as_ref().is_some_and(|l| l.remote == *remote)
            || self.previous.is_some_and(|(r, _)| r == *remote)
            || self.dial.uses(remote)
    }

    /// Whether to ask the other relay for nodes of this group now.
    pub fn can_find(&mut self, group: &Group, now: Time) -> bool {
        let shares = self.shares.iter().any(|s| s.group == *group && !s.refused);
        self.link.is_some() && shares && self.lookups.take(1, now)
    }

    pub fn send(&mut self, msg: &Message, now: Time, out: &mut VecDeque<(Remote, Vec<u8>)>) {
        if let Some(l) = &mut self.link {
            l.send(msg, now, out);
        }
    }

    /// There is a new session. Returns whether it is used.
    fn adopt(&mut self, new: Link, now: Time, out: &mut VecDeque<(Remote, Vec<u8>)>) -> bool {
        let is_race = |old: &Link| now < old.since + RACE && old.initiated != new.initiated;
        if self.link.as_ref().is_some_and(is_race) && new.initiated != self.prefers_own {
            new.close(close::REPLACED, now, out);
            return false;
        }
        let is_first = self.link.is_none();
        let old = self.link.replace(new);
        let name = &self.settings.name;
        if let Some(l) = &mut self.link {
            self.dial.on_session(&l.remote, l.initiated, now);
            l.ping(now, out);
            match is_first {
                true => info!(peer = %name, remote = %l.remote, "connected to the other relay"),
                false => debug!(peer = %name, remote = %l.remote, "new session with the relay"),
            }
        }
        if let Some(old) = old {
            self.previous = Some((old.remote, now + OVERLAP));
            old.close(close::REPLACED, now, out);
        }
        for s in &mut self.shares {
            (s.theirs, s.due) = (None, now);
        }
        true
    }

    fn lose(&mut self, now: Time) {
        if self.link.take().is_some() {
            info!(peer = %self.settings.name, "lost the other relay");
            self.round_trip_time = None;
            self.dial.on_lost(now);
        }
    }

    fn on_timers(
        &mut self,
        newest: impl Fn(&Group) -> (u64, Vec<Message>),
        out: &mut VecDeque<(Remote, Vec<u8>)>,
        tasks: &mut VecDeque<Task>,
        now: Time,
    ) {
        self.waiting.take_if(|l| now >= l.since + RACE);
        self.previous.take_if(|(_, until)| now >= *until);
        let is_dead =
            |l: &Link| l.session.is_closed(now) || now >= l.next_ping && l.pings >= MAX_PINGS;
        if self.link.as_ref().is_some_and(is_dead) {
            self.lose(now);
        }
        if let Some(l) = &mut self.link {
            if now >= l.next_ping {
                l.ping(now, out);
            }
            l.flush(now, out);
            for s in self.shares.iter_mut().filter(|s| now >= s.due) {
                let (ours, list) = newest(&s.group);
                if s.theirs.is_some_and(|theirs| theirs < ours) {
                    list.iter().for_each(|m| l.send(m, now, out));
                    s.due = now + ASK_AGAIN;
                    continue;
                }
                l.send(&Message::Ask { group: s.group }, now, out);
                let is_known = s.theirs.is_some() || s.refused;
                s.due = now + if is_known { ASK_ANYWAY } else { ASK_AGAIN };
            }
        }
        if self.dial.on_timers(now, out, tasks) {
            let peer = &self.settings.name;
            warn!(%peer, "cannot reach the other relay, or it does not list this one");
        }
    }

    fn next_wakeup(&self) -> Time {
        let link = self.link.iter().flat_map(|l| {
            let shares = self.shares.iter().map(|s| s.due);
            shares.chain([l.next_ping]).chain(l.session.next_wakeup())
        });
        let others = self.waiting.iter().map(|l| l.since + RACE);
        let others = others.chain(self.previous.map(|(_, until)| until));
        link.chain(others).fold(self.dial.next_wakeup(), Time::min)
    }
}

impl Link {
    fn ping(&mut self, now: Time, out: &mut VecDeque<(Remote, Vec<u8>)>) {
        self.nonce += 1;
        self.asked = now;
        self.pings += 1;
        self.next_ping = now + PING_AGAIN;
        self.send(&Message::Ping { nonce: self.nonce, padding: 0 }, now, out);
    }
}

impl Core {
    pub(super) fn new_peers(
        settings: &[PeerSettings],
        own: &NodeId,
        config: &Config,
        now: Time,
    ) -> Vec<Peer> {
        let all = settings.iter().cloned().enumerate();
        all.map(|(i, s)| Peer::new(i, s, own, config, now)).collect()
    }

    /// Other relays, in the order of the configuration.
    pub fn peers(&self) -> impl Iterator<Item = PeerInfo<'_>> {
        self.peers.iter().map(|p| PeerInfo {
            name: &p.settings.name,
            remote: p.remote(),
            round_trip_time: p.round_trip_time,
            rate: p.settings.rate,
            usage: p.usage,
        })
    }

    /// Something to do for the I/O layer. Call after [`poll`](Self::poll).
    pub fn next_task(&mut self) -> Option<Task> {
        self.tasks.pop_front()
    }

    /// The result of [`Task::Resolve`], which is empty if it failed.
    pub fn on_resolved(&mut self, peer: usize, targets: Vec<Target>, now: Time) {
        self.peers[peer].dial.on_resolved(targets, now);
        self.peers_due = Time::ZERO;
    }

    /// The I/O layer has started with [`Task::Connect`]. If the connection cannot be made, it
    /// calls [`on_disconnect`](Self::on_disconnect).
    pub fn on_connecting(&mut self, peer: usize, remote: Remote, now: Time) {
        self.peers[peer].dial.on_connecting(remote, now);
        self.peers_due = Time::ZERO;
    }

    pub(super) fn on_peer_accepted(&mut self, remote: Remote, e: Established, now: Time) {
        let Some(p) = self.peers.iter_mut().find(|p| p.settings.node == e.peer) else { return };
        p.waiting = Link::new(remote, e, false, now);
        self.peers_due = Time::ZERO;
    }

    pub(super) fn on_peer_disconnect(&mut self, remote: &Remote, now: Time) {
        for i in 0..self.peers.len() {
            let p = &mut self.peers[i];
            p.dial.on_disconnect(remote);
            p.waiting.take_if(|l| l.remote == *remote);
            p.previous.take_if(|(r, _)| r == remote);
            if p.remote() == Some(*remote) {
                self.lose_peer(i, now);
            }
        }
        self.peers_due = Time::ZERO;
    }

    fn lose_peer(&mut self, i: usize, now: Time) {
        self.peers[i].lose(now);
        self.searches.forget(self.peers[i].tag);
        self.peers_due = Time::ZERO;
    }

    /// Processes a packet if it belongs to a session with another relay, or to an attempt to
    /// make one.
    pub(super) fn receive_from_peer(&mut self, remote: Remote, packet: &[u8], now: Time) -> bool {
        if let Some(id) = destination(packet) {
            let has = |l: &Option<Link>| l.as_ref().is_some_and(|l| l.session.local_id() == id);
            let Some(i) = self.peers.iter().position(|p| has(&p.link) || has(&p.waiting)) else {
                return false;
            };
            self.on_peer_packet(i, has(&self.peers[i].waiting), packet, now);
            self.peers_due = Time::ZERO;
            return true;
        }
        for i in 0..self.peers.len() {
            let p = &mut self.peers[i];
            if p.link.as_mut().is_some_and(|l| l.session.on_reset(packet)) {
                // It has restarted.
                self.lose_peer(i, now);
                return true;
            }
            if p.dial.uses(&remote) {
                let done = p.dial.receive(remote, packet, now, &mut self.outgoing);
                if let Some(link) = done.and_then(|e| Link::new(remote, e, true, now)) {
                    p.adopt(link, now, &mut self.outgoing);
                }
                self.peers_due = Time::ZERO;
                // It may be connecting to this one from the same address, too.
            }
        }
        false
    }

    fn on_peer_packet(&mut self, i: usize, is_waiting: bool, packet: &[u8], now: Time) {
        let p = &mut self.peers[i];
        let Some(l) = (if is_waiting { &mut p.waiting } else { &mut p.link }) else { return };
        let Ok(received) = l.session.open(packet, now) else {
            if !is_waiting && l.session.is_closed(now) {
                self.lose_peer(i, now);
            }
            return;
        };
        if is_waiting {
            let Some(link) = p.waiting.take() else { return };
            if !p.adopt(link, now, &mut self.outgoing) {
                return;
            }
        }
        match received.event {
            Event::Data(data) if p.messages.take(1, now) => {
                if let Ok(Some(msg)) = Message::decode(&data) {
                    self.on_peer_message(i, msg, now);
                }
            }
            Event::Closed(code) => match p.waiting.take_if(|_| code == close::REPLACED) {
                Some(next) => drop(p.adopt(next, now, &mut self.outgoing)),
                None => self.lose_peer(i, now),
            },
            _ => {}
        }
        if let Some(l) = &mut self.peers[i].link {
            l.flush(now, &mut self.outgoing);
        }
    }

    fn sequence(&self, group: &Group) -> u64 {
        let revoked = self.groups.get(group).and_then(|g| g.revoked.as_ref());
        revoked.map_or(0, |r| r.sequence)
    }

    fn on_peer_message(&mut self, i: usize, msg: Message, now: Time) {
        let answer = match msg {
            Message::Ping { nonce, .. } => Message::Pong { nonce },
            Message::Pong { nonce } => {
                let p = &mut self.peers[i];
                if let Some(l) = p.link.as_mut().filter(|l| l.nonce == nonce && l.pings > 0) {
                    p.round_trip_time = Some(now.saturating_sub(l.asked));
                    (l.pings, l.next_ping) = (0, l.asked + PING_INTERVAL);
                }
                return;
            }
            Message::Ask { group } => {
                let sequence = self.sequence(&group);
                match self.peers[i].shares.iter_mut().find(|s| s.group == group) {
                    Some(s) => {
                        if s.refused {
                            s.due = now;
                        }
                        Message::Shares { group, sequence }
                    }
                    None => Message::Refuses { group },
                }
            }
            Message::Shares { group, sequence } => {
                let ours = self.sequence(&group);
                let p = &mut self.peers[i];
                let Some(s) = p.shares.iter_mut().find(|s| s.group == group) else { return };
                if s.refused {
                    info!(peer = %p.settings.name, %group, "the other relay shares this group now");
                }
                (s.theirs, s.refused) = (Some(sequence), false);
                s.due = if sequence < ours { now } else { now + ASK_ANYWAY };
                return;
            }
            Message::Refuses { group } => {
                let p = &mut self.peers[i];
                let Some(s) = p.shares.iter_mut().find(|s| s.group == group) else { return };
                if !s.refused {
                    let peer = &p.settings.name;
                    warn!(%peer, %group, "the other relay is not configured to share this group");
                }
                (s.theirs, s.refused, s.due) = (None, true, now + ASK_ANYWAY);
                return;
            }
            Message::List { network, sequence, index, count, data } => {
                match self.on_peer_list(i, network, sequence, (index, count, data), now) {
                    Some(answer) => answer,
                    None => return,
                }
            }
            Message::Lookup { request, group, node } => {
                if !self.peers[i].shares(&group) {
                    Message::Refuses { group }
                } else {
                    // Only nodes that are here. Questions do not travel further.
                    let address = self.registered(&group, &node);
                    Message::Found { request, address }
                }
            }
            Message::Found { request, address } => {
                // It can only speak for its own addresses.
                let tag = self.peers[i].tag;
                let address = address.filter(|a| a.relay() == tag);
                return self.on_found(i, request, address, now);
            }
        };
        self.peers[i].send(&answer, now, &mut self.outgoing);
    }

    fn on_peer_list(
        &mut self,
        i: usize,
        network: NetworkId,
        sequence: u64,
        (index, count, data): (u8, u8, Vec<u8>),
        now: Time,
    ) -> Option<Message> {
        let group = Group::Network(network);
        let ours = self.sequence(&group);
        let s = self.peers[i].shares.iter_mut().find(|s| s.group == group)?;
        if ours >= sequence {
            return Some(Message::Shares { group, sequence: ours });
        }
        if s.list.as_ref().is_none_or(|(known, _)| *known != sequence) {
            s.list = Some((sequence, Assembler::new(count)));
        }
        let Some((_, assembler)) = &mut s.list else { return None };
        let signed = assembler.add(index, count, data).ok()??;
        s.list = None;
        // It is signed by the network, so it does not matter where it comes from.
        let list = RevocationList::verify(&signed, &network).ok()?;
        self.apply_list(network, list, signed, now);
        Some(Message::Shares { group, sequence: self.sequence(&group) })
    }

    /// There is a newer list, which others should get at once.
    pub(super) fn tell_peers(&mut self, group: &Group, sequence: u64, now: Time) {
        let shares = self.peers.iter_mut().flat_map(|p| &mut p.shares);
        for s in shares.filter(|s| s.group == *group) {
            if s.theirs.is_some_and(|theirs| theirs < sequence) {
                s.due = now;
            }
        }
        self.peers_due = Time::ZERO;
    }

    /// A packet from another relay for a node that is connected here.
    pub(super) fn on_forwarded(&mut self, from: &Remote, f: &Forwarded<'_>, now: Time) {
        let Some((i, group, to)) = self.end_of(from, f, now) else {
            self.misdirected += 1;
            return;
        };
        let Some(g) = self.groups.get_mut(&group) else { return };
        let len = Relayed::OVERHEAD + f.inner.packet.len();
        let p = &mut self.peers[i];
        // The limit of the node counts where it is connected.
        let group = (&group, &mut g.bucket);
        let packet = Packet { node: None, group, peer: Some(&mut p.incoming) };
        match self.quotas.take(packet, len, now) {
            Ok(()) => {
                g.usage.forwarded.add(len);
                p.usage.received.add(len);
                self.outgoing.extend(f.inner.encode().ok().map(|packet| (to, packet)));
            }
            Err(reached) => g.usage.over_limit[reached as usize].add(len),
        }
    }

    fn end_of(
        &self,
        from: &Remote,
        f: &Forwarded<'_>,
        now: Time,
    ) -> Option<(usize, Group, Remote)> {
        let i = self.peers.iter().position(|p| p.sends_from(from, now))?;
        let p = &self.peers[i];
        let (target, to) = self.find(&f.inner.destination)?;
        let group = self.registrations.get(&target)?.group;
        let is_valid = f.route.is_empty()
            && f.inner.source.relay() == p.tag
            && group.tag() == f.group
            && p.shares(&group);
        is_valid.then_some((i, group, to))
    }

    pub(super) fn on_peer_timers(&mut self, now: Time) {
        if now < self.peers_due {
            return;
        }
        for i in 0..self.peers.len() {
            let had_link = self.peers[i].link.is_some();
            let groups = &self.groups;
            let newest = |group: &Group| {
                let g = groups.get(group).and_then(|g| Some((g.revoked.as_ref()?, &g.signed)));
                let (Some((list, signed)), Group::Network(id)) = (g, group) else {
                    return (0, Vec::new());
                };
                let parts = Message::list(*id, list.sequence, signed);
                (list.sequence, parts.unwrap_or_default())
            };
            self.peers[i].on_timers(newest, &mut self.outgoing, &mut self.tasks, now);
            if had_link && self.peers[i].link.is_none() {
                self.lose_peer(i, now);
            }
        }
        self.peers_due = self.peers.iter().map(Peer::next_wakeup).fold(Time::MAX, Time::min);
    }

    pub(super) fn leave_peers(&mut self, now: Time) {
        for p in &mut self.peers {
            for l in [p.link.take(), p.waiting.take()].into_iter().flatten() {
                l.close(close::SHUTTING_DOWN, now, &mut self.outgoing);
            }
        }
    }
}

//! Other relays with which this one exchanges packets, so that nodes can reach each other
//! although each is only connected to one of them.
//!
//! Every relay address begins with a tag of the relay that has assigned it. So a packet
//! shows by itself which relay it has to go to, and no relay can claim an address that
//! belongs to another one.
//!
//! There are two kinds of other relays. Those in the configuration may belong to somebody
//! else. Both have to share a group, and packets from there only go to nodes that are
//! connected here. Those of a [`mesh`](super::mesh) belong together and also pass on packets
//! for each other.
//!
//! The newest revocation lists of the networks that two relays share are kept the same.

mod dial;

use std::sync::PoisonError;
use std::time::Duration;

use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{Assembler, close};
use plymesh_proto::handshake::{Config, Established};
use plymesh_proto::identity::NodeId;
use plymesh_proto::membership::{NetworkId, RevocationList};
use plymesh_proto::peering::Message;
use plymesh_proto::session::{Event, destination};
use plymesh_proto::{Forwarded, RelayTag, Relayed, Time};
use tracing::{debug, info, warn};

use super::link::{Link, Outgoing};
use super::routes::Routes;
use super::{Core, Count, Group};
use crate::bucket::Bucket;
use crate::limits::Packet;
use dial::Dial;
pub use dial::{Target, Task};

const PING_INTERVAL: Duration = Duration::from_secs(5);
/// Links of a mesh are measured.
const MEASURE_INTERVAL: Duration = Duration::from_millis(200);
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

/// The state of another relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo<'a> {
    pub name: &'a str,
    /// Of the session, if there is one.
    pub remote: Option<Remote>,
    /// Whether packets can get there, maybe through others.
    pub is_up: bool,
    pub round_trip_time: Option<Duration>,
    pub rate: u64,
    pub usage: PeerUsage,
    /// Names of the relays in between, if it belongs to the mesh.
    pub between: Option<Vec<&'a str>>,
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

/// How another relay should be connected.
pub(super) struct Wanted {
    pub settings: PeerSettings,
    /// If it belongs to the mesh.
    pub routes: Option<Vec<Vec<RelayTag>>>,
    /// Whether there should be a session with it.
    pub is_linked: bool,
}

pub(super) struct Peer {
    pub settings: PeerSettings,
    /// Sessions that this relay has started win over others.
    prefers_own: bool,
    pub is_linked: bool,
    pub link: Option<Link>,
    /// Accepted, but the other relay has not used it yet.
    waiting: Option<Link>,
    previous: Option<(Remote, Time)>,
    dial: Dial,
    /// Of the mesh.
    pub routes: Option<Routes>,
    was_reachable: bool,
    shares: Vec<Share>,
    pub outgoing: Bucket,
    pub incoming: Bucket,
    messages: Bucket,
    lookups: Bucket,
    pub usage: PeerUsage,
}

/// Where an answer goes.
pub(super) enum Back {
    /// To the relay on the other end of the session.
    Link(RelayTag),
    /// First to one relay, and then to others.
    Way(RelayTag, Vec<RelayTag>),
}

impl Peer {
    fn new(wanted: Wanted, own: &NodeId, config: &Config, now: Time) -> Self {
        let settings =
            PeerSettings { hosts: Vec::new(), groups: Vec::new(), ..wanted.settings.clone() };
        let node = settings.node;
        let mut out = Self {
            prefers_own: *own < node,
            is_linked: false,
            link: None,
            waiting: None,
            previous: None,
            dial: Dial::new(node, config.clone()),
            routes: None,
            was_reachable: false,
            shares: Vec::new(),
            outgoing: Bucket::bytes(settings.rate, now),
            incoming: Bucket::bytes_received(settings.rate, now),
            messages: Bucket::new(2000.0, 4000.0, now),
            lookups: Bucket::new(500.0, 1000.0, now),
            usage: PeerUsage::default(),
            settings,
        };
        out.update(wanted, now, &mut Outgoing::new());
        out
    }

    fn update(&mut self, wanted: Wanted, now: Time, out: &mut Outgoing) {
        let Wanted { settings, routes, is_linked } = wanted;
        if settings.rate != self.settings.rate {
            self.outgoing.set_rate(settings.rate, now);
            self.incoming = Bucket::bytes_received(settings.rate, now);
        }
        self.shares.retain(|s| settings.groups.contains(&s.group));
        for group in &settings.groups {
            if !self.shares(group) {
                let new =
                    Share { group: *group, theirs: None, refused: false, due: now, list: None };
                self.shares.push(new);
            }
        }
        match (routes, &mut self.routes) {
            (Some(new), Some(routes)) => routes.set(&new, now),
            (Some(new), empty) => empty.insert(Routes::default()).set(&new, now),
            (None, routes) => *routes = None,
        }
        self.is_linked = is_linked;
        if !is_linked {
            self.close(close::SHUTTING_DOWN, now, out);
        }
        self.dial.set_hosts(settings.hosts.clone(), self.link.is_some(), now);
        self.settings = settings;
    }

    pub fn shares(&self, group: &Group) -> bool {
        self.shares.iter().any(|s| s.group == *group)
    }

    pub fn is_in_mesh(&self) -> bool {
        self.routes.is_some()
    }

    /// Where to send packets.
    pub fn remote(&self) -> Option<Remote> {
        self.link.as_ref().map(|l| l.remote)
    }

    /// Whether packets can get there, maybe through others.
    pub fn is_reachable(&self) -> bool {
        self.routes.as_ref().map_or(self.link.is_some(), Routes::is_up)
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
        self.is_reachable() && shares && self.lookups.take(1, now)
    }

    /// There is a new session. Returns whether it is used.
    fn adopt(&mut self, new: Link, now: Time, out: &mut Outgoing) -> bool {
        let is_race = |old: &Link| now < old.since + RACE && old.initiated != new.initiated;
        if !self.is_linked
            || self.link.as_ref().is_some_and(is_race) && new.initiated != self.prefers_own
        {
            new.close(close::REPLACED, now, out);
            return false;
        }
        let (name, remote) = (&self.settings.name, new.remote);
        self.dial.on_session(&remote, new.initiated, now);
        match self.link.replace(new) {
            None => info!(peer = %name, %remote, "connected to the other relay"),
            Some(old) => {
                debug!(peer = %name, %remote, "new session with the relay");
                self.previous = Some((old.remote, now + OVERLAP));
                old.close(close::REPLACED, now, out);
            }
        }
        self.link.iter_mut().for_each(|l| l.on_timers(now, out));
        self.ask(now);
        true
    }

    /// Asks again what the other relay shares.
    fn ask(&mut self, now: Time) {
        for s in &mut self.shares {
            (s.theirs, s.due) = (None, now);
        }
    }

    fn lose(&mut self, now: Time) {
        if self.link.take().is_some() {
            info!(peer = %self.settings.name, "lost the other relay");
            self.dial.on_lost(now);
        }
    }

    fn close(&mut self, code: u16, now: Time, out: &mut Outgoing) {
        for l in [self.link.take(), self.waiting.take()].into_iter().flatten() {
            l.close(code, now, out);
        }
    }

    /// Returns messages for the other relay, which may have to go through others.
    fn on_timers(
        &mut self,
        newest: impl Fn(&Group) -> (u64, Vec<Message>),
        now: Time,
        out: &mut Outgoing,
    ) -> (Vec<Message>, Vec<Task>) {
        self.waiting.take_if(|l| now >= l.since + RACE);
        self.previous.take_if(|(_, until)| now >= *until);
        if let Some(l) = &mut self.link {
            l.on_timers(now, out);
        }
        let mut messages = Vec::new();
        let is_reachable = self.is_reachable();
        if is_reachable && !std::mem::replace(&mut self.was_reachable, is_reachable) {
            self.ask(now);
        }
        self.was_reachable = is_reachable;
        for s in self.shares.iter_mut().filter(|s| is_reachable && now >= s.due) {
            let (ours, list) = newest(&s.group);
            if s.theirs.is_some_and(|theirs| theirs < ours) {
                messages.extend(list);
                s.due = now + ASK_AGAIN;
                continue;
            }
            messages.push(Message::Ask { group: s.group });
            let is_known = s.theirs.is_some() || s.refused;
            s.due = now + if is_known { ASK_ANYWAY } else { ASK_AGAIN };
        }
        let (tasks, has_failed) = self.dial.on_timers(now, out);
        if has_failed {
            let peer = &self.settings.name;
            warn!(%peer, "cannot reach the other relay, or it does not list this one");
        }
        (messages, tasks)
    }

    fn next_wakeup(&self) -> Time {
        let link = self.link.iter().map(Link::next_wakeup);
        let shares = self.shares.iter().filter(|_| self.is_reachable()).map(|s| s.due);
        let routes = self.routes.iter().map(Routes::next_wakeup);
        let others = self.waiting.iter().map(|l| l.since + RACE);
        let others = others.chain(self.previous.map(|(_, until)| until));
        link.chain(shares).chain(routes).chain(others).fold(self.dial.next_wakeup(), Time::min)
    }
}

impl Core {
    /// Connects to these other relays, and to no others.
    pub(super) fn set_peers(&mut self, all: Vec<Wanted>, now: Time) {
        let mut old = std::mem::take(&mut self.peers);
        for wanted in all {
            let tag = RelayTag::from(&wanted.settings.node);
            let peer = match old.remove(&tag) {
                Some(mut known) => {
                    known.update(wanted, now, &mut self.outgoing);
                    known
                }
                None => Peer::new(wanted, &self.key.node_id(), &self.peer_config, now),
            };
            self.peers.insert(tag, peer);
        }
        for (tag, mut gone) in old {
            info!(peer = %gone.settings.name, "the other relay is not in the plan any more");
            gone.close(close::SHUTTING_DOWN, now, &mut self.outgoing);
            self.searches.forget(tag);
        }
        let linked = self.peers.values().filter(|p| p.is_linked).map(|p| p.settings.node);
        *self.accepted.write().unwrap_or_else(PoisonError::into_inner) = linked.collect();
        self.peers_due = Time::ZERO;
    }

    /// Other relays, sorted by name.
    pub fn peers(&self) -> Vec<PeerInfo<'_>> {
        let name = |tag: &RelayTag| self.peers.get(tag).map_or("?", |p| p.settings.name.as_str());
        let all = self.peers.values().map(|p| {
            let between = p.routes.as_ref().and_then(Routes::current);
            PeerInfo {
                name: &p.settings.name,
                remote: p.remote(),
                is_up: p.is_reachable(),
                round_trip_time: match &p.routes {
                    Some(routes) => routes.round_trip_time(),
                    None => p.link.as_ref().and_then(Link::round_trip_time),
                },
                rate: p.settings.rate,
                usage: p.usage,
                between: between.map(|b| b.iter().map(name).collect()),
            }
        });
        let mut all: Vec<_> = all.collect();
        all.sort_by_key(|p| p.name);
        all
    }

    /// Something to do for the I/O layer. Call after [`poll`](Self::poll).
    pub fn next_task(&mut self) -> Option<Task> {
        self.tasks.pop_front()
    }

    /// The result of [`Task::Resolve`], which is empty if it failed.
    pub fn on_resolved(&mut self, peer: RelayTag, targets: Vec<Target>, now: Time) {
        if let Some(p) = self.peers.get_mut(&peer) {
            p.dial.on_resolved(targets, now);
        }
        self.peers_due = Time::ZERO;
    }

    /// The I/O layer has started with [`Task::Connect`]. If the connection cannot be made, it
    /// calls [`on_disconnect`](Self::on_disconnect).
    pub fn on_connecting(&mut self, peer: RelayTag, remote: Remote, now: Time) {
        if let Some(p) = self.peers.get_mut(&peer) {
            p.dial.on_connecting(remote, now);
        }
        self.peers_due = Time::ZERO;
    }

    pub(super) fn on_peer_accepted(&mut self, remote: Remote, e: Established, now: Time) {
        let Some(p) = self.peers.get_mut(&(&e.peer).into()) else { return };
        if p.settings.node == e.peer {
            p.waiting = Link::new(remote, e, false, now);
            self.peers_due = Time::ZERO;
        }
    }

    pub(super) fn on_peer_disconnect(&mut self, remote: &Remote, now: Time) {
        let mut lost = Vec::new();
        for (tag, p) in &mut self.peers {
            p.dial.on_disconnect(remote);
            p.waiting.take_if(|l| l.remote == *remote);
            p.previous.take_if(|(r, _)| r == remote);
            if p.remote() == Some(*remote) {
                lost.push(*tag);
            }
        }
        lost.into_iter().for_each(|tag| self.lose_peer(tag, now));
        self.peers_due = Time::ZERO;
    }

    fn lose_peer(&mut self, tag: RelayTag, now: Time) {
        if let Some(p) = self.peers.get_mut(&tag) {
            p.lose(now);
        }
        self.on_link_changed(tag, now);
        for (other, p) in &self.peers {
            if !p.is_reachable() {
                self.searches.forget(*other);
            }
        }
        self.peers_due = Time::ZERO;
    }

    /// Processes a packet if it belongs to a session with another relay, or to an attempt to
    /// make one.
    pub(super) fn receive_from_peer(&mut self, remote: Remote, packet: &[u8], now: Time) -> bool {
        if let Some(id) = destination(packet) {
            let has = |l: &Option<Link>| l.as_ref().is_some_and(|l| l.is_for(id));
            let mut all = self.peers.iter();
            let Some((tag, p)) = all.find(|(_, p)| has(&p.link) || has(&p.waiting)) else {
                return false;
            };
            self.on_peer_packet(*tag, has(&p.waiting), packet, now);
            self.peers_due = Time::ZERO;
            return true;
        }
        let mut changed = None;
        for (tag, p) in &mut self.peers {
            if p.link.as_mut().is_some_and(|l| l.on_reset(packet)) {
                // It has restarted.
                let tag = *tag;
                self.lose_peer(tag, now);
                return true;
            }
            if p.dial.uses(&remote) {
                let done = p.dial.receive(remote, packet, now, &mut self.outgoing);
                if let Some(link) = done.and_then(|e| Link::new(remote, e, true, now))
                    && p.adopt(link, now, &mut self.outgoing)
                {
                    changed = Some(*tag);
                }
                self.peers_due = Time::ZERO;
                // It may be connecting to this one from the same address, too.
            }
        }
        changed.into_iter().for_each(|tag| self.on_link_changed(tag, now));
        false
    }

    fn on_peer_packet(&mut self, tag: RelayTag, is_waiting: bool, packet: &[u8], now: Time) {
        let Some(p) = self.peers.get_mut(&tag) else { return };
        let Some(l) = (if is_waiting { &mut p.waiting } else { &mut p.link }) else { return };
        let Some(received) = l.open(packet, now) else {
            if !is_waiting && l.is_closed(now) {
                self.lose_peer(tag, now);
            }
            return;
        };
        if is_waiting {
            let Some(link) = p.waiting.take() else { return };
            if !p.adopt(link, now, &mut self.outgoing) {
                return;
            }
            self.on_link_changed(tag, now);
        }
        let Some(p) = self.peers.get_mut(&tag) else { return };
        match received.event {
            Event::Data(data) if p.messages.take(1, now) => {
                if let Ok(Some(msg)) = Message::decode(&data) {
                    self.on_link_message(tag, msg, now);
                }
            }
            Event::Closed(code) => match p.waiting.take_if(|_| code == close::REPLACED) {
                Some(next) => drop(p.adopt(next, now, &mut self.outgoing)),
                None => self.lose_peer(tag, now),
            },
            _ => {}
        }
        if let Some(l) = self.peers.get_mut(&tag).and_then(|p| p.link.as_mut()) {
            l.flush(now, &mut self.outgoing);
        }
    }

    /// A message from the other end of a session.
    fn on_link_message(&mut self, tag: RelayTag, msg: Message, now: Time) {
        match msg {
            Message::Pong { nonce } => {
                let Some(p) = self.peers.get_mut(&tag) else { return };
                let interval = if p.is_in_mesh() { MEASURE_INTERVAL } else { PING_INTERVAL };
                let Some(l) = &mut p.link else { return };
                let is_new = l.quality().is_none();
                l.on_pong(nonce, interval, now);
                if is_new {
                    self.on_link_changed(tag, now);
                }
            }
            Message::Routed { ahead, behind, message } => {
                self.on_routed(tag, (ahead, behind), message, now);
            }
            Message::Report { plan, links } => self.on_report(tag, plan, &links, now),
            Message::Plan { id, index, count, data } => {
                self.on_plan_part(tag, id, (index, count, data), now);
            }
            msg => self.on_peer_message(tag, &Back::Link(tag), msg, now),
        }
    }

    pub(super) fn sequence(&self, group: &Group) -> u64 {
        let revoked = self.groups.get(group).and_then(|g| g.revoked.as_ref());
        revoked.map_or(0, |r| r.sequence)
    }

    /// A message from another relay, which may have come through others.
    pub(super) fn on_peer_message(&mut self, tag: RelayTag, back: &Back, msg: Message, now: Time) {
        let Some(p) = self.peers.get_mut(&tag) else { return };
        let answer = match msg {
            Message::Ping { nonce, .. } => Message::Pong { nonce },
            Message::Ask { group } => {
                let answer = match p.shares.iter_mut().find(|s| s.group == group) {
                    Some(s) => {
                        if s.refused {
                            s.due = now;
                        }
                        Message::Shares { group, sequence: self.sequence(&group) }
                    }
                    None => Message::Refuses { group },
                };
                self.peers_due = Time::ZERO;
                answer
            }
            Message::Shares { group, sequence } => {
                let ours = self.sequence(&group);
                let Some(p) = self.peers.get_mut(&tag) else { return };
                let Some(s) = p.shares.iter_mut().find(|s| s.group == group) else { return };
                if s.refused {
                    info!(peer = %p.settings.name, %group, "the other relay shares this group now");
                }
                (s.theirs, s.refused) = (Some(sequence), false);
                s.due = if sequence < ours { now } else { now + ASK_ANYWAY };
                self.peers_due = Time::ZERO;
                return;
            }
            Message::Refuses { group } => {
                let is_in_mesh = p.is_in_mesh();
                let Some(s) = p.shares.iter_mut().find(|s| s.group == group) else { return };
                if !s.refused {
                    let peer = &p.settings.name;
                    match is_in_mesh {
                        // Not every relay of a mesh has to have every network.
                        true => debug!(%peer, %group, "the other relay does not have this group"),
                        false => {
                            warn!(%peer, %group, "the other relay is not configured to share this group");
                        }
                    }
                }
                (s.theirs, s.refused, s.due) = (None, true, now + ASK_ANYWAY);
                return;
            }
            Message::List { network, sequence, index, count, data } => {
                match self.on_peer_list(tag, network, sequence, (index, count, data), now) {
                    Some(answer) => answer,
                    None => return,
                }
            }
            Message::Lookup { request, group, node } => {
                if !p.shares(&group) {
                    Message::Refuses { group }
                } else {
                    // Only nodes that are here. Questions do not travel further.
                    let address = self.registered(&group, &node);
                    Message::Found { request, address }
                }
            }
            Message::Found { request, address } => {
                // It can only speak for its own addresses.
                let address = address.filter(|a| a.relay() == tag);
                return self.on_found(tag, request, address, now);
            }
            _ => return,
        };
        self.answer_peer(back, &answer, now);
    }

    fn on_peer_list(
        &mut self,
        tag: RelayTag,
        network: NetworkId,
        sequence: u64,
        (index, count, data): (u8, u8, Vec<u8>),
        now: Time,
    ) -> Option<Message> {
        let group = Group::Network(network);
        let ours = self.sequence(&group);
        let s = self.peers.get_mut(&tag)?.shares.iter_mut().find(|s| s.group == group)?;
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
        let shares = self.peers.values_mut().flat_map(|p| &mut p.shares);
        for s in shares.filter(|s| s.group == *group) {
            if s.theirs.is_some_and(|theirs| theirs < sequence) {
                s.due = now;
            }
        }
        self.peers_due = Time::ZERO;
    }

    /// A packet from another relay, for a node that is connected here or elsewhere.
    pub(super) fn on_forwarded(&mut self, from: &Remote, f: &Forwarded<'_>, now: Time) {
        let mut all = self.peers.iter();
        let hop = all.find(|(_, p)| p.sends_from(from, now)).map(|(tag, _)| *tag);
        let is_done = hop.is_some_and(|hop| match f.inner.destination.relay() == self.tag {
            true => self.deliver(hop, f, now),
            false => self.pass_on(hop, f, now),
        });
        self.misdirected += u64::from(!is_done);
    }

    /// Returns whether the packet was allowed.
    fn deliver(&mut self, hop: RelayTag, f: &Forwarded<'_>, now: Time) -> bool {
        let source = f.inner.source.relay();
        let Some((target, to)) = self.find(&f.inner.destination) else { return false };
        let found = self.registrations.get(&target).filter(|r| !r.is_invited());
        let Some(group) = found.map(|r| r.group) else { return false };
        let may_send = |p: &Peer| p.shares(&group);
        let is_valid = f.route.is_empty()
            && group.tag() == f.group
            && self.peers.get(&source).is_some_and(may_send)
            && (source == hop || self.is_in_mesh(&source) && self.is_in_mesh(&hop));
        let (Some(g), Some(p)) = (self.groups.get_mut(&group), self.peers.get_mut(&hop)) else {
            return false;
        };
        if !is_valid {
            return false;
        }
        let len = Relayed::OVERHEAD + f.inner.packet.len();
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
        true
    }

    pub(super) fn on_peer_timers(&mut self, now: Time) {
        if now < self.peers_due {
            return;
        }
        let is_dead = |p: &Peer| p.link.as_ref().is_some_and(|l| l.is_dead(now));
        let dead: Vec<_> = self.peers.iter().filter(|(_, p)| is_dead(p)).map(|(t, _)| *t).collect();
        dead.into_iter().for_each(|tag| self.lose_peer(tag, now));
        let mut messages = Vec::new();
        for (tag, p) in &mut self.peers {
            let groups = &self.groups;
            let newest = |group: &Group| {
                let g = groups.get(group).and_then(|g| Some((g.revoked.as_ref()?, &g.signed)));
                let (Some((list, signed)), Group::Network(id)) = (g, group) else {
                    return (0, Vec::new());
                };
                let parts = Message::list(*id, list.sequence, signed);
                (list.sequence, parts.unwrap_or_default())
            };
            let (new, tasks) = p.on_timers(newest, now, &mut self.outgoing);
            messages.extend(new.into_iter().map(|m| (*tag, m)));
            self.tasks.extend(tasks);
        }
        messages.into_iter().for_each(|(tag, m)| self.send_to_peer(tag, &m, now));
        self.on_route_timers(now);
        self.on_mesh_timers(now);
        let all = self.peers.values().map(Peer::next_wakeup);
        self.peers_due = all.fold(self.next_mesh_wakeup(), Time::min);
    }

    pub(super) fn leave_peers(&mut self, now: Time) {
        for p in self.peers.values_mut() {
            p.close(close::SHUTTING_DOWN, now, &mut self.outgoing);
        }
    }
}

//! Relays that belong together and also pass on packets for each other.
//!
//! One of them, or a relay that nobody else uses, is the [`Controller`]. It tells the others
//! how they are connected and which ways packets take. They keep that plan on disk, so the
//! controller is only needed for changes.
//!
//! The relay where a packet arrives first writes the whole way into it, and the others follow
//! that. So packets cannot go round in circles. Messages between relays that have no session
//! with each other travel in the same way.

use std::time::Duration;

use plymesh_proto::control::Assembler;
use plymesh_proto::identity::NodeId;
use plymesh_proto::mesh::{LinkReport, Plan, plan_id};
use plymesh_proto::peering::{MAX_PASSED, Message};
use plymesh_proto::{Error, Forwarded, RelayTag, Relayed, Time};
use tracing::{debug, info, warn};

use super::controller::{Controller, ControllerSettings};
use super::peers::{Back, Peer, Wanted};
use super::{Core, Count, Group, PeerSettings};
use crate::bucket::Bucket;

const REPORT_INTERVAL: Duration = Duration::from_secs(5);
/// While a plan arrives, or after a change.
const REPORT_AGAIN: Duration = Duration::from_secs(1);
const REPORT_SOON: Duration = Duration::from_millis(100);

/// What a relay of a mesh has to know. The rest comes from the controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshSettings {
    /// Who the controller is, and its hosts. It is this relay itself if there is none.
    pub controller: Option<(NodeId, Vec<String>)>,
    /// What to share with other relays that have it, too.
    pub groups: Vec<Group>,
}

/// Packets for nodes at other relays that came from other relays.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Transit {
    pub passed: Count,
    pub over_limit: Count,
    /// Bytes per second, or zero for no limit.
    pub rate: u64,
}

#[derive(Default)]
pub(super) struct Mesh {
    pub controller: Option<Controller>,
    plan: Plan,
    /// Of the plan, or zero if there is none.
    id: u64,
    arriving: Option<(u64, Assembler)>,
    report_due: Option<Time>,
    reported: Option<Time>,
    /// A plan to make persistent.
    unsaved: Option<Vec<u8>>,
    limit: Option<Bucket>,
    usage: Transit,
}

impl Mesh {
    pub fn new(settings: Option<&ControllerSettings>, now: Time) -> Self {
        let controller = settings.map(|s| Controller::new(s.clone(), now));
        Self { controller, ..Self::default() }
    }
}

impl Core {
    /// Uses a plan that was saved earlier. See [`take_plan`](Self::take_plan).
    pub fn restore_plan(&mut self, saved: &[u8], now: Time) -> Result<(), Error> {
        let (controller, plan) = saved.split_at_checked(32).ok_or(Error::Decode("truncated"))?;
        let plan = Plan::decode(plan).map(|p| (p, plan_id(plan)))?;
        if self.controller_id().is_some_and(|id| id.as_bytes() == controller) {
            self.apply_plan(plan, now);
        }
        Ok(())
    }

    /// A plan that arrived since the last call, in the form for the disk.
    pub fn take_plan(&mut self) -> Option<Vec<u8>> {
        let plan = self.mesh.unsaved.take()?;
        Some([self.controller_id()?.as_bytes(), &plan[..]].concat())
    }

    /// What this relay passes on between others, if it belongs to a mesh.
    pub fn transit(&self) -> Option<Transit> {
        self.settings.mesh.as_ref().map(|_| self.mesh.usage)
    }

    /// What the controller knows, if this relay is one.
    pub fn controller(&self) -> Option<&Controller> {
        self.mesh.controller.as_ref()
    }

    fn controller_id(&self) -> Option<NodeId> {
        let own = || self.mesh.controller.as_ref().map(|_| self.key.node_id());
        match &self.settings.mesh {
            Some(MeshSettings { controller: Some((id, _)), .. }) => Some(*id),
            _ => own(),
        }
    }

    pub(super) fn is_in_mesh(&self, relay: &RelayTag) -> bool {
        self.peers.get(relay).is_some_and(Peer::is_in_mesh)
    }

    /// Connects to other relays as the configuration and the plan say.
    pub(super) fn update_peers(&mut self, now: Time) {
        let mut all: Vec<Wanted> = Vec::new();
        if let Some(mesh) = &self.settings.mesh {
            let own = self.key.node_id();
            for o in self.mesh.plan.others.iter().filter(|o| o.node != own) {
                let hosts = o.link.as_ref().map_or("", |l| l.hosts.as_str());
                let hosts = hosts.split(',').filter(|h| !h.is_empty()).map(str::to_owned);
                let settings = PeerSettings {
                    name: o.name.clone(),
                    node: o.node,
                    hosts: hosts.collect(),
                    groups: mesh.groups.clone(),
                    rate: o.link.as_ref().map_or(0, |l| l.rate),
                };
                let routes = Some(o.routes.clone());
                all.push(Wanted { settings, routes, is_linked: o.link.is_some() });
            }
            if let Some((node, hosts)) = &mesh.controller {
                match all.iter_mut().find(|w| w.settings.node == *node) {
                    Some(known) => {
                        known.settings.hosts.clone_from(hosts);
                        known.is_linked = true;
                    }
                    None => all.push(only_linked("controller", *node, hosts.clone())),
                }
            }
        }
        for r in self.mesh.controller.iter().flat_map(Controller::relays) {
            let is_known = all.iter().any(|w| w.settings.node == r.node);
            if r.node != self.key.node_id() && !is_known {
                all.push(only_linked(&r.name, r.node, Vec::new()));
            } else if let Some(known) = all.iter_mut().find(|w| w.settings.node == r.node) {
                known.is_linked = true;
            }
        }
        for settings in &self.settings.peers {
            match all.iter().any(|w| RelayTag::from(&w.settings.node) == (&settings.node).into()) {
                true => {
                    warn!(peer = %settings.name, "ignored, because the mesh has this relay, too")
                }
                false => {
                    all.push(Wanted { settings: settings.clone(), routes: None, is_linked: true })
                }
            }
        }
        self.set_peers(all, now);
    }

    fn apply_plan(&mut self, (plan, id): (Plan, u64), now: Time) {
        info!(relays = plan.others.len(), "new plan for the mesh");
        let rate = plan.transit_rate;
        if self.mesh.limit.is_none() || self.mesh.usage.rate != rate {
            self.mesh.limit = Some(Bucket::bytes(rate, now));
        }
        self.mesh.usage.rate = rate;
        (self.mesh.plan, self.mesh.id) = (plan, id);
        self.update_peers(now);
        self.report_soon(now, REPORT_SOON);
    }

    // Between this relay and the controller

    /// There is a new session with another relay, or none any more.
    pub(super) fn on_link_changed(&mut self, relay: RelayTag, now: Time) {
        let is_up = self.peers.get(&relay).is_some_and(|p| p.link.is_some());
        for (other, p) in &mut self.peers {
            let is_first = |between: &[RelayTag]| between.first().unwrap_or(other) == &relay;
            match &mut p.routes {
                Some(routes) if is_up => routes.on_connected(is_first, now),
                Some(routes) => routes.on_lost(is_first, now),
                None => {}
            }
        }
        if let Some(c) = self.mesh.controller.as_mut().filter(|_| !is_up) {
            c.on_lost(relay);
        }
        self.report_soon(now, REPORT_SOON);
    }

    fn is_member(&self) -> bool {
        self.settings.mesh.is_some() || self.mesh.controller.is_some()
    }

    fn report_soon(&mut self, now: Time, delay: Duration) {
        if !self.is_member() {
            return;
        }
        let earliest = self.mesh.reported.map_or(now, |at| at + delay).max(now);
        self.mesh.report_due = Some(self.mesh.report_due.map_or(earliest, |at| at.min(earliest)));
        self.peers_due = Time::ZERO;
    }

    fn report(&mut self, now: Time) {
        self.mesh.reported = Some(now);
        self.mesh.report_due = Some(now + REPORT_INTERVAL);
        let planned = self.mesh.plan.others.iter().filter(|o| o.link.is_some());
        let link = |o: &plymesh_proto::mesh::Other| {
            let relay = RelayTag::from(&o.node);
            let link = self.peers.get(&relay).and_then(|p| p.link.as_ref());
            // A new link is measured at once.
            LinkReport { relay, quality: link.and_then(|l| l.quality()) }
        };
        let links: Vec<_> = planned.map(link).collect();
        match self.controller_id() {
            Some(id) if id != self.key.node_id() => {
                let report = Message::Report { plan: self.mesh.id, links };
                if let Some(l) = self.peers.get_mut(&(&id).into()).and_then(|p| p.link.as_mut()) {
                    l.send(&report, now, &mut self.outgoing);
                }
            }
            _ => {
                if let Some(c) = &mut self.mesh.controller {
                    c.on_report(self.tag, &links, now);
                }
            }
        }
    }

    /// Another relay tells the state of its links.
    pub(super) fn on_report(&mut self, from: RelayTag, plan: u64, links: &[LinkReport], now: Time) {
        let Some(c) = &mut self.mesh.controller else { return };
        c.on_report(from, links, now);
        self.peers_due = Time::ZERO;
        if c.plan(from).is_some_and(|(id, _)| *id != plan) {
            self.send_plan(from, now);
        }
    }

    fn send_plan(&mut self, to: RelayTag, now: Time) {
        let plan = self.mesh.controller.as_ref().and_then(|c| c.plan(to));
        let parts = plan.and_then(|(id, encoded)| Message::plan(*id, encoded).ok());
        if let Some(l) = self.peers.get_mut(&to).and_then(|p| p.link.as_mut()) {
            parts.iter().flatten().for_each(|m| l.send(m, now, &mut self.outgoing));
        }
    }

    pub(super) fn on_plan_part(
        &mut self,
        from: RelayTag,
        id: u64,
        (index, count, data): (u8, u8, Vec<u8>),
        now: Time,
    ) {
        let is_controller = self.settings.mesh.as_ref().is_some_and(|m| {
            m.controller.as_ref().is_some_and(|(node, _)| RelayTag::from(node) == from)
        });
        if !is_controller || id == self.mesh.id {
            return;
        }
        if self.mesh.arriving.as_ref().is_none_or(|(known, _)| *known != id) {
            self.mesh.arriving = Some((id, Assembler::new(count)));
        }
        // In case some parts get lost.
        self.report_soon(now, REPORT_AGAIN);
        let Some((_, assembler)) = &mut self.mesh.arriving else { return };
        let Ok(Some(encoded)) = assembler.add(index, count, data) else { return };
        self.mesh.arriving = None;
        match Plan::decode(&encoded) {
            Ok(plan) if plan_id(&encoded) == id => {
                self.mesh.unsaved = Some(encoded);
                self.apply_plan((plan, id), now);
            }
            _ => warn!("the controller has sent a plan that this version does not understand"),
        }
    }

    pub(super) fn on_mesh_timers(&mut self, now: Time) {
        if self.is_member() && self.mesh.report_due.is_none_or(|at| now >= at) {
            self.report(now);
        }
        let Some(c) = &mut self.mesh.controller else { return };
        if !c.on_timers(now) {
            return;
        }
        debug!("new plans for the mesh");
        let own = c.plan(self.tag).filter(|(id, _)| *id != self.mesh.id).cloned();
        let relays: Vec<RelayTag> = c.relays().iter().map(|r| (&r.node).into()).collect();
        if let Some((id, encoded)) = own.filter(|_| self.settings.mesh.is_some())
            && let Ok(plan) = Plan::decode(&encoded)
        {
            self.mesh.unsaved = Some(encoded);
            self.apply_plan((plan, id), now);
        }
        relays.into_iter().for_each(|tag| self.send_plan(tag, now));
    }

    pub(super) fn next_mesh_wakeup(&self) -> Time {
        let controller = self.mesh.controller.as_ref().map(Controller::next_wakeup);
        [self.mesh.report_due, controller].into_iter().flatten().fold(Time::MAX, Time::min)
    }

    // On the way

    /// The first relay on the way to another one, and those that follow without the last.
    pub(super) fn way_to(&self, relay: RelayTag) -> Option<(RelayTag, Vec<RelayTag>)> {
        let between = match &self.peers.get(&relay)?.routes {
            Some(routes) => routes.current()?,
            None => &[],
        };
        Some(match between {
            [] => (relay, Vec::new()),
            [first, others @ ..] => (*first, others.to_vec()),
        })
    }

    /// Sends a message to another relay, on the way that packets take.
    pub(super) fn send_to_peer(&mut self, relay: RelayTag, msg: &Message, now: Time) {
        if !self.is_in_mesh(&relay) {
            return self.answer_peer(&Back::Link(relay), msg, now);
        }
        if let Some((first, others)) = self.way_to(relay) {
            self.send_along(relay, first, others, msg, now);
        }
    }

    fn send_along(
        &mut self,
        relay: RelayTag,
        first: RelayTag,
        mut others: Vec<RelayTag>,
        msg: &Message,
        now: Time,
    ) {
        if first != relay {
            others.push(relay);
        }
        self.answer_peer(&Back::Way(first, others), msg, now);
    }

    pub(super) fn answer_peer(&mut self, back: &Back, msg: &Message, now: Time) {
        let (first, wrapped) = match back {
            Back::Link(relay) => (relay, None),
            Back::Way(first, ahead) => {
                let Ok(message) = msg.encode() else { return };
                let (ahead, behind) = (ahead.clone(), Vec::new());
                (first, Some(Message::Routed { ahead, behind, message }))
            }
        };
        if let Some(l) = self.peers.get_mut(first).and_then(|p| p.link.as_mut()) {
            l.send(wrapped.as_ref().unwrap_or(msg), now, &mut self.outgoing);
        }
    }

    /// A message that travels between relays has arrived from `hop`.
    pub(super) fn on_routed(
        &mut self,
        hop: RelayTag,
        (mut ahead, mut behind): (Vec<RelayTag>, Vec<RelayTag>),
        message: Vec<u8>,
        now: Time,
    ) {
        if !self.is_in_mesh(&hop) || ahead.len() + behind.len() > MAX_PASSED {
            return;
        }
        behind.push(hop);
        if !ahead.is_empty() {
            let next = ahead.remove(0);
            if self.is_in_mesh(&next)
                && next != hop
                && let Some(l) = self.peers.get_mut(&next).and_then(|p| p.link.as_mut())
            {
                let msg = Message::Routed { ahead, behind, message };
                l.send(&msg, now, &mut self.outgoing);
            }
            return;
        }
        let source = behind[0];
        if !self.is_in_mesh(&source) {
            return;
        }
        // The answer takes the same way.
        behind.pop();
        behind.reverse();
        match Message::decode(&message) {
            Ok(Some(Message::Pong { nonce })) => {
                let routes = self.peers.get_mut(&source).and_then(|p| p.routes.as_mut());
                routes.into_iter().for_each(|r| r.on_answer(nonce, now));
            }
            Ok(Some(msg)) => self.on_peer_message(source, &Back::Way(hop, behind), msg, now),
            _ => {}
        }
    }

    pub(super) fn on_route_timers(&mut self, now: Time) {
        let mut probes = Vec::new();
        for (tag, p) in &mut self.peers {
            let Some(routes) = p.routes.as_mut().filter(|r| now >= r.next_wakeup()) else {
                continue;
            };
            probes.extend(routes.on_timers(now).into_iter().map(|probe| (*tag, probe)));
            if !p.is_reachable() {
                self.searches.forget(*tag);
            }
        }
        for (relay, (nonce, between)) in probes {
            let (first, others) = match &between[..] {
                [] => (relay, Vec::new()),
                [first, others @ ..] => (*first, others.to_vec()),
            };
            self.send_along(relay, first, others, &Message::Ping { nonce, padding: 0 }, now);
        }
    }

    /// Passes on a packet between two other relays. Returns whether that is allowed.
    pub(super) fn pass_on(&mut self, hop: RelayTag, f: &Forwarded<'_>, now: Time) -> bool {
        let target = f.inner.destination.relay();
        let next = f.route.first().copied().unwrap_or(target);
        if next == hop || [hop, next, target].iter().any(|r| !self.is_in_mesh(r)) {
            return false;
        }
        let Some(to) = self.peers.get(&next).and_then(Peer::remote) else { return false };
        let len = Relayed::OVERHEAD + f.inner.packet.len();
        let mut has_room = |tag, is_from: bool| {
            let p = self.peers.get_mut(tag)?;
            Some(if is_from { &mut p.incoming } else { &mut p.outgoing }.has(len, now))
        };
        let has_room = has_room(&hop, true) == Some(true)
            && has_room(&next, false) == Some(true)
            && self.mesh.limit.as_mut().is_none_or(|b| b.has(len, now))
            && self.quotas.has_room(len, now);
        if !has_room {
            self.mesh.usage.over_limit.add(len);
            return true;
        }
        self.quotas.take_for_relay(len, now);
        if let Some(b) = &mut self.mesh.limit {
            b.take(len, now);
        }
        if let Some(p) = self.peers.get_mut(&hop) {
            p.incoming.take(len, now);
            p.usage.received.add(len);
        }
        if let Some(p) = self.peers.get_mut(&next) {
            p.outgoing.take(len, now);
            p.usage.sent.add(len);
        }
        self.mesh.usage.passed.add(len);
        let route = f.route.get(1..).unwrap_or_default().to_vec();
        let packet = Forwarded { route, group: f.group, inner: f.inner }.encode();
        self.outgoing.extend(packet.ok().map(|p| (to, p)));
        true
    }
}

fn only_linked(name: &str, node: NodeId, hosts: Vec<String>) -> Wanted {
    let settings = PeerSettings { name: name.into(), node, hosts, groups: Vec::new(), rate: 0 };
    Wanted { settings, routes: None, is_linked: true }
}

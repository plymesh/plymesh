//! Packets on their way over one path, and what has arrived over one of the peer's.
//!
//! Loss detection follows RFC 9002. In addition, it adapts to paths that change the
//! order of packets: if a packet arrives after all that was considered lost, later ones
//! get more time, and the window returns to its previous size.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ops::Range;
use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::carrier::Remote;
use plymesh_proto::session::PathId;

use super::congestion::{self, Congestion, Controller, Cubic, MAX_ACK_DELAY, Pacer, Rtt};
use super::connection::Merit;
use super::frame::Ack;
use super::ranges::RangeSet;
use crate::policy::LineSet;

/// A packet is lost if one sent this many packets later was acknowledged, at first.
const PACKET_THRESHOLD: u64 = 3;
/// Beyond this only time decides.
const MAX_PACKET_THRESHOLD: u64 = 1000;
/// Lost packets that are remembered in case they arrive after all.
const MAX_MISSING: usize = 2048;
/// Keeps a connection responsive after an interruption.
const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the speed of a path that is not used remains known.
const MEMORY: Duration = Duration::from_secs(5);
/// Unanswered probes after which the window is no longer trusted.
const COLLAPSE_AFTER: u32 = 3;

/// How much one packet counts for the share of lost ones.
const LOSS_WEIGHT: f64 = 1.0 / 256.0;
/// Shares from which on there are repairs even if there is no other path, and until when.
const LOSS_BEGINS: f64 = 0.01;
const LOSS_ENDS: f64 = 0.005;

/// Something reliable in a packet, to be sent again if that got lost.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Control {
    Ping,
    MaxData,
    MaxStreams,
    MaxStreamData(u64),
    Reset(u64),
    Stop(u64),
    /// Last, because it needs much space.
    Candidates,
}

#[derive(Debug, Clone)]
pub enum Content {
    Stream {
        id: u64,
        range: Range<u64>,
        fin: bool,
    },
    Control(Control),
    /// Counts for the window only.
    Datagram,
    /// An acknowledgement for this path, up to this packet.
    Ack {
        path: u32,
        newest: u64,
    },
    /// Every repair has a number of its own, on this side only.
    Repair(u64),
}

/// The data of a packet that the peer may be able to restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitId {
    pub channel: u8,
    pub number: u64,
}

/// A path and the number of a packet on it.
pub type PacketId = (PathId, u64);

#[derive(Debug)]
struct Sent {
    packet: congestion::Sent,
    content: Vec<Content>,
    /// The content was passed on to be sent on another path.
    copied: bool,
    /// When it will probably arrive there, if the other path does nothing else for it.
    copy_arrives: Option<Time>,
    /// The content was sent on another path before, and might arrive there.
    repeats: bool,
    /// As this packet, if nothing else was in it.
    original: Option<PacketId>,
    /// All data is in this unit.
    unit: Option<UnitId>,
    /// Repairs take care of it.
    protected: bool,
}

impl Sent {
    /// Not for control frames, which only the lead sends. It would go on forever.
    fn may_be_repeated(&self, is_wanted: impl Fn(u64) -> bool) -> bool {
        let is_data = |c: &Content| matches!(c, Content::Stream { id, .. } if is_wanted(*id));
        !self.copied && !self.repeats && !self.protected && self.content.iter().any(is_data)
    }
}

/// Several losses during one round trip, which may turn out to be none.
#[derive(Debug)]
struct Event {
    /// Losses of packets sent earlier belong to this event.
    start: Time,
    /// The window is restored if all of them arrive. BBR needs no help with that.
    undo: Option<Cubic>,
    missing: usize,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub acked: Vec<Content>,
    pub lost: Vec<Content>,
    /// The same for copies of packets on other paths, which may still arrive.
    pub lost_copies: Vec<(PacketId, Vec<Content>)>,
    /// `lost` does not contain the data of these.
    pub lost_units: Vec<UnitId>,
    pub acked_units: Vec<UnitId>,
}

impl Outcome {
    fn lose(&mut self, p: &Sent) {
        match (p.original, p.unit) {
            (Some(original), _) => self.lost_copies.push((original, p.content.clone())),
            (None, Some(unit)) => {
                let is_other = |c: &&Content| !matches!(c, Content::Stream { .. });
                self.lost.extend(p.content.iter().filter(is_other).cloned());
                self.lost_units.push(unit);
            }
            (None, None) => self.lost.extend(p.content.iter().cloned()),
        }
    }

    fn ack(&mut self, p: Sent) {
        self.acked.extend(p.content);
        self.acked_units.extend(p.unit);
    }
}

#[derive(Debug)]
pub struct Path {
    pub id: PathId,
    pub remote: Remote,
    /// The peer receives what is sent here, as far as is known.
    pub usable: bool,
    /// When something last arrived from there.
    pub last_received: Time,
    pub rtt: Rtt,
    congestion: Controller,
    pacer: Pacer,
    /// Only packets that ask for an acknowledgement.
    sent: BTreeMap<u64, Sent>,
    in_flight: usize,
    newest_acked: Option<u64>,
    /// Since then there should have been an answer. Sending more does not change that, so an
    /// application that always sends a little learns about a failure, too.
    waiting_since: Time,
    loss_at: Option<Time>,
    /// Probes without an answer.
    probed: u32,
    /// Packets that may be sent regardless of the window.
    probes: u8,
    /// The peer is back, so the next probe need not wait. Happens once until something is
    /// acknowledged.
    probe_at: Option<Time>,
    revived: bool,
    event: Option<Event>,
    /// Packets before this one cannot be overtaken on other paths any more.
    overtaken: u64,
    /// For each class, no packets before these are the first and the second one that may be
    /// repeated elsewhere. Saves looking at thousands of others again and again.
    searched: RefCell<Vec<[u64; 2]>>,
    /// The lines of the policy that this path belongs to, until something changes.
    pub lines: Cell<Option<LineSet>>,
    /// Packets of `event` that were considered lost.
    missing: BTreeMap<u64, Sent>,
    interrupted_at: Option<Time>,
    /// How far packets have overtaken others, in packets and time.
    packet_threshold: u64,
    tolerance: Duration,
    /// The window was not the limit, so acknowledgements say nothing about it.
    unused_window: bool,
    /// Packets that ask for an acknowledgement.
    pub sent_packets: u64,
    pub lost_packets: u64,
    /// Share of the last packets, and whether it is high enough to do something about it.
    loss: f64,
    is_lossy: bool,
    pub acked_bytes: u64,
    pub merit: Merit,
    /// The link cannot take packets now.
    pub blocked: bool,
    /// When pacing allows the next packet, if there is one to send.
    pub send_at: Option<Time>,
    /// There was something to send here since the last packet of any path.
    pub wanted: bool,
    /// The next time at which the policy lets this path have data.
    pub slot: Option<Time>,
    /// Bytes sent in the current period, and per second in the last one.
    sent_bytes: u64,
    sent_rate: f64,
    period: Time,
    /// When data was last sent here.
    pub carried_at: Option<Time>,
    /// When the path was last checked while others were in use.
    pub measured_at: Time,
}

impl Path {
    pub fn new(id: PathId, remote: Remote, congestion: Congestion, now: Time) -> Self {
        Self {
            id,
            remote,
            usable: true,
            last_received: now,
            rtt: Rtt::default(),
            congestion: Controller::new(congestion, now),
            pacer: Pacer::default(),
            sent: BTreeMap::new(),
            in_flight: 0,
            newest_acked: None,
            waiting_since: now,
            loss_at: None,
            probed: 0,
            probes: 0,
            probe_at: None,
            revived: false,
            event: None,
            overtaken: 0,
            searched: RefCell::default(),
            lines: Cell::default(),
            missing: BTreeMap::new(),
            interrupted_at: None,
            packet_threshold: PACKET_THRESHOLD,
            tolerance: Duration::ZERO,
            unused_window: false,
            sent_packets: 0,
            lost_packets: 0,
            loss: 0.0,
            is_lossy: false,
            acked_bytes: 0,
            merit: Merit::default(),
            blocked: false,
            wanted: false,
            send_at: None,
            slot: None,
            sent_bytes: 0,
            sent_rate: 0.0,
            period: now,
            carried_at: None,
            measured_at: now,
        }
    }

    pub fn window(&self) -> usize {
        self.congestion.window()
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Whether the path has shown no sign of life for some time.
    pub fn is_suspicious(&self) -> bool {
        self.probed >= 2
    }

    /// Whether a probe has no answer yet.
    pub fn is_probing(&self) -> bool {
        self.probed > 0
    }

    /// Whether something was sent whose fate is not known yet.
    pub fn is_waiting(&self) -> bool {
        !self.sent.is_empty()
    }

    /// Whether a packet has to be sent to find out if the path still works.
    pub fn is_probe_due(&self) -> bool {
        self.probes > 0
    }

    /// How long packets probably take to the peer.
    pub fn delay(&self) -> Duration {
        self.rtt.get() / 2
    }

    fn count_loss(&mut self, lost: f64) {
        self.loss += (lost - self.loss) * LOSS_WEIGHT;
        self.is_lossy = self.loss > if self.is_lossy { LOSS_ENDS } else { LOSS_BEGINS };
    }

    /// Whether so much was lost lately that repairs are worth their traffic.
    pub fn is_lossy(&self) -> bool {
        self.is_lossy
    }

    /// Bytes per second that the path can take, as far as is known.
    pub fn bandwidth(&self) -> f64 {
        self.congestion.bandwidth(self.rtt.get())
    }

    /// Whether the path was once used as much as possible.
    pub fn knows_speed(&self) -> bool {
        self.congestion.knows_speed()
    }

    /// Tests as soon as possible whether the path can take more.
    pub fn probe_speed(&mut self) {
        self.congestion.probe_speed();
    }

    /// Starts measuring how much is sent once more.
    pub fn start_period(&mut self, now: Time) {
        let time = now.saturating_sub(self.period);
        self.sent_rate = self.sent_bytes as f64 / time.as_secs_f64().max(1e-3);
        (self.sent_bytes, self.period) = (0, now);
    }

    /// Bytes per second sent in the last period.
    pub fn sent_rate(&self) -> f64 {
        self.sent_rate
    }

    /// Whether the window has room for a packet.
    pub fn has_room(&self) -> bool {
        self.probes > 0 || self.in_flight < self.congestion.window()
    }

    /// The same for large amounts of data, while something small should not wait behind them.
    pub fn has_room_beside_others(&self) -> bool {
        self.probes > 0 || self.in_flight < self.congestion.short_window()
    }

    /// When the next packet may be sent, if not now.
    pub fn paced_until(&mut self, now: Time) -> Option<Time> {
        if self.probes > 0 {
            return None;
        }
        self.pacer.delay(self.congestion.rate(self.rtt.get()), now)
    }

    /// Nothing was left to send although the window had room.
    pub fn on_idle(&mut self) {
        self.unused_window = self.in_flight < self.congestion.window();
        self.on_nothing_to_send();
    }

    /// The same, because the application did not provide more.
    pub fn on_nothing_to_send(&mut self) {
        if self.in_flight < self.congestion.window() {
            self.congestion.on_idle(self.in_flight);
        }
    }

    pub fn on_sent(&mut self, number: u64, size: usize, content: Vec<Content>, now: Time) {
        self.probes = self.probes.saturating_sub(1);
        self.in_flight += size;
        self.sent_bytes += size as u64;
        if self.sent.is_empty() {
            self.waiting_since = now;
        }
        self.pacer.sent(size);
        self.unused_window = false;
        self.sent_packets += 1;
        let packet = self.congestion.on_sent(number, size, self.in_flight, now);
        self.sent.insert(
            number,
            Sent {
                packet,
                content,
                copied: false,
                copy_arrives: None,
                repeats: false,
                original: None,
                unit: None,
                protected: false,
            },
        );
    }

    pub fn on_ack(&mut self, ack: &Ack, now: Time) -> Outcome {
        let mut out = Outcome::default();
        let newest = ack.ranges[0].end - 1;
        let mut bytes = 0;
        let mut sample = None;
        // Otherwise something else was the limit, for example the peer's memory.
        let window_used = !self.unused_window && self.in_flight >= self.congestion.window() / 2;
        for r in &ack.ranges {
            // New ones are few, even if the ranges are large.
            while let Some((&number, _)) = self.sent.range(r.clone()).next_back() {
                let Some(p) = self.sent.remove(&number) else { break };
                let packet = p.packet;
                self.count_loss(0.0);
                bytes += packet.size;
                if number == newest {
                    sample = Some(now.saturating_sub(packet.at));
                }
                out.ack(p);
                let recovered = self.event.as_ref().is_none_or(|e| packet.at > e.start);
                let grow = recovered && window_used;
                self.congestion.on_packet_acked(&packet, grow, self.rtt.get(), now);
            }
        }
        self.newest_acked = self.newest_acked.max(Some(newest));
        self.find_missing(ack, now, &mut out);
        if bytes == 0 {
            return out;
        }
        self.in_flight -= bytes;
        self.waiting_since = now;
        self.acked_bytes += bytes as u64;
        if let Some(sample) = sample {
            self.rtt.update(sample, Duration::from_micros(ack.delay));
        }
        if self.probed >= COLLAPSE_AFTER {
            self.congestion.collapse(now);
            self.start_event(None, now);
        }
        (self.probed, self.probes) = (0, 0);
        (self.probe_at, self.revived) = (None, false);
        self.detect_loss(now, &mut out);
        self.congestion.on_ack(sample, self.in_flight, now);
        out
    }

    fn start_event(&mut self, undo: Option<Cubic>, now: Time) {
        self.missing.clear();
        self.event = Some(Event { start: now, undo, missing: 0 });
    }

    /// Learns from packets that were late, not lost.
    fn find_missing(&mut self, ack: &Ack, now: Time, out: &mut Outcome) {
        for r in &ack.ranges {
            while let Some((&number, _)) = self.missing.range(r.clone()).next_back() {
                let Some(p) = self.missing.remove(&number) else { break };
                let packet = p.packet;
                out.ack(p);
                self.lost_packets -= 1;
                self.loss = (self.loss - LOSS_WEIGHT).max(0.0);
                self.congestion.on_late_packet(&packet);
                if let Some(e) = &mut self.event {
                    e.missing -= 1;
                }
                if self.interrupted_at.is_some_and(|at| packet.at <= at) {
                    // Only the acknowledgement was late.
                    continue;
                }
                let distance = self.newest_acked.unwrap_or_default().saturating_sub(number);
                self.packet_threshold =
                    self.packet_threshold.max(distance + 1).min(MAX_PACKET_THRESHOLD);
                let late = now.saturating_sub(packet.at + self.rtt.loss_delay());
                self.tolerance = self.tolerance.max(late).min(self.rtt.get());
            }
        }
        if let Some(before) =
            self.event.as_mut().filter(|e| e.missing == 0).and_then(|e| e.undo.take())
        {
            self.congestion.undo(before);
            self.event = None;
        }
    }

    fn detect_loss(&mut self, now: Time, out: &mut Outcome) {
        self.loss_at = None;
        let Some(newest) = self.newest_acked else { return };
        let delay = self.rtt.loss_delay() + self.tolerance;
        let mut lost = Vec::new();
        while let Some(first) = self.sent.first_entry()
            && *first.key() < newest
        {
            if *first.key() + self.packet_threshold > newest && now < first.get().packet.at + delay
            {
                self.loss_at = Some(first.get().packet.at + delay);
                break;
            }
            let (number, p) = first.remove_entry();
            self.in_flight -= p.packet.size;
            self.lost_packets += 1;
            self.count_loss(1.0);
            // Repeating it is faster than waiting for the copy on a slow path.
            let is_late = p.copy_arrives.is_some_and(|at| at > now + self.rtt.get() / 2);
            if !p.copied || is_late {
                out.lose(&p);
            }
            lost.push((number, p));
        }
        let Some((_, last)) = lost.last() else { return };
        if self.event.as_ref().is_none_or(|e| last.packet.at > e.start) {
            let undo = self.congestion.on_loss();
            self.start_event(undo, now);
        }
        for (_, p) in &lost {
            self.congestion.on_packet_lost(&p.packet, now);
        }
        if let Some(e) = &mut self.event {
            e.missing += lost.len();
        }
        self.missing.extend(lost);
        while self.missing.len() > MAX_MISSING {
            // Its number in the event stays, so that the event is never undone.
            self.missing.pop_first();
        }
    }

    pub fn next_timeout(&self) -> Option<Time> {
        let probe = || {
            let timeout = self.rtt.probe_timeout() * (1 << self.probed.min(10));
            self.waiting_since + timeout.min(MAX_PROBE_TIMEOUT.max(2 * self.rtt.get()))
        };
        self.loss_at.or(self.probe_at).or_else(|| (!self.sent.is_empty()).then(probe))
    }

    /// Something arrived from the peer.
    pub fn on_received(&mut self, now: Time) {
        if self.probed > 0 && !std::mem::replace(&mut self.revived, true) {
            self.probe_at = Some(now);
        }
    }

    /// Declares packets lost, or repeats some to find out whether they were. If other paths
    /// can take it, they get everything that is still on its way.
    pub fn on_timeout(&mut self, others: bool, now: Time) -> Outcome {
        let mut out = Outcome::default();
        if self.next_timeout().is_none_or(|at| now < at) {
            return out;
        }
        if self.loss_at.is_some() {
            self.detect_loss(now, &mut out);
            if self.next_timeout().is_none_or(|at| now < at) {
                return out;
            }
        }
        self.probe_at = None;
        self.probed += 1;
        self.probes = 2;
        self.waiting_since = now;
        if others {
            self.lose_all(&mut out);
            self.sent.values_mut().for_each(|p| p.copied = true);
        } else {
            self.sent.values().take(2).for_each(|p| out.lose(p));
        }
        out
    }

    /// Everything that was not passed on to another path.
    fn lose_all(&self, out: &mut Outcome) {
        self.sent.values().filter(|p| !p.copied).for_each(|p| out.lose(p));
    }

    /// The newest packet contains what is still on its way on another path.
    pub fn last_repeats(&mut self) {
        if let Some(mut p) = self.sent.last_entry() {
            p.get_mut().repeats = true;
        }
    }

    /// The content of the newest packet is also sent on another path.
    pub fn copy_last(&mut self) -> Vec<Content> {
        let Some(mut p) = self.sent.last_entry() else { return Vec::new() };
        p.get_mut().copied = true;
        p.get().content.clone()
    }

    pub fn last_number(&self) -> Option<u64> {
        self.sent.last_key_value().map(|(number, _)| *number)
    }

    /// The data of the newest packet is this unit.
    pub fn last_is_unit(&mut self, unit: UnitId) {
        if let Some(mut p) = self.sent.last_entry() {
            p.get_mut().unit = Some(unit);
        }
    }

    /// Whether repairs that were sent can replace this packet. Otherwise another path may do it.
    pub fn protect(&mut self, number: u64, protected: bool) {
        if let Some(p) = self.sent.get_mut(&number) {
            p.protected = protected;
            // It may have to be considered again.
            self.searched.get_mut().clear();
        }
    }

    /// The newest packet is a copy of this one.
    pub fn last_copies(&mut self, original: PacketId) {
        if let Some(mut p) = self.sent.last_entry() {
            (p.get_mut().repeats, p.get_mut().original) = (true, Some(original));
        }
    }

    /// The copy of this packet was lost. Returns whether the packet itself may still arrive.
    pub fn is_not_copied(&mut self, number: u64) -> bool {
        self.searched.get_mut().clear();
        let p = self.sent.get_mut(&number);
        p.map(|p| (p.copied, p.copy_arrives) = (false, None)).is_some()
    }

    /// The content of this packet was also sent on another path, where it arrives then.
    pub fn is_copied(&mut self, number: u64, arrival: Time) {
        if let Some(p) = self.sent.get_mut(&number) {
            (p.copied, p.copy_arrives) = (true, Some(arrival));
        }
    }

    /// The next packet that is overdue, or that something arriving then would overtake. Only
    /// with data of streams that are wanted.
    pub fn overtake(
        &mut self,
        class: usize,
        arrival: Time,
        now: Time,
        is_wanted: impl Fn(u64) -> bool,
    ) -> Vec<Content> {
        let due =
            self.overdue(class, &is_wanted).filter(|(at, _)| now >= *at).map(|(_, number)| number);
        let next = due.or_else(|| {
            self.late(arrival.saturating_sub(congestion::GRANULARITY), now, &is_wanted)
        });
        let Some(number) = next else { return Vec::new() };
        let Some(p) = self.sent.get_mut(&number) else { return Vec::new() };
        p.copied = true;
        let content = p.content.clone();
        // Earlier ones may still be on time.
        let mut rest = self.sent.range(self.overtaken..);
        let next = rest.find(|(_, p)| p.may_be_repeated(|_| true)).map(|(number, _)| *number);
        self.overtaken = next.unwrap_or(number + 1);
        content
    }

    /// The first packet that arrives later than this and was not repeated elsewhere.
    fn late(&self, arrival: Time, now: Time, is_wanted: impl Fn(u64) -> bool) -> Option<u64> {
        let own = self.delay();
        let bandwidth = self.bandwidth();
        // The acknowledgement of the first one is still to come, and the others follow as
        // fast as the path takes them.
        let is_late = |p: &Sent, before: usize| {
            let queued = Duration::from_secs_f64(before as f64 / bandwidth);
            (p.packet.at + own).max((now + queued).saturating_sub(own)) > arrival
        };
        let (_, last) = self.sent.last_key_value()?;
        if !is_late(last, self.in_flight - last.packet.size) {
            return None;
        }
        let mut before = 0;
        for (number, p) in &self.sent {
            if *number >= self.overtaken && p.may_be_repeated(&is_wanted) && is_late(p, before) {
                return Some(*number);
            }
            before += p.packet.size;
        }
        None
    }

    /// The first packet that was not repeated elsewhere, and when it should have been
    /// acknowledged.
    fn overdue(&self, class: usize, is_wanted: impl Fn(u64) -> bool) -> Option<(Time, u64)> {
        let mut searched = self.searched.borrow_mut();
        if searched.len() <= class {
            searched.resize(class + 1, [0; 2]);
        }
        let end = self.sent.last_key_value()?.0 + 1;
        let next = |from: &mut u64, least: u64| {
            let mut rest = self.sent.range(least.max(*from)..);
            let found = rest.find(|(_, p)| p.may_be_repeated(&is_wanted));
            *from = found.map_or(end, |(number, _)| *number);
            found
        };
        let [one, two] = &mut searched[class];
        let (number, first) = next(one, self.overtaken)?;
        // The peer waits a little for another one.
        let asked = match next(two, number + 1) {
            Some((_, second)) => second.packet.at.min(first.packet.at + MAX_ACK_DELAY),
            None => first.packet.at + MAX_ACK_DELAY,
        };
        Some((asked + self.rtt.loss_delay() + self.tolerance, *number))
    }

    /// Must be called when streams have moved to other classes.
    pub fn on_classes_changed(&mut self) {
        self.searched.get_mut().clear();
    }

    /// When another path should repeat something if it has nothing else to do.
    pub fn overdue_at(&self, class: usize, is_wanted: impl Fn(u64) -> bool) -> Option<Time> {
        self.overdue(class, is_wanted).map(|(at, _)| at)
    }

    /// Uses the path again. Forgets how fast it was if that was long ago.
    pub fn resume(&mut self, now: Time) {
        if self.sent.is_empty() && self.carried_at.is_none_or(|at| now > at + MEMORY) {
            self.congestion = Controller::new(self.congestion.kind(), now);
            self.pacer = Pacer::default();
            (self.probed, self.probes, self.event) = (0, 0, None);
        }
    }

    /// The path was interrupted, and nothing more of what was sent will arrive. Some of it
    /// may have arrived before.
    pub fn on_interrupted(&mut self, now: Time) -> Outcome {
        // The other missing packets have been dealt with.
        let mut out = Outcome::default();
        self.lose_all(&mut out);
        let newly_lost = self.sent.len() as u64;
        let mut missing = std::mem::take(&mut self.missing);
        missing.append(&mut self.sent);
        while missing.len() > MAX_MISSING {
            missing.pop_first();
        }
        *self = Self {
            usable: self.usable,
            last_received: self.last_received,
            rtt: self.rtt.clone(),
            sent_packets: self.sent_packets,
            lost_packets: self.lost_packets + newly_lost,
            loss: self.loss,
            is_lossy: self.is_lossy,
            acked_bytes: self.acked_bytes,
            measured_at: self.measured_at,
            blocked: self.blocked,
            carried_at: self.carried_at,
            slot: self.slot,
            sent_bytes: self.sent_bytes,
            sent_rate: self.sent_rate,
            period: self.period,
            event: Some(Event { start: now, undo: None, missing: missing.len() }),
            missing,
            interrupted_at: Some(now),
            packet_threshold: self.packet_threshold,
            tolerance: self.tolerance,
            ..Self::new(self.id, self.remote, self.congestion.kind(), now)
        };
        out
    }
}

/// When a packet has to be acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Answer {
    None,
    Soon,
    /// The peer measures the time or doubts that the path works.
    Now,
}

/// What arrived over a path of the peer.
#[derive(Debug, Default)]
pub struct Receiving {
    ranges: RangeSet,
    /// Where the newest packet came from.
    from: Option<Remote>,
    newest_at: Time,
    /// Packets that ask for an acknowledgement, since the last one.
    unanswered: u32,
    ack_at: Option<Time>,
    /// This was also acknowledged on a path that may not work.
    copied: bool,
    pub last_used: Time,
}

/// Acknowledge at least every other packet.
const ACK_EVERY: u32 = 2;

impl Receiving {
    pub fn on_packet(&mut self, from: Remote, number: u64, answer: Answer, now: Time) {
        self.last_used = now;
        let expected = self.ranges.iter().next_back().map_or(0, |r| r.end);
        if number >= expected {
            self.newest_at = now;
            self.from = Some(from);
        }
        self.ranges.insert(number..number + 1);
        if answer == Answer::None {
            return;
        }
        self.unanswered += 1;
        // The peer should learn about gaps at once.
        let at_once = answer == Answer::Now || number != expected || self.unanswered >= ACK_EVERY;
        let at = if at_once { now } else { now + MAX_ACK_DELAY };
        self.ack_at = Some(self.ack_at.map_or(at, |old| old.min(at)));
    }

    pub fn from(&self) -> Option<Remote> {
        self.from
    }

    pub fn ack_at(&self) -> Option<Time> {
        self.ack_at
    }

    /// There is something to acknowledge, if not urgent.
    pub fn is_unanswered(&self) -> bool {
        self.unanswered > 0
    }

    /// Ranges with the number of the newest packet and the time since it arrived.
    pub fn acknowledge(&mut self, now: Time) -> Option<(&RangeSet, u64, Duration)> {
        self.unanswered = 0;
        self.ack_at = None;
        self.ranges_at(now, false)
    }

    /// The same, but it will be acknowledged once more on another path.
    pub fn copy(&mut self, now: Time) -> Option<(&RangeSet, u64, Duration)> {
        self.ranges_at(now, true)
    }

    pub fn is_copied(&self) -> bool {
        self.copied
    }

    fn ranges_at(&mut self, now: Time, copied: bool) -> Option<(&RangeSet, u64, Duration)> {
        self.copied = copied;
        let newest = self.ranges.iter().next_back()?.end - 1;
        Some((&self.ranges, newest, now.saturating_sub(self.newest_at)))
    }

    /// Whether so many ranges have accumulated that the peer should confirm them.
    pub fn is_crowded(&self) -> bool {
        self.ranges.len() > 8
    }

    /// The peer has received an acknowledgement up to this packet.
    pub fn confirmed(&mut self, newest: u64) {
        self.ranges.remove(0..newest);
    }

    /// Limits memory if the peer never confirms anything.
    pub fn trim(&mut self) {
        while self.ranges.len() > 4 * super::frame::MAX_ACK_RANGES {
            self.ranges.pop_first();
        }
    }
}

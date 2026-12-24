//! Packets on their way over one path, and what has arrived over one of the peer's.
//!
//! Loss detection follows RFC 9002. In addition, it adapts to paths that change the
//! order of packets: if a packet arrives after all that was considered lost, later ones
//! get more time, and the window returns to its previous size.

use std::collections::BTreeMap;
use std::ops::Range;
use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::carrier::Remote;
use plymesh_proto::session::PathId;

use super::congestion::{self, Congestion, Controller, Cubic, MAX_ACK_DELAY, Pacer, Rtt};
use super::frame::Ack;
use super::ranges::RangeSet;

/// A packet is lost if one sent this many packets later was acknowledged, at first.
const PACKET_THRESHOLD: u64 = 3;
/// Beyond this only time decides.
const MAX_PACKET_THRESHOLD: u64 = 1000;
/// Lost packets that are remembered in case they arrive after all.
const MAX_MISSING: usize = 2048;
/// Keeps a connection responsive after an interruption.
const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Unanswered probes after which the window is no longer trusted.
const COLLAPSE_AFTER: u32 = 3;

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
}

#[derive(Debug)]
struct Sent {
    packet: congestion::Sent,
    content: Vec<Content>,
}

/// Several losses during one round trip, which may turn out to be none.
#[derive(Debug)]
struct Event {
    /// Losses of packets sent earlier belong to this event.
    start: Time,
    /// The window is restored if all of them arrive, with this for CUBIC.
    undo: Option<Option<Cubic>>,
    missing: usize,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub acked: Vec<Content>,
    pub lost: Vec<Content>,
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
    last_sent: Time,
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
    /// When the path was last checked while others were in use.
    pub measured_at: Time,
    /// Checks without an answer.
    pub misses: u32,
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
            last_sent: now,
            loss_at: None,
            probed: 0,
            probes: 0,
            probe_at: None,
            revived: false,
            event: None,
            missing: BTreeMap::new(),
            interrupted_at: None,
            packet_threshold: PACKET_THRESHOLD,
            tolerance: Duration::ZERO,
            unused_window: false,
            sent_packets: 0,
            lost_packets: 0,
            measured_at: now,
            misses: 0,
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

    /// Whether the window has room for a packet.
    pub fn has_room(&self) -> bool {
        self.probes > 0 || self.in_flight < self.congestion.window()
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
        self.last_sent = now;
        self.pacer.sent(size);
        self.unused_window = false;
        self.sent_packets += 1;
        let packet = self.congestion.on_sent(number, size, self.in_flight, now);
        self.sent.insert(number, Sent { packet, content });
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
                bytes += packet.size;
                if number == newest {
                    sample = Some(now.saturating_sub(packet.at));
                }
                out.acked.extend(p.content);
                let recovered = self.event.as_ref().is_none_or(|e| packet.at > e.start);
                let grow = recovered && window_used;
                self.congestion.on_packet_acked(&packet, grow, self.rtt.get(), now);
            }
        }
        self.newest_acked = self.newest_acked.max(Some(newest));
        self.find_missing(ack, now, &mut out);
        if !out.acked.is_empty() {
            self.misses = 0;
        }
        if bytes == 0 {
            return out;
        }
        self.in_flight -= bytes;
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

    fn start_event(&mut self, undo: Option<Option<Cubic>>, now: Time) {
        self.missing.clear();
        self.event = Some(Event { start: now, undo, missing: 0 });
    }

    /// Learns from packets that were late, not lost.
    fn find_missing(&mut self, ack: &Ack, now: Time, out: &mut Outcome) {
        for r in &ack.ranges {
            while let Some((&number, _)) = self.missing.range(r.clone()).next_back() {
                let Some(p) = self.missing.remove(&number) else { break };
                out.acked.extend(p.content);
                self.lost_packets -= 1;
                self.congestion.on_late_packet(&p.packet);
                if let Some(e) = &mut self.event {
                    e.missing -= 1;
                }
                if self.interrupted_at.is_some_and(|at| p.packet.at <= at) {
                    // Only the acknowledgement was late.
                    continue;
                }
                let distance = self.newest_acked.unwrap_or_default().saturating_sub(number);
                self.packet_threshold =
                    self.packet_threshold.max(distance + 1).min(MAX_PACKET_THRESHOLD);
                let late = now.saturating_sub(p.packet.at + self.rtt.loss_delay());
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
            out.lost.extend(p.content.iter().cloned());
            lost.push((number, p));
        }
        let Some((_, last)) = lost.last() else { return };
        if self.event.as_ref().is_none_or(|e| last.packet.at > e.start) {
            let undo = self.congestion.on_loss();
            self.start_event(Some(undo), now);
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
            self.last_sent + timeout.min(MAX_PROBE_TIMEOUT.max(2 * self.rtt.get()))
        };
        self.loss_at.or(self.probe_at).or_else(|| (!self.sent.is_empty()).then(probe))
    }

    /// Something arrived from the peer.
    pub fn on_received(&mut self, now: Time) {
        if self.probed > 0 && !std::mem::replace(&mut self.revived, true) {
            self.probe_at = Some(now);
        }
    }

    /// Declares packets lost, or repeats some to find out whether they were.
    pub fn on_timeout(&mut self, now: Time) -> Outcome {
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
        self.last_sent = now;
        for p in self.sent.values().take(2) {
            out.lost.extend(p.content.iter().cloned());
        }
        out.lost.push(Content::Control(Control::Ping));
        out
    }

    /// Uses the path again after it was not needed for some time.
    pub fn resume(&mut self, now: Time) {
        if self.sent.is_empty() {
            self.congestion = Controller::new(self.congestion.kind(), now);
            self.pacer = Pacer::default();
            (self.probed, self.probes, self.event) = (0, 0, None);
        }
    }

    /// Like [`on_timeout`](Self::on_timeout) for a path that is no longer used. Does not
    /// ask again, but gives up what is still on its way.
    pub fn on_timeout_unused(&mut self, now: Time) -> Outcome {
        match self.next_timeout() {
            Some(at) if now >= at && self.loss_at.is_none() => self.on_interrupted(now),
            _ => self.on_timeout(now),
        }
    }

    /// The path was interrupted, and nothing more of what was sent will arrive. Some of it
    /// may have arrived before.
    pub fn on_interrupted(&mut self, now: Time) -> Outcome {
        // The other missing packets have been dealt with.
        let lost = self.sent.values().flat_map(|p| p.content.iter().cloned()).collect();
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
            measured_at: self.measured_at,
            misses: self.misses,
            event: Some(Event { start: now, undo: None, missing: missing.len() }),
            missing,
            interrupted_at: Some(now),
            packet_threshold: self.packet_threshold,
            tolerance: self.tolerance,
            ..Self::new(self.id, self.remote, self.congestion.kind(), now)
        };
        Outcome { lost, ..Outcome::default() }
    }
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
    pub fn on_packet(&mut self, from: Remote, number: u64, eliciting: bool, now: Time) {
        self.last_used = now;
        let expected = self.ranges.iter().next_back().map_or(0, |r| r.end);
        if number >= expected {
            self.newest_at = now;
            self.from = Some(from);
        }
        self.ranges.insert(number..number + 1);
        if !eliciting {
            return;
        }
        self.unanswered += 1;
        // The peer should learn about gaps at once.
        let at_once = number != expected || self.unanswered >= ACK_EVERY;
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

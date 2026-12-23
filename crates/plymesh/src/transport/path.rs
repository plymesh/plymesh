//! Packets on their way over one path, and what has arrived over one of the peer's.
//!
//! Loss detection follows RFC 9002.

use std::collections::BTreeMap;
use std::ops::Range;
use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::carrier::Remote;
use plymesh_proto::session::PathId;

use super::congestion::{Cubic, MAX_ACK_DELAY, Pacer, Rtt};
use super::frame::Ack;
use super::ranges::RangeSet;

/// A packet is lost if one sent this many packets later was acknowledged.
const PACKET_THRESHOLD: u64 = 3;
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
    at: Time,
    size: usize,
    content: Vec<Content>,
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
    pub rtt: Rtt,
    cubic: Cubic,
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
    /// Losses of packets sent earlier belong to the same event.
    recovery: Option<Time>,
    /// The window was not the limit, so acknowledgements say nothing about it.
    unused_window: bool,
    pub lost_packets: u64,
}

impl Path {
    pub fn new(id: PathId, remote: Remote, now: Time) -> Self {
        Self {
            id,
            remote,
            rtt: Rtt::default(),
            cubic: Cubic::default(),
            pacer: Pacer::default(),
            sent: BTreeMap::new(),
            in_flight: 0,
            newest_acked: None,
            last_sent: now,
            loss_at: None,
            probed: 0,
            probes: 0,
            recovery: None,
            unused_window: false,
            lost_packets: 0,
        }
    }

    pub fn window(&self) -> usize {
        self.cubic.window()
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    pub fn is_probing(&self) -> bool {
        self.probes > 0
    }

    /// Whether the path has shown no sign of life for some time.
    pub fn is_suspicious(&self) -> bool {
        self.probed >= 2
    }

    /// Whether the window has room for a packet.
    pub fn has_room(&self) -> bool {
        self.probes > 0 || self.in_flight < self.cubic.window()
    }

    /// When the next packet may be sent, if not now.
    pub fn paced_until(&mut self, now: Time) -> Option<Time> {
        if self.probes > 0 {
            return None;
        }
        self.pacer.delay(Pacer::rate(&self.cubic, self.rtt.get()), now)
    }

    /// Nothing was left to send although the window had room.
    pub fn on_idle(&mut self) {
        self.unused_window = self.in_flight < self.cubic.window();
    }

    pub fn on_sent(&mut self, number: u64, size: usize, content: Vec<Content>, now: Time) {
        self.probes = self.probes.saturating_sub(1);
        self.in_flight += size;
        self.last_sent = now;
        self.pacer.sent(size);
        self.unused_window = false;
        self.sent.insert(number, Sent { at: now, size, content });
    }

    pub fn on_ack(&mut self, ack: &Ack, now: Time) -> Outcome {
        let mut out = Outcome::default();
        let newest = ack.ranges[0].end - 1;
        let mut bytes = 0;
        let mut sample = None;
        for r in &ack.ranges {
            // New ones are few, even if the ranges are large.
            while let Some((&number, _)) = self.sent.range(r.clone()).next_back() {
                let Some(p) = self.sent.remove(&number) else { break };
                bytes += p.size;
                if number == newest {
                    sample = Some(now.saturating_sub(p.at));
                }
                out.acked.extend(p.content);
                if self.recovery.is_none_or(|start| p.at > start) && !self.unused_window {
                    self.cubic.on_ack(p.size, self.rtt.get(), now);
                }
            }
        }
        if bytes == 0 {
            return out;
        }
        self.in_flight -= bytes;
        self.newest_acked = self.newest_acked.max(Some(newest));
        if let Some(sample) = sample {
            self.rtt.update(sample, Duration::from_micros(ack.delay));
        }
        if self.probed >= COLLAPSE_AFTER {
            self.cubic.collapse();
            self.recovery = Some(now);
        }
        (self.probed, self.probes) = (0, 0);
        self.detect_loss(now, &mut out);
        out
    }

    fn detect_loss(&mut self, now: Time, out: &mut Outcome) {
        self.loss_at = None;
        let Some(newest) = self.newest_acked else { return };
        let delay = self.rtt.loss_delay();
        let mut latest = None;
        while let Some(first) = self.sent.first_entry()
            && *first.key() < newest
        {
            if *first.key() + PACKET_THRESHOLD > newest && now < first.get().at + delay {
                self.loss_at = Some(first.get().at + delay);
                break;
            }
            let p = first.remove();
            self.in_flight -= p.size;
            self.lost_packets += 1;
            latest = Some(p.at);
            out.lost.extend(p.content);
        }
        if latest.is_some_and(|at| self.recovery.is_none_or(|start| at > start)) {
            self.cubic.on_loss();
            self.recovery = Some(now);
        }
    }

    pub fn next_timeout(&self) -> Option<Time> {
        let probe = || {
            let timeout = self.rtt.probe_timeout() * (1 << self.probed.min(10));
            self.last_sent + timeout.min(MAX_PROBE_TIMEOUT.max(2 * self.rtt.get()))
        };
        self.loss_at.or_else(|| (!self.sent.is_empty()).then(probe))
    }

    /// Declares packets lost, or repeats some to find out whether they were.
    pub fn on_timeout(&mut self, now: Time) -> Outcome {
        let mut out = Outcome::default();
        if self.next_timeout().is_none_or(|at| now < at) {
            return out;
        }
        if self.loss_at.is_some() {
            self.detect_loss(now, &mut out);
            return out;
        }
        self.probed += 1;
        self.probes = 2;
        self.last_sent = now;
        for p in self.sent.values().take(2) {
            out.lost.extend(p.content.iter().cloned());
        }
        out.lost.push(Content::Control(Control::Ping));
        out
    }

    /// The path was interrupted, and nothing sent before will arrive.
    pub fn on_interrupted(&mut self, now: Time) -> Outcome {
        let lost = std::mem::take(&mut self.sent).into_values().flat_map(|p| p.content).collect();
        *self = Self {
            rtt: self.rtt.clone(),
            lost_packets: self.lost_packets,
            ..Self::new(self.id, self.remote, now)
        };
        Outcome { lost, ..Outcome::default() }
    }
}

/// What arrived over a path of the peer.
#[derive(Debug, Default)]
pub struct Receiving {
    ranges: RangeSet,
    newest_at: Time,
    /// Packets that ask for an acknowledgement, since the last one.
    unanswered: u32,
    ack_at: Option<Time>,
    pub last_used: Time,
}

/// Acknowledge at least every other packet.
const ACK_EVERY: u32 = 2;

impl Receiving {
    pub fn on_packet(&mut self, number: u64, eliciting: bool, now: Time) {
        self.last_used = now;
        let expected = self.ranges.iter().next_back().map_or(0, |r| r.end);
        if number >= expected {
            self.newest_at = now;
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

//! Sending the same data on two paths, so that it arrives in time even if one fails.
//!
//! What was sent on one path waits here until the other one can take it, too. If that takes
//! too long, or it would be too much, it is sent once like everything else.

use std::ops::Range;
use std::time::Duration;

use plymesh_proto::carrier::Remote;
use plymesh_proto::session::{MAX_PAYLOAD, PathId};
use plymesh_proto::{MAX_PACKET, Time};

use super::super::frame::{Frame, put_stream_header};
use super::super::path::{Content, PacketId};
use super::datagrams::Sent;
use super::{Connection, End};
use crate::policy::Relays;

/// After this time the peer has noticed that something is missing, or it has it.
const MAX_AGE: Duration = Duration::from_millis(100);
const MAX_COPIES: usize = 256;
/// Added to the content of every packet.
const OVERHEAD: usize = MAX_PACKET - MAX_PAYLOAD;
/// Unused allowance for sending twice is kept for this long.
const BURST: Duration = Duration::from_millis(250);
/// And at least this much in any case.
const MIN_BURST: f64 = 4.0 * MAX_PAYLOAD as f64;

/// What a failure does to data that is sent on two paths. This is what the node knows by
/// itself. Whether the paths use the same interface or line of the peer is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Protection {
    /// There is only one path. If it fails, data has to wait for another one.
    None,
    /// The paths use the same network interface, but one of them may fail alone.
    Path,
    /// One of the paths leads through a relay, or both do and have no relay in common.
    Relay,
    /// The paths use different network interfaces.
    Interface,
}

impl Protection {
    /// Each with the socket that is used, if it belongs to one interface.
    fn of(
        (a, on_a): (&Remote, Option<u32>),
        (b, on_b): (&Remote, Option<u32>),
        relays: &Relays,
    ) -> Self {
        let is_relayed = |r: &Remote| matches!(r, Remote::Relayed { .. });
        match (on_a, on_b) {
            (Some(a), Some(b)) if a != b => Self::Interface,
            _ if is_relayed(a) != is_relayed(b) => Self::Relay,
            _ if is_relayed(a) && !relays.have_common(a, b) => Self::Relay,
            _ => Self::Path,
        }
    }
}

#[derive(Debug)]
enum Part {
    Stream { id: u64, range: Range<u64>, fin: bool },
    Datagram { number: u32, data: Vec<u8> },
}

/// The content of a packet that is to be sent on another path as well.
#[derive(Debug)]
pub(super) struct Copy {
    on: PathId,
    /// The first packet.
    of: PacketId,
    parts: Vec<Part>,
    /// Everything in the first packet that must not get lost.
    is_complete: bool,
    size: usize,
    until: Time,
}

/// How much may be sent twice.
#[derive(Debug)]
pub(super) struct Allowance {
    /// Bytes per second.
    rate: f64,
    bytes: f64,
    at: Time,
}

impl Allowance {
    pub fn new(now: Time) -> Self {
        Self { rate: 0.0, bytes: 0.0, at: now }
    }

    fn max(&self) -> f64 {
        (self.rate * BURST.as_secs_f64()).max(MIN_BURST)
    }

    /// Changes the rate, and adds what became available.
    pub fn update(&mut self, rate: f64, now: Time) {
        let time = now.saturating_sub(self.at).as_secs_f64();
        self.at = now;
        if rate != self.rate {
            self.rate = rate;
            self.bytes = self.max();
        }
        self.bytes = (self.bytes + time * rate).min(self.max());
    }

    pub fn take(&mut self, bytes: f64) {
        self.bytes -= bytes;
    }

    /// Returns what was not needed after all.
    pub fn give(&mut self, bytes: f64) {
        self.bytes += bytes;
    }

    /// Whether a stream with this data rate may send a packet twice. Those with more stop
    /// first.
    pub fn is_enough(&self, rate: f64) -> bool {
        let reserved = self.max() / 2.0 * (rate / self.rate).min(1.0);
        self.bytes >= reserved + MAX_PAYLOAD as f64
    }
}

impl Connection {
    pub(super) fn protection(&self, a: usize, b: usize) -> Protection {
        let [a, b] = [a, b].map(|i| &self.paths[i].remote);
        let relays = &self.selection.rules.relays;
        Protection::of((a, self.socket_of(a)), (b, self.socket_of(b)), relays)
    }

    /// Whether a class wants everything on two paths, and there are several. A unit is
    /// protected in another way.
    pub(super) fn sends_twice(&self, class: usize) -> bool {
        self.paths.len() > 1 && self.rule(class).mode.needs_two() && !self.coding.is_unit()
    }

    /// Lets another path send the same.
    pub(super) fn queue_copy(
        &mut self,
        class: usize,
        on: PathId,
        of: PacketId,
        content: &[Content],
        datagrams: Vec<Sent>,
        now: Time,
    ) {
        let flow = &mut self.flows[class];
        let (mut parts, mut size) = (Vec::new(), OVERHEAD);
        let mut is_complete = true;
        for c in content {
            match c {
                Content::Stream { id, range, fin }
                    if self.streams.get(id).is_some_and(|s| flow.extra.is_enough(s.load.rate)) =>
                {
                    size += (range.end - range.start) as usize;
                    parts.push(Part::Stream { id: *id, range: range.clone(), fin: *fin });
                }
                Content::Stream { .. } | Content::Control(_) => is_complete = false,
                Content::Datagram | Content::Ack { .. } | Content::Repair(_) => {}
            }
        }
        for Sent { number, data, rate } in datagrams {
            if flow.extra.is_enough(rate) {
                size += data.len();
                parts.push(Part::Datagram { number, data });
            }
        }
        if parts.is_empty() {
            return;
        }
        flow.extra.take(size as f64);
        if flow.copies.len() == MAX_COPIES {
            flow.copies.pop_front();
        }
        flow.copies.push_back(Copy { on, of, parts, is_complete, size, until: now + MAX_AGE });
    }

    /// The next packet with something that was sent on another path before.
    pub(super) fn next_copy(&mut self, class: usize, now: Time) -> Option<(Remote, Vec<u8>)> {
        let mut at = 0;
        while let Some(c) = self.flows[class].copies.get(at) {
            let path = self.paths.iter().position(|p| p.id == c.on);
            let works = |i: &usize| {
                let p = &self.paths[*i];
                p.usable && !p.is_suspicious() && self.may_carry(class, p)
            };
            let Some(i) = path.filter(works).filter(|_| now < c.until) else {
                self.flows[class].copies.remove(at);
                continue;
            };
            if !self.may_send(class, i, now) {
                at += 1;
                continue;
            }
            let c = self.flows[class].copies.remove(at)?;
            let mut out = Vec::with_capacity(MAX_PAYLOAD);
            let mut content = Vec::new();
            for part in &c.parts {
                self.put_part(part, &mut out, &mut content);
            }
            if content.is_empty() {
                self.flows[class].extra.give(c.size as f64);
                continue;
            }
            if i != 0 {
                self.paths[i].resume(now);
            }
            if out.len() < MAX_PAYLOAD / 2 {
                self.put_acks(i, &mut out, &mut content, now);
            }
            let packet = self.send_payload(i, &out, Some(content), true, now)?;
            self.paths[i].last_copies(c.of);
            let arrival = now + self.paths[i].delay();
            // If this path may have failed, the other one repeats what gets lost.
            if c.is_complete
                && !self.paths[i].is_probing()
                && let Some(p) = self.paths.iter_mut().find(|p| p.id == c.of.0)
            {
                p.is_copied(c.of.1, arrival);
            }
            return Some((self.paths[i].remote, packet));
        }
        None
    }

    /// Whether a path can take a packet with data now. Otherwise remembers when.
    pub(super) fn may_send(&mut self, class: usize, i: usize, now: Time) -> bool {
        self.paths[i].wanted = true;
        if self.paths[i].blocked || !self.has_room(class, i, now) {
            return false;
        }
        let limit = self.allowed_at(i, now).filter(|at| now < *at);
        let p = &mut self.paths[i];
        p.send_at = limit.or(p.paced_until(now));
        p.send_at.is_none()
    }

    /// Without what the peer has already.
    fn put_part(&self, part: &Part, out: &mut Vec<u8>, content: &mut Vec<Content>) {
        match part {
            Part::Datagram { number, data } => {
                Frame::Numbered { number: *number, data }.encode(out);
                content.push(Content::Datagram);
            }
            Part::Stream { id, range, fin } => {
                let Some(s) = self.streams.get(id).filter(|s| s.send.reset.is_none()) else {
                    return;
                };
                let r = s.send.buffer.unacked(range.clone());
                let fin = *fin && r.end == range.end && s.send.end != End::Acked;
                if r.is_empty() && !fin {
                    return;
                }
                put_stream_header(out, *id, r.start, (r.end - r.start) as usize, fin);
                s.send.buffer.copy(r.clone(), out);
                content.push(Content::Stream { id: *id, range: r, fin });
            }
        }
    }

    /// Whether something waits that a path can take which is free now.
    pub(super) fn can_copy(&self, class: usize, is_free: impl Fn(usize) -> bool) -> bool {
        let free = |c: &Copy| self.paths.iter().position(|p| p.id == c.on).is_none_or(&is_free);
        self.flows[class].copies.iter().any(free)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_with_more_data_stop_first() {
        let mut a = Allowance::new(Duration::ZERO);
        a.update(250_000.0, Duration::ZERO);
        assert!(a.is_enough(0.0) && a.is_enough(1e9));
        a.bytes = a.max() / 2.0;
        assert!(a.is_enough(10_000.0) && !a.is_enough(250_000.0));
        a.bytes = 0.0;
        assert!(!a.is_enough(0.0));
        a.update(250_000.0, Duration::from_millis(100));
        assert_eq!(a.bytes, 25_000.0);
        a.update(250_000.0, Duration::from_secs(100));
        assert_eq!(a.bytes, 62_500.0);
    }

    #[test]
    fn protection_is_what_the_paths_do_not_share() {
        let addr = |i: u8| ([10, 0, 0, i], 1).into();
        let on = |socket, i| Remote::UdpFrom { socket, addr: addr(i) };
        let (local, peer) = (plymesh_proto::RelayAddress(1), plymesh_proto::RelayAddress(2));
        let relay = |relay| Remote::Relayed { relay, local, peer };
        let of = |a: Remote, b: Remote| {
            let (a, b) = ((&a, a.socket()), (&b, b.socket()));
            let relays = Relays::default();
            assert_eq!(Protection::of(a, b, &relays), Protection::of(b, a, &relays));
            Protection::of(a, b, &relays)
        };
        assert_eq!(of(on(1, 1), on(2, 1)), Protection::Interface);
        assert_eq!(of(on(1, 1), on(1, 2)), Protection::Path);
        // It might be the same interface.
        assert_eq!(of(on(1, 1), Remote::Udp(addr(2))), Protection::Path);
        assert_eq!(of(on(1, 1), relay(1)), Protection::Relay);
        assert_eq!(of(relay(2), relay(1)), Protection::Relay);
        assert_eq!(of(relay(1), relay(1)), Protection::Path);
        let over =
            |a, b| Protection::of((&relay(1), Some(a)), (&relay(1), Some(b)), &Relays::default());
        assert_eq!((over(1, 2), over(1, 1)), (Protection::Interface, Protection::Path));
    }
}

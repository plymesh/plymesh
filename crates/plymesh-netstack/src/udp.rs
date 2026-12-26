//! Reading and writing whole messages of UDP, for programs that pass them on. Networks split
//! packets that are too large, so this can put them together, too.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::packet::{Packet, header, wrap};
use crate::{MTU, UDP, checksum};

/// A message of UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub data: &'a [u8],
}

/// Longest content of a message.
const MAX_DATA: usize = 65535 - 20 - 8;

impl<'a> Datagram<'a> {
    /// Nothing if this is something else, or only a part of a packet.
    pub fn of(packet: &Packet<'a>) -> Option<Self> {
        let content = packet.content().filter(|_| packet.protocol() == UDP && !packet.is_part())?;
        let [a, b, c, d, e, f, ..] = *content.first_chunk::<8>()?;
        let data = content.get(8..usize::from(u16::from_be_bytes([e, f])))?;
        Some(Self {
            source: (packet.source(), u16::from_be_bytes([a, b])).into(),
            destination: (packet.destination(), u16::from_be_bytes([c, d])).into(),
            data,
        })
    }

    /// As one packet, which may be too large for an interface. Nothing if the addresses are of
    /// different kinds, or there is too much.
    pub fn packet(&self) -> Option<Vec<u8>> {
        let len = 8 + self.data.len();
        if self.data.len() > MAX_DATA {
            return None;
        }
        let mut udp = Vec::with_capacity(len);
        udp.extend(self.source.port().to_be_bytes());
        udp.extend(self.destination.port().to_be_bytes());
        udp.extend((len as u16).to_be_bytes());
        udp.extend([0; 2]);
        udp.extend_from_slice(self.data);
        wrap(self.source.ip(), self.destination.ip(), UDP, udp, 6)
    }
}

const MORE: u16 = 0x2000;
const OFFSET: u16 = 0x1fff;

/// Splits a packet that is too large for an interface. All parts have this number, which has to
/// be another one for each packet. Of IPv6, larger packets are lost.
pub fn split(mut packet: Vec<u8>, number: u16, mut out: impl FnMut(Vec<u8>)) {
    if packet.len() <= MTU {
        return out(packet);
    }
    let Ok(p) = Packet::parse(&packet) else { return };
    let header = p.bytes().len() - p.content().map_or(0, <[u8]>::len);
    if !p.source().is_ipv4() || p.is_part() {
        return;
    }
    packet[4..6].copy_from_slice(&number.to_be_bytes());
    let (start, content) = packet.split_at(header);
    let size = (MTU - header) / 8 * 8;
    let last = content.len().div_ceil(size) - 1;
    for (i, content) in content.chunks(size).enumerate() {
        let mut part = [start, content].concat();
        let len = part.len() as u16;
        let place = (i * size / 8) as u16 | if i < last { MORE } else { 0 };
        part[2..4].copy_from_slice(&len.to_be_bytes());
        part[6..8].copy_from_slice(&place.to_be_bytes());
        part[10..12].fill(0);
        let sum = checksum::finish(checksum::sum(&[&part[..header]]));
        part[10..12].copy_from_slice(&sum.to_be_bytes());
        out(part);
    }
}

/// How long to wait for the other parts of a packet.
const PATIENCE: Duration = Duration::from_secs(5);
/// Packets of which something is missing. There are at most 64 KB of each.
const MAX_WAITING: usize = 32;
/// More would mean that they are smaller than any network needs.
const MAX_PARTS: usize = 128;

/// What the parts of a packet have in common.
type Key = (Ipv4Addr, Ipv4Addr, u8, u16);

struct Incomplete {
    key: Key,
    start: Instant,
    /// Where they belong, in no order.
    parts: Vec<(usize, Vec<u8>)>,
    /// Known since the last part has arrived.
    len: Option<usize>,
}

/// Puts packets of IPv4 together that were split.
#[derive(Default)]
pub struct Parts(Vec<Incomplete>);

impl Parts {
    /// Returns the whole packet with its last missing part.
    pub fn add(&mut self, part: &Packet<'_>, now: Instant) -> Option<Vec<u8>> {
        let (IpAddr::V4(from), IpAddr::V4(to)) = (part.source(), part.destination()) else {
            return None;
        };
        if !part.is_part() {
            return None;
        }
        self.0.retain(|w| now.saturating_duration_since(w.start) < PATIENCE);
        let bytes = part.bytes();
        let word = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        let content = &bytes[usize::from(bytes[0] & 15) * 4..];
        let (start, has_more) = (usize::from(word(6) & OFFSET) * 8, word(6) & MORE != 0);
        let end = start + content.len();
        if content.is_empty() || end > 65535 - 20 || has_more && !content.len().is_multiple_of(8) {
            return None;
        }
        let key = (from, to, part.protocol(), word(4));
        let i = self.0.iter().position(|w| w.key == key).unwrap_or_else(|| {
            if self.0.len() >= MAX_WAITING {
                self.0.remove(0);
            }
            self.0.push(Incomplete { key, start: now, parts: Vec::new(), len: None });
            self.0.len() - 1
        });
        let w = &mut self.0[i];
        if w.parts.iter().any(|(s, p)| *s == start && *p == content) {
            // The same once more.
            return None;
        }
        let overlaps = w.parts.iter().any(|(s, p)| start < s + p.len() && *s < end);
        let is_beyond = w.len.is_some_and(|len| end > len || !has_more);
        let has_beyond = !has_more && w.parts.iter().any(|(s, p)| s + p.len() > end);
        if overlaps || is_beyond || has_beyond || w.parts.len() >= MAX_PARTS {
            // Nobody does this without a reason, so nothing of it is to be trusted.
            self.0.remove(i);
            return None;
        }
        w.parts.push((start, content.to_vec()));
        if !has_more {
            w.len = Some(end);
        }
        // They do not overlap, so this is enough.
        let there: usize = w.parts.iter().map(|(_, p)| p.len()).sum();
        if w.len != Some(there) {
            return None;
        }
        let mut parts = self.0.remove(i).parts;
        parts.sort_unstable_by_key(|(start, _)| *start);
        let mut out = Vec::with_capacity(20 + there);
        header(&mut out, from.into(), to.into(), part.protocol(), there)?;
        parts.iter().for_each(|(_, p)| out.extend_from_slice(p));
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(from: &str, to: &str, len: usize) -> Vec<u8> {
        let data: Vec<u8> = (0..len).map(|i| (i * 7 / 3) as u8).collect();
        let (source, destination) = (from.parse().unwrap(), to.parse().unwrap());
        Datagram { source, destination, data: &data }.packet().unwrap()
    }

    fn parts_of(packet: &[u8], number: u16) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        split(packet.to_vec(), number, |p| out.push(p));
        out
    }

    #[test]
    fn messages_survive() {
        for (from, to) in [("10.0.0.1:5", "10.0.0.2:6"), ("[fd00::1]:5", "[fd00::2]:6")] {
            for len in [0, 1, 500, 1200] {
                let packet = message(from, to, len);
                let p = Packet::parse(&packet).unwrap();
                let d = Datagram::of(&p).unwrap();
                assert_eq!((d.source, d.destination), (from.parse().unwrap(), to.parse().unwrap()));
                assert_eq!(d.data.len(), len);
                assert_eq!(d.packet().unwrap(), packet);
                let udp = p.content().unwrap();
                let sum = checksum::pseudo(p.source(), p.destination(), UDP, udp.len());
                assert_eq!(checksum::finish(sum + checksum::sum(&[udp])), 0);
                // It is small enough.
                assert_eq!(parts_of(&packet, 1), [packet]);
            }
        }
        let (a, b) = ("10.0.0.1:5".parse().unwrap(), "[fd00::2]:6".parse().unwrap());
        assert!(Datagram { source: a, destination: b, data: &[] }.packet().is_none());
        assert!(Datagram { source: a, destination: a, data: &[0; 65508] }.packet().is_none());
        // The length in the message is wrong.
        let mut packet = message("10.0.0.1:5", "10.0.0.2:6", 10);
        for len in [0, 7, 19] {
            packet[25] = len;
            assert!(Datagram::of(&Packet::parse(&packet).unwrap()).is_none());
        }
    }

    #[test]
    fn large_packets_are_split_and_put_together() {
        let now = Instant::now();
        for len in [1253, 1472, 2504, 9000, MAX_DATA] {
            let packet = message("10.0.0.1:5", "10.0.0.2:6", len);
            let parts = parts_of(&packet, 77);
            assert!(parts.len() > 1);
            for order in 0..3 {
                let mut parts = parts.clone();
                match order {
                    0 => {}
                    1 => parts.reverse(),
                    _ => parts.rotate_left(1),
                }
                let mut all = Parts::default();
                for (i, part) in parts.iter().enumerate() {
                    assert!(part.len() <= MTU);
                    let p = Packet::parse(part).unwrap();
                    assert_eq!(checksum::finish(checksum::sum(&[&part[..20]])), 0);
                    assert!(Datagram::of(&p).is_none());
                    let whole = all.add(&p, now);
                    assert_eq!(whole.is_some(), i + 1 == parts.len());
                    if let Some(whole) = whole {
                        assert_eq!(whole, packet);
                    } else {
                        // Networks may repeat something.
                        assert!(all.add(&p, now).is_none());
                    }
                }
                assert!(all.0.is_empty());
            }
        }
        let v6 = message("[fd00::1]:5", "[fd00::2]:6", 1300);
        assert!(parts_of(&v6, 1).is_empty());
    }

    #[test]
    fn strange_parts_are_not_put_together() {
        let now = Instant::now();
        let parts = parts_of(&message("10.0.0.1:5", "10.0.0.2:6", 3000), 1);
        let others = parts_of(&message("10.0.0.1:5", "10.0.0.2:7", 3000), 1);
        let add = |all: &mut Parts, p: &[u8], now| all.add(&Packet::parse(p).unwrap(), now);

        // Another content for the same place.
        let mut all = Parts::default();
        assert!(add(&mut all, &parts[0], now).is_none());
        assert!(add(&mut all, &others[0], now).is_none());
        assert!(all.0.is_empty());

        // Too late.
        assert!(add(&mut all, &parts[0], now).is_none());
        assert!(add(&mut all, &parts[1], now + PATIENCE).is_none());
        assert!(add(&mut all, &parts[2], now + PATIENCE).is_none());
        assert_eq!(all.0.len(), 1);

        // Two ends.
        let mut all = Parts::default();
        let short = parts_of(&message("10.0.0.1:5", "10.0.0.2:6", 1300), 1);
        assert!(add(&mut all, &parts[2], now).is_none());
        assert!(add(&mut all, &short[1], now).is_none());
        assert!(all.0.is_empty());

        // Many that never end.
        for number in 0..1000 {
            let parts = parts_of(&message("10.0.0.1:5", "10.0.0.2:6", 3000), number);
            assert!(add(&mut all, &parts[0], now).is_none());
        }
        assert_eq!(all.0.len(), MAX_WAITING);
        // Whole packets do not belong here.
        assert!(add(&mut all, &message("10.0.0.1:5", "10.0.0.2:6", 5), now).is_none());
    }
}

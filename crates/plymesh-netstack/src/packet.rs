//! Looking at IP packets.

use std::fmt;
use std::hash::{BuildHasher, Hash};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{TCP, UDP, checksum};

/// An IP packet whose header makes sense. What it contains is not checked.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    bytes: &'a [u8],
    source: IpAddr,
    destination: IpAddr,
    /// Of IPv6, the kind of the first extension if there are any.
    protocol: u8,
    /// Size of the IP header.
    header: usize,
    /// Not the first part of a packet.
    is_later_part: bool,
    is_part: bool,
}

/// Something is no IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid;

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an IP packet")
    }
}

impl std::error::Error for Invalid {}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// Size of the packet at the beginning, according to its header.
pub(crate) fn len(bytes: &[u8]) -> Option<usize> {
    match bytes.first()? >> 4 {
        4 => word(bytes, 2).map(usize::from).filter(|n| *n >= 20),
        6 => word(bytes, 4).map(|n| 40 + usize::from(n)),
        _ => None,
    }
}

impl<'a> Packet<'a> {
    /// There must be nothing else after the packet.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Invalid> {
        Self::read(bytes).filter(|_| len(bytes) == Some(bytes.len())).ok_or(Invalid)
    }

    fn read(bytes: &'a [u8]) -> Option<Self> {
        if bytes.first()? >> 4 == 4 {
            let header = usize::from(bytes[0] & 15) * 4;
            let address = |at: usize| Some(Ipv4Addr::from(*bytes.get(at..)?.first_chunk::<4>()?));
            let part = word(bytes, 6)?;
            let (source, destination) = (address(12)?.into(), address(16)?.into());
            let (is_later_part, is_part) = (part & 0x1fff != 0, part & 0x3fff != 0);
            let is_valid = header >= 20 && header <= bytes.len();
            return is_valid.then_some(Self {
                bytes,
                source,
                destination,
                protocol: bytes[9],
                header,
                is_later_part,
                is_part,
            });
        }
        let address = |at: usize| Some(Ipv6Addr::from(*bytes.get(at..)?.first_chunk::<16>()?));
        Some(Self {
            bytes,
            source: address(8)?.into(),
            destination: address(24)?.into(),
            protocol: bytes[6],
            header: 40,
            // Parts have an extension that says so.
            is_later_part: false,
            is_part: false,
        })
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn source(&self) -> IpAddr {
        self.source
    }

    pub fn destination(&self) -> IpAddr {
        self.destination
    }

    pub(crate) fn protocol(&self) -> u8 {
        self.protocol
    }

    pub(crate) fn is_part(&self) -> bool {
        self.is_part
    }

    /// What comes after the header, if it is the beginning of that.
    pub(crate) fn content(&self) -> Option<&'a [u8]> {
        (!self.is_later_part).then(|| &self.bytes[self.header..])
    }

    /// A number for packets that belong together: those with the same addresses, protocol and
    /// ports. Without ports, if they cannot be seen in all of the packets.
    pub fn flow(&self, hasher: &impl BuildHasher) -> u64 {
        let content = self.content().filter(|_| !self.is_part);
        let ports = content.filter(|_| matches!(self.protocol, TCP | UDP));
        let ports = ports.and_then(|c| c.first_chunk::<4>());
        hasher.hash_one(Flow {
            source: self.source,
            destination: self.destination,
            protocol: self.protocol,
            ports,
        })
    }
}

/// Puts TCP or UDP into a packet, and its sum at this place, which must be zero before. Nothing
/// if the addresses are of different kinds.
pub(crate) fn wrap(
    from: IpAddr,
    to: IpAddr,
    protocol: u8,
    mut content: Vec<u8>,
    sum_at: usize,
) -> Option<Vec<u8>> {
    let len = content.len();
    let sum = checksum::pseudo(from, to, protocol, len) + checksum::sum(&[&content]);
    // With UDP, zero would mean that there is none. For the others, both are the same.
    let sum = Some(checksum::finish(sum)).filter(|s| *s != 0).unwrap_or(0xffff);
    content[sum_at..][..2].copy_from_slice(&sum.to_be_bytes());
    let mut out = Vec::with_capacity(40 + len);
    header(&mut out, from, to, protocol, len)?;
    out.extend(content);
    Some(out)
}

/// Replaces `out` by the header of a packet with this much content.
pub(crate) fn header(
    out: &mut Vec<u8>,
    from: IpAddr,
    to: IpAddr,
    protocol: u8,
    len: usize,
) -> Option<()> {
    out.clear();
    match (from, to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let size = (20 + len as u16).to_be_bytes();
            out.extend([0x45, 0, size[0], size[1], 0, 0, 0, 0, 64, protocol, 0, 0]);
            out.extend(from.octets().iter().chain(&to.octets()));
            let sum = checksum::finish(checksum::sum(&[out]));
            out[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let size = (len as u16).to_be_bytes();
            out.extend([0x60, 0, 0, 0, size[0], size[1], protocol, 64]);
            out.extend(from.octets().iter().chain(&to.octets()));
        }
        _ => return None,
    }
    Some(())
}

#[derive(Hash)]
struct Flow<'a> {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    ports: Option<&'a [u8; 4]>,
}

/// If a TCP connection begins with this packet, asks the other side for packets that are not
/// larger than this. They do not have to be split then.
pub fn limit_segments(packet: &mut [u8], largest: usize) {
    let Ok(p) = Packet::parse(packet) else { return };
    let Some(tcp) = p.content().filter(|_| p.protocol == TCP) else { return };
    let start = p.header;
    let limit = largest.saturating_sub(p.header.max(20) + 20).min(usize::from(u16::MAX)) as u16;
    let (Some(kind), Some(size)) = (tcp.get(13), tcp.get(12)) else { return };
    const SYN: u8 = 2;
    let options = usize::from(size >> 4) * 4;
    if kind & SYN == 0 || options > tcp.len() {
        return;
    }
    let mut at = 20;
    while at < options {
        match tcp[at] {
            0 => return,
            1 => at += 1,
            2 if at + 4 <= options && tcp[at + 1] == 4 => {
                let (Some(old), Some(sum)) = (word(tcp, at + 2), word(tcp, 16)) else { return };
                if old <= limit {
                    return;
                }
                // The sum is about words, which may begin in the middle of the number.
                let first = (at + 2) & !1;
                let last = ((at + 3) & !1) + 2;
                let mut new = sum;
                let before: Vec<_> = (first..last).step_by(2).map(|i| word(tcp, i)).collect();
                packet[start + at + 2..][..2].copy_from_slice(&limit.to_be_bytes());
                let tcp = &packet[start..];
                for (i, before) in (first..last).step_by(2).zip(before) {
                    if let (Some(before), Some(after)) = (before, word(tcp, i)) {
                        new = checksum::replace(new, before, after);
                    }
                }
                packet[start + 16..][..2].copy_from_slice(&new.to_be_bytes());
                return;
            }
            _ => match tcp.get(at + 1) {
                Some(n @ 2..) => at += usize::from(*n),
                _ => return,
            },
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::hash_map::RandomState;

    use super::*;

    /// A packet with this content.
    pub fn ip(from: &str, to: &str, protocol: u8, content: &[u8]) -> Vec<u8> {
        let mut out = match (from.parse().unwrap(), to.parse().unwrap()) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                let len = (20 + content.len() as u16).to_be_bytes();
                let mut h = vec![0x45, 0, len[0], len[1], 0, 0, 0x40, 0, 64, protocol, 0, 0];
                h.extend(from.octets().iter().chain(&to.octets()));
                let sum = checksum::finish(checksum::sum(&[&h]));
                h[10..12].copy_from_slice(&sum.to_be_bytes());
                h
            }
            (IpAddr::V6(from), IpAddr::V6(to)) => {
                let len = (content.len() as u16).to_be_bytes();
                let mut h = vec![0x60, 0, 0, 0, len[0], len[1], protocol, 64];
                h.extend(from.octets().iter().chain(&to.octets()));
                h
            }
            _ => panic!("both must be of the same kind"),
        };
        out.extend_from_slice(content);
        out
    }

    /// The beginning of a TCP connection.
    fn syn(from: &str, to: &str, options: &[u8]) -> Vec<u8> {
        let mut tcp = vec![0; 20];
        tcp[..4].copy_from_slice(&[0x12, 0x34, 0, 80]);
        tcp[12] = (((20 + options.len()) / 4) << 4) as u8;
        tcp[13] = 2;
        tcp.extend_from_slice(options);
        let sum = checksum::pseudo(from.parse().unwrap(), to.parse().unwrap(), TCP, tcp.len());
        let sum = checksum::finish(sum + checksum::sum(&[&tcp]));
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        ip(from, to, TCP, &tcp)
    }

    fn is_sum_right(p: &[u8]) -> bool {
        let p = Packet::parse(p).unwrap();
        let tcp = p.content().unwrap();
        let pseudo = checksum::pseudo(p.source, p.destination, TCP, tcp.len());
        checksum::finish(pseudo + checksum::sum(&[tcp])) == 0
    }

    #[test]
    fn packets_are_checked() {
        let v4 = ip("10.0.0.1", "10.0.0.2", UDP, b"\x01\x02\x03\x04hello");
        let p = Packet::parse(&v4).unwrap();
        assert_eq!((p.source().to_string(), p.destination().to_string()), {
            ("10.0.0.1".into(), "10.0.0.2".into())
        });
        assert_eq!(p.content().unwrap(), b"\x01\x02\x03\x04hello");
        let v6 = ip("fd00::1", "fd00::2", UDP, b"hello");
        let p = Packet::parse(&v6).unwrap();
        assert_eq!((p.source().to_string(), p.destination().to_string()), {
            ("fd00::1".into(), "fd00::2".into())
        });
        for p in [&v4, &v6] {
            for n in 0..p.len() {
                assert!(Packet::parse(&p[..n]).is_err());
            }
            assert!(Packet::parse(&[p, &b"x"[..]].concat()).is_err());
            let mut other = p.clone();
            other[0] = 0x55;
            assert!(Packet::parse(&other).is_err());
        }
        let with = |at: usize, value: u8| {
            let mut p = v4.clone();
            p[at] = value;
            Packet::parse(&p).is_err()
        };
        // Headers that are too short or too long.
        assert!(with(0, 0x44) && with(0, 0x4f) && !with(0, 0x46));
    }

    #[test]
    fn flows_are_told_apart() {
        let hasher = RandomState::new();
        let flow = |p: &[u8]| Packet::parse(p).unwrap().flow(&hasher);
        let of = |to: &str, protocol, ports: &[u8]| flow(&ip("10.0.0.1", to, protocol, ports));
        let first = of("10.0.0.2", UDP, &[0, 1, 0, 2, 9, 9]);
        assert_eq!(first, of("10.0.0.2", UDP, &[0, 1, 0, 2, 7, 7]));
        assert_ne!(first, of("10.0.0.2", UDP, &[0, 1, 0, 3, 9, 9]));
        assert_ne!(first, of("10.0.0.2", TCP, &[0, 1, 0, 2, 9, 9]));
        assert_ne!(first, of("10.0.0.3", UDP, &[0, 1, 0, 2, 9, 9]));
        // Other protocols have no ports.
        assert_eq!(of("10.0.0.2", 50, &[1, 2, 3, 4]), of("10.0.0.2", 50, &[5, 6, 7, 8]));
        assert_eq!(of("10.0.0.2", UDP, &[1]), of("10.0.0.2", UDP, &[2]));
        // Only the first part has them.
        let part = |at: u16, content: &[u8]| {
            let mut p = ip("10.0.0.1", "10.0.0.2", UDP, content);
            p[6..8].copy_from_slice(&at.to_be_bytes());
            flow(&p)
        };
        assert_eq!(part(0x2000, &[0, 1, 0, 2, 9, 9]), part(1, &[4, 4, 4, 4, 9, 9]));
    }

    #[test]
    fn tcp_is_asked_for_smaller_packets() {
        let size = |p: &[u8], at: usize| word(Packet::parse(p).unwrap().content().unwrap(), at);
        for (from, to, expected) in [("10.0.0.1", "10.0.0.2", 1108), ("fd00::1", "fd00::2", 1088)] {
            // At an even place, at an odd one, and small enough.
            let mut p = syn(from, to, &[2, 4, 5, 180, 1, 3, 3, 7]);
            assert!(is_sum_right(&p));
            limit_segments(&mut p, 1148);
            assert!(is_sum_right(&p) && size(&p, 22) == Some(expected));
            let mut p = syn(from, to, &[1, 2, 4, 5, 180, 0, 0, 0]);
            limit_segments(&mut p, 1148);
            assert!(is_sum_right(&p) && size(&p, 23) == Some(expected));
            let mut p = syn(from, to, &[2, 4, 2, 0]);
            limit_segments(&mut p, 1148);
            assert!(is_sum_right(&p) && size(&p, 22) == Some(512));
        }
        // Nothing to change, or broken.
        let other: [&[u8]; 6] =
            [&[], &[1; 4], &[0, 0, 2, 4], &[2, 5, 9, 9], &[8, 0, 9, 9], &[1, 1, 2, 4]];
        for options in other {
            let before = syn("10.0.0.1", "10.0.0.2", options);
            let mut after = before.clone();
            limit_segments(&mut after, 1148);
            assert_eq!(before, after);
        }
        let mut established = syn("10.0.0.1", "10.0.0.2", &[2, 4, 5, 180]);
        established[33] = 16;
        let before = established.clone();
        limit_segments(&mut established, 1148);
        assert_eq!(before, established);
    }
}

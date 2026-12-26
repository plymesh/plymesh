//! Which packets of others may reach this computer.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::packet::Packet;
use crate::{ICMP, ICMP_V6, TCP, UDP};

/// Answers may arrive for at least this long after the last packet, and at most twice as long.
const LIFETIME: Duration = Duration::from_secs(300);
/// Exchanges over UDP that are remembered, at most twice as many.
const MAX_EXCHANGES: usize = 4096;
/// The first part of a packet has at least this much, which is the header of TCP.
const MIN_START: usize = 20;

/// Ports of this computer, for example `tcp:22` or `udp:5000-5010`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    protocol: u8,
    first: u16,
    last: u16,
}

impl FromStr for Ports {
    type Err = InvalidPorts;

    fn from_str(s: &str) -> Result<Self, InvalidPorts> {
        let (protocol, ports) = s.split_once(':').ok_or(InvalidPorts)?;
        let protocol = match protocol {
            "tcp" => TCP,
            "udp" => UDP,
            _ => return Err(InvalidPorts),
        };
        let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
        let port = |s: &str| s.parse().ok().filter(|p| *p > 0).ok_or(InvalidPorts);
        let (first, last) = (port(first)?, port(last)?);
        if first > last {
            return Err(InvalidPorts);
        }
        Ok(Self { protocol, first, last })
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocol = if self.protocol == TCP { "tcp" } else { "udp" };
        write!(f, "{protocol}:{}", self.first)?;
        if self.last > self.first { write!(f, "-{}", self.last) } else { Ok(()) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPorts;

impl fmt::Display for InvalidPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ports are written like \"tcp:22\" or \"udp:5000-5010\"")
    }
}

impl std::error::Error for InvalidPorts {}

/// Lets others only start connections to some ports. What answers this computer always arrives,
/// and so does ICMP, for `ping` and errors.
#[derive(Debug)]
pub struct Filter {
    open: Vec<Ports>,
    exchanges: Mutex<Exchanges>,
}

/// The ends of an exchange over UDP: the one here, and the other one.
type Ends = (SocketAddr, SocketAddr);

/// What this computer has sent with UDP, which does not tell who has started.
#[derive(Debug, Default)]
struct Exchanges {
    /// Since `start`.
    new: HashSet<Ends>,
    /// Before that.
    old: HashSet<Ends>,
    start: Option<Instant>,
}

impl Exchanges {
    fn turn(&mut self, now: Instant) {
        let age = now.saturating_duration_since(*self.start.get_or_insert(now));
        if age >= LIFETIME || self.new.len() >= MAX_EXCHANGES {
            self.old = std::mem::take(&mut self.new);
            self.start = Some(now);
        }
        if age >= 2 * LIFETIME {
            self.old.clear();
        }
    }

    fn insert(&mut self, ends: Ends, now: Instant) {
        self.turn(now);
        self.new.insert(ends);
    }

    /// If it is there, it stays.
    fn contains(&mut self, ends: Ends, now: Instant) -> bool {
        self.turn(now);
        let is_there = self.new.contains(&ends) || self.old.contains(&ends);
        if is_there {
            self.new.insert(ends);
        }
        is_there
    }
}

/// What matters in a packet.
struct Content<'a> {
    protocol: u8,
    /// Nothing if this is not the first part.
    start: Option<&'a [u8]>,
}

impl<'a> Content<'a> {
    /// Nothing if the packet is not to be trusted.
    fn of(packet: &Packet<'a>) -> Option<Self> {
        let bytes = packet.bytes();
        let word = |at: usize| Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?));
        // Where the part begins, whether there are more, and what follows.
        let (protocol, at, has_more, rest) = match packet.source() {
            IpAddr::V4(_) => {
                let part = word(6)?;
                let header = usize::from(bytes[0] & 15) * 4;
                let at = usize::from(part & 0x1fff) * 8;
                (packet.protocol(), at, part & 0x2000 != 0, &bytes[header..])
            }
            IpAddr::V6(_) if packet.protocol() == IPV6_PART => {
                let part = word(42)?;
                (bytes[40], usize::from(part & !7), part & 1 != 0, bytes.get(48..)?)
            }
            IpAddr::V6(_) => (packet.protocol(), 0, false, &bytes[40..]),
        };
        if at > 0 {
            // It must not replace what was checked in the first part.
            return (at >= MIN_START).then_some(Self { protocol, start: None });
        }
        (!has_more || rest.len() >= MIN_START).then_some(Self { protocol, start: Some(rest) })
    }

    /// The ports of source and destination.
    fn ports(&self) -> Option<(u16, u16)> {
        let [a, b, c, d] = *self.start?.first_chunk()?;
        Some((u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])))
    }
}

/// The extension of IPv6 for parts of packets.
const IPV6_PART: u8 = 44;

impl Filter {
    pub fn new(open: Vec<Ports>) -> Self {
        Self { open, exchanges: Mutex::default() }
    }

    pub fn open(&self) -> &[Ports] {
        &self.open
    }

    fn exchanges(&self) -> std::sync::MutexGuard<'_, Exchanges> {
        self.exchanges.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_open(&self, protocol: u8, port: u16) -> bool {
        let mut all = self.open.iter();
        all.any(|p| p.protocol == protocol && (p.first..=p.last).contains(&port))
    }

    /// To be called for every packet that this computer sends, so that the answer is let in.
    pub fn sent(&self, packet: &Packet<'_>, now: Instant) {
        let Some(content) = Content::of(packet).filter(|c| c.protocol == UDP) else { return };
        let Some((from, to)) = content.ports() else { return };
        let ends = ((packet.source(), from).into(), (packet.destination(), to).into());
        self.exchanges().insert(ends, now);
    }

    /// Whether others can connect to this port.
    pub fn accepts_tcp(&self, port: u16) -> bool {
        self.is_open(TCP, port)
    }

    /// Whether a packet of another computer may go on.
    pub fn lets_in(&self, packet: &Packet<'_>, now: Instant) -> bool {
        let Some(content) = Content::of(packet) else { return false };
        match (content.protocol, packet.source()) {
            (ICMP, IpAddr::V4(_)) | (ICMP_V6, IpAddr::V6(_)) => true,
            // Without the first part, the others are worth nothing.
            (TCP | UDP, _) if content.start.is_none() => true,
            (TCP, _) => {
                let kind = content.start.and_then(|s| s.get(13));
                let (Some((_, to)), Some(kind)) = (content.ports(), kind) else { return false };
                const SYN: u8 = 2;
                const ACK: u8 = 16;
                // All others belong to a connection, or the system refuses them.
                kind & (SYN | ACK) != SYN || self.accepts_tcp(to)
            }
            (UDP, _) => {
                let Some((from, to)) = content.ports() else { return false };
                let ends = ((packet.destination(), to).into(), (packet.source(), from).into());
                self.is_open(UDP, to) || self.exchanges().contains(ends, now)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::ip;

    const ME: [&str; 2] = ["10.0.0.1", "fd00::1"];
    const OTHER: [&str; 2] = ["10.0.0.2", "fd00::2"];
    const SYN: u8 = 2;

    fn filter(open: &[&str]) -> Filter {
        Filter::new(open.iter().map(|p| p.parse().unwrap()).collect())
    }

    fn ports(from: u16, to: u16) -> Vec<u8> {
        [from.to_be_bytes(), to.to_be_bytes(), [0; 2], [0; 2]].concat()
    }

    fn tcp(to: u16, kind: u8) -> Vec<u8> {
        let mut out = ports(5000, to);
        out.resize(20, 0);
        (out[12], out[13]) = (0x50, kind);
        out
    }

    fn lets_in(filter: &Filter, packet: &[u8]) -> bool {
        filter.lets_in(&Packet::parse(packet).unwrap(), Instant::now())
    }

    #[test]
    fn ports_have_a_text() {
        for text in ["tcp:22", "udp:5000-5010", "tcp:1-65535"] {
            assert_eq!(text.parse::<Ports>().unwrap().to_string(), text);
        }
        assert_eq!("tcp:22-22".parse::<Ports>().unwrap().to_string(), "tcp:22");
        for text in ["", "22", "tcp", "tcp:", "tcp:0", "tcp:65536", "tcp:9-8", "icmp:1", "tcp:1-"] {
            assert!(text.parse::<Ports>().is_err(), "{text}");
        }
    }

    #[test]
    fn connections_need_an_open_port() {
        let f = filter(&["tcp:22", "tcp:8000-8010", "udp:53"]);
        for (me, other) in ME.into_iter().zip(OTHER) {
            let arrives = |protocol, content: &[u8]| lets_in(&f, &ip(other, me, protocol, content));
            for port in [22, 8000, 8010] {
                assert!(arrives(TCP, &tcp(port, SYN)));
            }
            for port in [21, 23, 53, 7999, 8011] {
                assert!(!arrives(TCP, &tcp(port, SYN)));
                // Together with something that makes no sense.
                assert!(!arrives(TCP, &tcp(port, SYN | 1 | 4)));
                // Answers.
                assert!(arrives(TCP, &tcp(port, SYN | 16)) && arrives(TCP, &tcp(port, 16)));
            }
            assert!(arrives(UDP, &ports(9, 53)) && !arrives(UDP, &ports(53, 22)));
            let icmp = if me.contains(':') { ICMP_V6 } else { ICMP };
            assert!(arrives(icmp, &[8, 0, 0, 0]));
            // Too short, or something else.
            assert!(!arrives(TCP, &tcp(22, SYN)[..13]) && !arrives(UDP, &[0, 9, 0]));
            assert!(!arrives(47, &tcp(22, SYN)) && !arrives(0, &tcp(22, SYN)));
        }
        assert!(!lets_in(&f, &ip(OTHER[0], ME[0], ICMP_V6, &[8, 0])));
    }

    #[test]
    fn answers_over_udp_arrive() {
        let f = filter(&[]);
        let start = Instant::now();
        let after = |s| start + Duration::from_secs(s);
        for (me, other) in ME.into_iter().zip(OTHER) {
            let sent = ip(me, other, UDP, &ports(4000, 53));
            let answer = ip(other, me, UDP, &ports(53, 4000));
            let sent = Packet::parse(&sent).unwrap();
            let lets_in = |p: &[u8], now| f.lets_in(&Packet::parse(p).unwrap(), now);
            assert!(!lets_in(&answer, start));
            f.sent(&sent, start);
            assert!(lets_in(&answer, after(1)));
            // Another port, on either side.
            assert!(!lets_in(&ip(other, me, UDP, &ports(54, 4000)), after(1)));
            assert!(!lets_in(&ip(other, me, UDP, &ports(53, 4001)), after(1)));
            // It stays as long as there is something.
            for n in 1..10 {
                assert!(lets_in(&answer, after(n * 290)), "{n}");
            }
            assert!(!lets_in(&answer, after(9 * 290 + 601)));
            *f.exchanges() = Exchanges::default();
        }
    }

    #[test]
    fn memory_is_limited() {
        let f = filter(&[]);
        let now = Instant::now();
        for i in 0..5 * MAX_EXCHANGES {
            let p = ip(ME[0], OTHER[0], UDP, &ports(1 + (i % 60000) as u16, 53));
            f.sent(&Packet::parse(&p).unwrap(), now);
            let e = f.exchanges();
            assert!(e.new.len() <= MAX_EXCHANGES && e.old.len() <= MAX_EXCHANGES);
        }
        let last = (5 * MAX_EXCHANGES) as u16;
        assert!(lets_in(&f, &ip(OTHER[0], ME[0], UDP, &ports(53, last))));
    }

    /// A part that begins there.
    fn part(is_v4: bool, protocol: u8, at: u16, has_more: bool, content: &[u8]) -> Vec<u8> {
        if is_v4 {
            let mut p = ip(OTHER[0], ME[0], protocol, content);
            let field = (at / 8) | (u16::from(has_more) << 13);
            p[6..8].copy_from_slice(&field.to_be_bytes());
            return p;
        }
        let field = (at | u16::from(has_more)).to_be_bytes();
        let extension = [protocol, 0, field[0], field[1], 0, 0, 0, 1];
        ip(OTHER[1], ME[1], IPV6_PART, &[&extension, content].concat())
    }

    #[test]
    fn parts_hide_nothing() {
        let f = filter(&["tcp:22"]);
        for is_v4 in [true, false] {
            let arrives = |protocol, at, has_more, content: &[u8]| {
                lets_in(&f, &part(is_v4, protocol, at, has_more, content))
            };
            assert!(arrives(TCP, 0, true, &tcp(22, SYN)));
            assert!(!arrives(TCP, 0, true, &tcp(23, SYN)));
            // Without all of the header, or replacing some of it.
            assert!(!arrives(TCP, 0, true, &tcp(22, SYN)[..16]));
            for at in [8, 16] {
                assert!(!arrives(TCP, at, false, &[0; 24]) && !arrives(TCP, at, true, &[0; 24]));
            }
            assert!(arrives(TCP, 24, true, &[0; 24]) && arrives(UDP, 1232, false, &[0; 24]));
            assert!(!arrives(47, 24, true, &[0; 24]));
        }
    }
}

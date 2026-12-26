//! Telling a program on this computer that a packet did not reach its destination.

use std::net::IpAddr;

use crate::packet::{Packet, header};
use crate::{ICMP, ICMP_V6, MTU, checksum};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreachable {
    /// The computer is not there now.
    Host,
    /// It is not allowed.
    Prohibited,
}

/// The answer to a packet that cannot be delivered. Comes from an address of the same kind.
/// There is none if the packet must not be answered.
pub fn unreachable(packet: &Packet<'_>, why: Unreachable, from: IpAddr) -> Option<Vec<u8>> {
    let (to, destination) = (packet.source(), packet.destination());
    if to.is_multicast() || to.is_unspecified() || destination.is_multicast() {
        return None;
    }
    // Only to the first part, and never to another error.
    let content = packet.content()?;
    let kind = content.first().copied();
    match (from, to, destination) {
        (IpAddr::V4(from), IpAddr::V4(to), IpAddr::V4(destination)) => {
            let is_request = matches!(kind, Some(0 | 8 | 13 | 14));
            if packet.protocol() == ICMP && !is_request || destination.is_broadcast() {
                return None;
            }
            let code = if why == Unreachable::Host { 1 } else { 13 };
            let quoted = &packet.bytes()[..packet.bytes().len().min(576 - 28)];
            let len = (28 + quoted.len()) as u16;
            let mut out = Vec::with_capacity(len.into());
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0, 64, ICMP, 0, 0]);
            out.extend_from_slice(&from.octets());
            out.extend_from_slice(&to.octets());
            let sum = checksum::finish(checksum::sum(&[&out]));
            out[10..12].copy_from_slice(&sum.to_be_bytes());
            let start = [3, code, 0, 0, 0, 0, 0, 0];
            let sum = checksum::finish(checksum::sum(&[&start, quoted]));
            out.extend_from_slice(&start);
            out[22..24].copy_from_slice(&sum.to_be_bytes());
            out.extend_from_slice(quoted);
            Some(out)
        }
        (IpAddr::V6(from), IpAddr::V6(to), IpAddr::V6(_)) => {
            // Numbers below 128 are errors.
            if packet.protocol() == ICMP_V6 && kind.is_none_or(|k| k < 128) {
                return None;
            }
            let code = if why == Unreachable::Host { 3 } else { 1 };
            let quoted = &packet.bytes()[..packet.bytes().len().min(MTU - 48)];
            let len = 8 + quoted.len();
            let start = [1, code, 0, 0, 0, 0, 0, 0];
            let sum = checksum::pseudo(from.into(), to.into(), ICMP_V6, len);
            let sum = checksum::finish(sum + checksum::sum(&[&start, quoted]));
            let mut out = Vec::with_capacity(40 + len);
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(len as u16).to_be_bytes());
            out.extend_from_slice(&[ICMP_V6, 64]);
            out.extend_from_slice(&from.octets());
            out.extend_from_slice(&to.octets());
            out.extend_from_slice(&start);
            out[42..44].copy_from_slice(&sum.to_be_bytes());
            out.extend_from_slice(quoted);
            Some(out)
        }
        _ => None,
    }
}

/// The question of `ping`, or the answer. Only of IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echo<'a> {
    /// Tells programs apart that do this at the same time.
    pub id: u16,
    pub number: u16,
    pub data: &'a [u8],
}

const ECHO: u8 = 8;
const ECHO_ANSWER: u8 = 0;

impl<'a> Echo<'a> {
    /// Nothing if the packet is no question.
    pub fn of(packet: &Packet<'a>) -> Option<Self> {
        let is_right = packet.protocol() == ICMP && packet.source().is_ipv4() && !packet.is_part();
        Self::read(packet.content().filter(|_| is_right)?, ECHO)
    }

    /// From what a socket for ICMP has received, with or without the header of IP.
    pub fn answer(received: &'a [u8]) -> Option<Self> {
        let header =
            received.first().filter(|b| *b >> 4 == 4).map_or(0, |b| usize::from(b & 15) * 4);
        Self::read(received.get(header..)?, ECHO_ANSWER)
    }

    fn read(message: &'a [u8], wanted: u8) -> Option<Self> {
        let ([kind, 0, _, _, a, b, c, d], data) = message.split_first_chunk::<8>()? else {
            return None;
        };
        let (id, number) = (u16::from_be_bytes([*a, *b]), u16::from_be_bytes([*c, *d]));
        (*kind == wanted).then_some(Self { id, number, data })
    }

    fn write(&self, kind: u8) -> Vec<u8> {
        let mut out = vec![kind, 0, 0, 0];
        out.extend([self.id.to_be_bytes(), self.number.to_be_bytes()].concat());
        out.extend_from_slice(self.data);
        let sum = checksum::finish(checksum::sum(&[&out]));
        out[2..4].copy_from_slice(&sum.to_be_bytes());
        out
    }

    /// The question for a socket.
    pub fn question(&self) -> Vec<u8> {
        self.write(ECHO)
    }

    /// The answer as a packet, which may be too large for an interface.
    pub fn answer_from(&self, from: IpAddr, to: IpAddr) -> Option<Vec<u8>> {
        let message = self.write(ECHO_ANSWER);
        if !from.is_ipv4() || message.len() > 65535 - 20 {
            return None;
        }
        let mut out = Vec::with_capacity(20 + message.len());
        header(&mut out, from, to, ICMP, message.len())?;
        out.extend(message);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UDP;
    use crate::packet::tests::ip;

    #[test]
    fn answers_can_be_read() {
        for (from, to, gateway, start) in [
            ("10.0.0.1", "10.0.0.9", "10.0.0.254", [3, 1]),
            ("fd00::1", "fd00::9", "fd00::fe", [1, 3]),
        ] {
            let gateway: IpAddr = gateway.parse().unwrap();
            for size in [8, 1201] {
                let sent = ip(from, to, UDP, &vec![7; size]);
                let sent = Packet::parse(&sent).unwrap();
                let answer = unreachable(&sent, Unreachable::Host, gateway).unwrap();
                assert!(answer.len() <= MTU);
                let p = Packet::parse(&answer).unwrap();
                assert_eq!((p.source(), p.destination()), (gateway, sent.source()));
                let content = p.content().unwrap();
                assert_eq!(content[..2], start);
                assert!(sent.bytes().starts_with(&content[8..]) && content.len() >= 36);
                let pseudo = match gateway {
                    IpAddr::V4(_) => {
                        assert_eq!(checksum::finish(checksum::sum(&[&answer[..20]])), 0);
                        0
                    }
                    IpAddr::V6(_) => {
                        checksum::pseudo(p.source(), p.destination(), ICMP_V6, content.len())
                    }
                };
                assert_eq!(checksum::finish(pseudo + checksum::sum(&[content])), 0);
                // Never to an error.
                assert!(unreachable(&p, Unreachable::Host, sent.source()).is_none());
            }
        }
    }

    #[test]
    fn some_packets_are_not_answered() {
        let answer = |from: &str, to: &str, protocol, content: &[u8]| {
            let p = ip(from, to, protocol, content);
            let gateway = if from.contains(':') { "fd00::fe" } else { "10.0.0.254" };
            let p = Packet::parse(&p).unwrap();
            unreachable(&p, Unreachable::Prohibited, gateway.parse().unwrap())
        };
        assert!(answer("10.0.0.1", "10.0.0.2", ICMP, &[8, 0]).is_some());
        assert!(answer("10.0.0.1", "10.0.0.2", ICMP, &[]).is_none());
        assert!(answer("0.0.0.0", "10.0.0.2", UDP, &[8, 0]).is_none());
        assert!(answer("10.0.0.1", "224.0.0.251", UDP, &[8, 0]).is_none());
        assert!(answer("10.0.0.1", "255.255.255.255", UDP, &[8, 0]).is_none());
        assert!(answer("fd00::1", "fd00::2", ICMP_V6, &[128, 0]).is_some());
        assert!(answer("fd00::1", "ff02::2", ICMP_V6, &[133, 0]).is_none());
        assert!(answer("::", "fd00::2", UDP, &[1, 0]).is_none());
        let mut part = ip("10.0.0.1", "10.0.0.2", UDP, &[0; 8]);
        part[7] = 1;
        let part = Packet::parse(&part).unwrap();
        assert!(unreachable(&part, Unreachable::Host, "10.0.0.3".parse().unwrap()).is_none());
    }

    #[test]
    fn pings_are_answered() {
        let ask = Echo { id: 5, number: 6, data: b"hello" };
        let packet = ip("10.0.0.1", "192.168.1.9", ICMP, &ask.question());
        let packet = Packet::parse(&packet).unwrap();
        assert_eq!(Echo::of(&packet), Some(ask));
        let answer = ask.answer_from(packet.destination(), packet.source()).unwrap();
        let p = Packet::parse(&answer).unwrap();
        assert_eq!((p.source(), p.destination()), (packet.destination(), packet.source()));
        assert_eq!(checksum::finish(checksum::sum(&[&answer[..20]])), 0);
        assert_eq!(checksum::finish(checksum::sum(&[&answer[20..]])), 0);
        // This is no question.
        assert_eq!(Echo::of(&p), None);
        // Systems differ in what sockets receive.
        assert_eq!(Echo::answer(&answer), Some(ask));
        assert_eq!(Echo::answer(&answer[20..]), Some(ask));
        for bad in [&answer[..27], &answer[20..27], &[], &[0x4f; 8], packet.bytes()] {
            assert_eq!(Echo::answer(bad), None);
        }
        assert!(ask.answer_from(packet.source(), "fd00::1".parse().unwrap()).is_none());
    }
}

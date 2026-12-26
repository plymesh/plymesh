//! Answers questions about names, which programs on this computer send into a virtual interface.
//! See RFC 1035.

use std::net::{IpAddr, SocketAddr};

use crate::packet::Packet;
use crate::{UDP, checksum};

const PORT: u16 = 53;
/// In seconds. Addresses of members rarely change, but members come and go.
const LIFETIME: u32 = 30;
/// Longer names do not exist.
const MAX_NAME: usize = 253;

const A: u16 = 1;
const SOA: u16 = 6;
const AAAA: u16 = 28;
const OPT: u16 = 41;
const ANY: u16 = 255;
const INTERNET: u16 = 1;

const FORMAT_ERROR: u8 = 1;
const NO_SUCH_NAME: u8 = 3;
const NOT_IMPLEMENTED: u8 = 4;
const REFUSED: u8 = 5;

/// What is known about a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Name {
    /// Nothing if there are only longer names with this end.
    Is(Vec<IpAddr>),
    /// Within what this knows about, but it does not exist.
    Unknown,
    /// Somebody else knows about it.
    Foreign,
}

/// A question, and what comes back.
struct Question<'a> {
    id: [u8; 2],
    /// It wants to be told that recursion was asked for.
    is_recursive: bool,
    /// As in the message, with name, type and class.
    bytes: &'a [u8],
    /// In lower case and without a dot at the end.
    name: String,
    kind: u16,
    class: u16,
    /// Understands more than the first version of the protocol.
    is_extended: bool,
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// The header, which all answers have.
fn header(id: [u8; 2], is_recursive: bool, code: u8, counts: [u16; 4]) -> Vec<u8> {
    // An answer from who is responsible for the name, who also looks for others.
    let mut out = vec![id[0], id[1], 0x84 | u8::from(is_recursive), 0x80 | code];
    out.extend(counts.iter().flat_map(|n| n.to_be_bytes()));
    out
}

impl<'a> Question<'a> {
    /// If there is something to answer, but no proper question, returns that.
    fn read(message: &'a [u8]) -> Result<Self, Option<Vec<u8>>> {
        let start: &[u8; 12] = message.first_chunk().ok_or(None)?;
        let id = [start[0], start[1]];
        if start[2] & 0x80 != 0 {
            // It is an answer itself.
            return Err(None);
        }
        let is_recursive = start[2] & 1 != 0;
        let fail = |code| Some(header(id, is_recursive, code, [0; 4]));
        if start[2] & 0x78 != 0 {
            return Err(fail(NOT_IMPLEMENTED));
        }
        Self::parse(message, id, is_recursive).ok_or_else(|| fail(FORMAT_ERROR))
    }

    fn parse(message: &'a [u8], id: [u8; 2], is_recursive: bool) -> Option<Self> {
        if word(message, 4) != Some(1) {
            return None;
        }
        let (mut at, mut name) = (12, String::new());
        loop {
            let len = usize::from(*message.get(at)?);
            at += 1;
            if len == 0 {
                break;
            }
            // The other kinds are references, which make no sense here.
            let label = message.get(at..at + len).filter(|_| len < 64)?;
            at += len;
            if !name.is_empty() {
                name.push('.');
            }
            // Others cannot be equal to a name that exists.
            name.extend(label.iter().map(|b| match b.to_ascii_lowercase() {
                c @ (b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_') => char::from(c),
                _ => '?',
            }));
            if name.len() > MAX_NAME {
                return None;
            }
        }
        let (kind, class) = (word(message, at)?, word(message, at + 2)?);
        let rest = &message[at + 4..];
        let is_extended = rest.first() == Some(&0) && word(rest, 1) == Some(OPT);
        let bytes = &message[12..at + 4];
        Some(Self { id, is_recursive, bytes, name, kind, class, is_extended })
    }

    fn answer(&self, found: Name) -> Vec<u8> {
        let (code, addresses) = match found {
            Name::Is(all) => (0, all),
            Name::Unknown => (NO_SUCH_NAME, Vec::new()),
            Name::Foreign => (REFUSED, Vec::new()),
        };
        let mut records = Vec::new();
        let mut count = 0;
        for ip in addresses.iter().take(16) {
            let (kind, data) = match ip {
                IpAddr::V4(a) => (A, a.octets().to_vec()),
                IpAddr::V6(a) => (AAAA, a.octets().to_vec()),
            };
            if self.class == INTERNET && (self.kind == kind || self.kind == ANY) {
                // The name is the one of the question.
                push(&mut records, &[0xc0, 12], kind, INTERNET, LIFETIME, &data);
                count += 1;
            }
        }
        let is_ours = code != REFUSED;
        let has_reason = is_ours && count == 0;
        if has_reason {
            // This tells for how long it is so.
            let numbers = [1, 3600, 600, 86400, LIFETIME];
            let mut data = vec![0, 0];
            data.extend(numbers.iter().flat_map(|n: &u32| n.to_be_bytes()));
            push(&mut records, &self.end(), SOA, INTERNET, LIFETIME, &data);
        }
        if self.is_extended {
            push(&mut records, &[0], OPT, 1232, 0, &[]);
        }
        let counts = [1, count, has_reason.into(), self.is_extended.into()];
        let mut out = header(self.id, self.is_recursive, code, counts);
        if !is_ours {
            // Not responsible.
            out[2] &= !4;
        }
        out.extend_from_slice(self.bytes);
        out.extend(records);
        out
    }

    /// A reference to the last two parts of the name, which is what this is responsible for.
    fn end(&self) -> Vec<u8> {
        let mut starts = Vec::new();
        let mut at = 0;
        while let Some(n @ 1..) = self.bytes.get(at) {
            starts.push(at);
            at += 1 + usize::from(*n);
        }
        let start = 12 + starts.len().checked_sub(2).map_or(0, |i| starts[i]);
        // The header and a name are shorter than the 16383 that would fit.
        (0xc000 | start as u16).to_be_bytes().to_vec()
    }
}

fn push(out: &mut Vec<u8>, name: &[u8], kind: u16, class: u16, lifetime: u32, data: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&lifetime.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// If this is a question for a server of names, returns the packet with the answer. `find` gets
/// the name in lower case.
pub fn answer(packet: &Packet<'_>, find: impl FnOnce(&str) -> Name) -> Option<Vec<u8>> {
    if packet.protocol() != UDP || packet.is_part() {
        return None;
    }
    let udp = packet.content()?;
    let message = udp.get(8..word(udp, 4)?.into())?;
    let from = SocketAddr::new(packet.source(), word(udp, 0)?);
    let to = SocketAddr::new(packet.destination(), word(udp, 2)?);
    if to.port() != PORT || from.port() == 0 {
        return None;
    }
    let message = match Question::read(message) {
        Ok(question) => question.answer(find(&question.name)),
        Err(answer) => answer?,
    };
    datagram(to, from, &message)
}

/// Nothing if the addresses are of different kinds.
fn datagram(from: SocketAddr, to: SocketAddr, content: &[u8]) -> Option<Vec<u8>> {
    let len = 8 + content.len();
    let size = (len as u16).to_be_bytes();
    let mut udp = [from.port().to_be_bytes(), to.port().to_be_bytes(), size, [0; 2]].concat();
    udp.extend_from_slice(content);
    let sum = checksum::pseudo(from.ip(), to.ip(), UDP, len) + checksum::sum(&[&udp]);
    // Zero would mean that there is none.
    let sum = Some(checksum::finish(sum)).filter(|s| *s != 0).unwrap_or(0xffff);
    udp[6..8].copy_from_slice(&sum.to_be_bytes());
    let mut out = match (from.ip(), to.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let size = (20 + len as u16).to_be_bytes();
            let mut out = vec![0x45, 0, size[0], size[1], 0, 0, 0, 0, 64, UDP, 0, 0];
            out.extend(from.octets().iter().chain(&to.octets()));
            let sum = checksum::finish(checksum::sum(&[&out]));
            out[10..12].copy_from_slice(&sum.to_be_bytes());
            out
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let mut out = vec![0x60, 0, 0, 0, size[0], size[1], UDP, 64];
            out.extend(from.octets().iter().chain(&to.octets()));
            out
        }
        _ => return None,
    };
    out.extend(udp);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::ip;

    /// A message that asks for something.
    fn ask(name: &str, kind: u16, is_extended: bool) -> Vec<u8> {
        let mut out = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(is_extended)];
        for label in name.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend([kind.to_be_bytes(), INTERNET.to_be_bytes()].concat());
        if is_extended {
            push(&mut out, &[0], OPT, 4096, 0, &[]);
        }
        out
    }

    fn to_server(message: &[u8]) -> Vec<u8> {
        let from = "10.0.0.5:4000".parse().unwrap();
        datagram(from, "10.0.0.1:53".parse().unwrap(), message).unwrap()
    }

    fn find(name: &str) -> Name {
        match name {
            "nas.home.internal" => {
                Name::Is(vec!["10.0.0.7".parse().unwrap(), "fd00::7".parse().unwrap()])
            }
            "home.internal" => Name::Is(Vec::new()),
            n if n.ends_with(".home.internal") => Name::Unknown,
            _ => Name::Foreign,
        }
    }

    /// The message that comes back.
    fn reply(message: &[u8]) -> Option<Vec<u8>> {
        let packet = to_server(message);
        let answer = answer(&Packet::parse(&packet).unwrap(), find)?;
        let p = Packet::parse(&answer).unwrap();
        assert_eq!((p.source(), p.destination()), {
            ("10.0.0.1".parse().unwrap(), "10.0.0.5".parse().unwrap())
        });
        let udp = p.content().unwrap();
        assert_eq!((word(udp, 0), word(udp, 2)), (Some(53), Some(4000)));
        let sum = checksum::pseudo(p.source(), p.destination(), UDP, udp.len());
        assert_eq!(checksum::finish(sum + checksum::sum(&[udp])), 0);
        assert_eq!(checksum::finish(checksum::sum(&[&answer[..20]])), 0);
        Some(udp[8..].to_vec())
    }

    #[test]
    fn members_have_addresses() {
        for (kind, data) in [
            (A, vec![10, 0, 0, 7]),
            (AAAA, {
                let mut ip = vec![0xfd];
                ip.resize(15, 0);
                ip.push(7);
                ip
            }),
        ] {
            // The question comes back as it was.
            let question = ask("NAS.home.Internal", kind, false);
            let mut expected = question.clone();
            (expected[2], expected[3], expected[7]) = (0x85, 0x80, 1);
            push(&mut expected, &[0xc0, 12], kind, INTERNET, LIFETIME, &data);
            assert_eq!(reply(&question).unwrap(), expected);
        }
        let all = reply(&ask("nas.home.internal", ANY, false)).unwrap();
        assert_eq!(all[7], 2);
    }

    #[test]
    fn everything_else_is_clear() {
        let codes = |name: &str, kind| {
            let r = reply(&ask(name, kind, false)).unwrap();
            // Response code, answers, and reasons.
            (r[3] & 15, r[7], r[9])
        };
        assert_eq!(codes("nas.home.internal", 16), (0, 0, 1));
        assert_eq!(codes("home.internal", A), (0, 0, 1));
        assert_eq!(codes("nobody.home.internal", A), (NO_SUCH_NAME, 0, 1));
        assert_eq!(codes("example.com", A), (REFUSED, 0, 0));
        assert_eq!(codes("", A), (REFUSED, 0, 0));
        // Dots within a label do not make another name.
        let mut message = ask("nasxhome.internal", A, false);
        message[16] = b'.';
        assert_eq!(reply(&message).unwrap()[3] & 15, REFUSED);
        // The reason is about the network.
        let r = reply(&ask("nobody.home.internal", A, false)).unwrap();
        let question = ask("nobody.home.internal", A, false).len();
        assert_eq!(r[question..][..4], [0xc0, 12 + 7, 0, SOA as u8]);
    }

    #[test]
    fn extensions_are_answered() {
        let r = reply(&ask("nas.home.internal", A, true)).unwrap();
        assert_eq!(r[10..12], [0, 1]);
        assert_eq!(r[r.len() - 11..], [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        assert_eq!(reply(&ask("nas.home.internal", A, false)).unwrap()[10..12], [0, 0]);
    }

    #[test]
    fn nonsense_is_no_question() {
        let good = ask("nas.home.internal", A, false);
        let code = |message: &[u8]| reply(message).map(|r| r[3] & 15);
        for n in 0..12 {
            assert_eq!(code(&good[..n]), None);
        }
        for n in 12..good.len() {
            assert_eq!(code(&good[..n]), Some(FORMAT_ERROR), "{n}");
        }
        let with = |at: usize, value: u8| {
            let mut m = good.clone();
            m[at] = value;
            code(&m)
        };
        // An answer, a change, no question, two of them, and a reference.
        assert_eq!(with(2, 0x81), None);
        assert_eq!(with(2, 0x28), Some(NOT_IMPLEMENTED));
        assert_eq!((with(5, 0), with(5, 2)), (Some(FORMAT_ERROR), Some(FORMAT_ERROR)));
        assert_eq!(with(12, 0xc0), Some(FORMAT_ERROR));
        let long = ask(&["a".repeat(60).as_str(); 5].join("."), A, false);
        assert_eq!(code(&long), Some(FORMAT_ERROR));

        // To another port, with a wrong size, and with another protocol.
        let is_silent = |p: &[u8]| answer(&Packet::parse(p).unwrap(), find).is_none();
        let packet = to_server(&good);
        assert!(!is_silent(&packet));
        for (at, value) in [(23, 54), (25, 7), (25, 255), (9, 6)] {
            let mut p = packet.clone();
            p[at] = value;
            assert!(is_silent(&p), "{at}");
        }
        assert!(is_silent(&ip("10.0.0.5", "10.0.0.1", UDP, &[0, 9, 0])));
    }

    #[test]
    fn ipv6_works_too() {
        let from = "[fd00::5]:4000".parse().unwrap();
        let to = "[fd00::1]:53".parse().unwrap();
        let p = datagram(from, to, &ask("nas.home.internal", A, false)).unwrap();
        let answer = answer(&Packet::parse(&p).unwrap(), find).unwrap();
        let p = Packet::parse(&answer).unwrap();
        let udp = p.content().unwrap();
        let sum = checksum::pseudo(p.source(), p.destination(), UDP, udp.len());
        assert_eq!(checksum::finish(sum + checksum::sum(&[udp])), 0);
        assert!(datagram(from, "10.0.0.1:53".parse().unwrap(), &[]).is_none());
    }
}

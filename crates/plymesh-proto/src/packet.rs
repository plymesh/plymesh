//! Outer packet formats. The first byte holds the version in its high four bits
//! and the packet kind in its low four.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;

use crate::Error;
use crate::identity::NodeId;
use crate::wire::{Reader, Writer};

/// Largest packet this protocol sends, chosen to fit an IPv6 link with the
/// minimum MTU.
pub const MAX_PACKET: usize = 1200;
/// Largest datagram or frame, which is only used between relays. Still fits in an IPv6 link
/// with the minimum MTU.
pub const MAX_DATAGRAM: usize = 1232;
const VERSION: u8 = 0;

pub(crate) const COOKIE_LEN: usize = 20;
/// Largest handshake fragment.
pub(crate) const MAX_FRAGMENT: usize = MAX_PACKET - (1 + 8 + 8 + 4 + 1 + COOKIE_LEN + 1);
const NO_FRAGMENT: u8 = 255;

/// Kind, session, generation, step, path and number.
pub(crate) const DATA_HEADER: usize = 1 + 8 + 1 + 1 + 4 + 8;
pub(crate) const TAG: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    FromInitiator = 1,
    FromResponder = 2,
    Cookie = 3,
    Data = 4,
    Reset = 5,
    Relayed = 6,
    Forwarded = 7,
}

impl Kind {
    pub fn of(packet: &[u8]) -> Result<Self, Error> {
        match packet.first() {
            Some(b) if b >> 4 != VERSION => Err(Error::Decode("unsupported version")),
            Some(1) => Ok(Kind::FromInitiator),
            Some(2) => Ok(Kind::FromResponder),
            Some(3) => Ok(Kind::Cookie),
            Some(4) => Ok(Kind::Data),
            Some(5) => Ok(Kind::Reset),
            Some(6) => Ok(Kind::Relayed),
            Some(7) => Ok(Kind::Forwarded),
            _ => Err(Error::Decode("unknown packet kind")),
        }
    }

    fn byte(self) -> u8 {
        VERSION << 4 | self as u8
    }
}

/// A handshake packet: an optional fragment plus an acknowledgement.
///
/// Fragments are numbered instead of having byte offsets, so overlapping or
/// out-of-range fragments cannot be expressed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HandshakePacket<'a> {
    pub kind: Kind,
    /// Chosen at random by the initiator.
    pub attempt: u64,
    /// Chosen at random by the responder and echoed by the initiator, which
    /// proves that the initiator receives packets at its claimed address.
    pub token: u64,
    /// Bit `n` is set once fragment `n` arrived.
    pub ack: u32,
    pub cookie: &'a [u8],
    pub fragment: Option<(usize, &'a [u8])>,
}

impl<'a> HandshakePacket<'a> {
    pub fn decode(buf: &'a [u8]) -> Result<Self, Error> {
        if buf.len() > MAX_PACKET {
            return Err(Error::TooLarge);
        }
        let kind = Kind::of(buf)?;
        if !matches!(kind, Kind::FromInitiator | Kind::FromResponder | Kind::Cookie) {
            return Err(Error::Decode("not a handshake packet"));
        }
        let mut r = Reader::new(&buf[1..]);
        let (attempt, token, ack) = (r.u64()?, r.u64()?, r.u32()?);
        let cookie = match r.u8()? {
            0 => &[][..],
            n if usize::from(n) == COOKIE_LEN => r.fixed(COOKIE_LEN)?,
            _ => return Err(Error::Decode("bad cookie length")),
        };
        let number = r.u8()?;
        let data = r.rest();
        let fragment = match (number, data.len()) {
            (NO_FRAGMENT, 0) => None,
            (NO_FRAGMENT, _) => return Err(Error::Decode("data without fragment number")),
            (_, 1..=MAX_FRAGMENT) => Some((usize::from(number), data)),
            _ => return Err(Error::Decode("bad fragment length")),
        };
        Ok(Self { kind, attempt, token, ack, cookie, fragment })
    }

    pub fn encode(&self) -> Vec<u8> {
        let (number, data) = match self.fragment {
            Some((n, data)) => (n as u8, data),
            None => (NO_FRAGMENT, &[][..]),
        };
        Writer::new()
            .u8(self.kind.byte())
            .u64(self.attempt)
            .u64(self.token)
            .u32(self.ack)
            .u8(self.cookie.len() as u8)
            .fixed(self.cookie)
            .u8(number)
            .fixed(data)
            .finish()
    }
}

/// Header of an encrypted packet. All of it is authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DataHeader {
    /// Session ID chosen by the receiver of this packet.
    pub session: u64,
    /// Low bits of the key generation and of the step within it.
    pub generation: u8,
    pub step: u8,
    pub path: u32,
    pub number: u64,
}

impl DataHeader {
    pub fn decode(packet: &[u8]) -> Result<(Self, &[u8], &[u8]), Error> {
        if Kind::of(packet)? != Kind::Data {
            return Err(Error::Decode("not a data packet"));
        }
        let (head, body) =
            packet.split_at_checked(DATA_HEADER).ok_or(Error::Decode("truncated"))?;
        let mut r = Reader::new(&head[1..]);
        let header = Self {
            session: r.u64()?,
            generation: r.u8()?,
            step: r.u8()?,
            path: r.u32()?,
            number: r.u64()?,
        };
        Ok((header, head, body))
    }

    /// Returns the beginning of the packet. There will be this much after it.
    pub fn encode(&self, following: usize) -> Vec<u8> {
        Writer::from(Vec::with_capacity(DATA_HEADER + following))
            .u8(Kind::Data.byte())
            .u64(self.session)
            .u8(self.generation)
            .u8(self.step)
            .u32(self.path)
            .u64(self.number)
            .finish()
    }
}

/// Tells a peer that a session is unknown here. Bound to the packet it answers, so
/// that the peer can tell when it was caused. Shorter than any data packet, so that
/// two confused nodes cannot keep answering each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reset {
    /// Copied from the header of the packet this answers.
    pub session: u64,
    pub path: u32,
    pub number: u64,
    tag: [u8; 16],
}

impl Reset {
    /// `token` is known only to the two ends of the session.
    pub fn new(cause: &DataHeader, token: &[u8; 16]) -> Self {
        let (session, path, number) = (cause.session, cause.path, cause.number);
        Self { session, path, number, tag: reset_tag(token, path, number) }
    }

    pub fn verify(&self, token: &[u8; 16]) -> bool {
        verify_slices_are_equal(&reset_tag(token, self.path, self.number), &self.tag).is_ok()
    }

    pub fn encode(&self) -> Vec<u8> {
        Writer::new()
            .u8(Kind::Reset.byte())
            .u64(self.session)
            .u32(self.path)
            .u64(self.number)
            .fixed(&self.tag)
            .finish()
    }

    pub fn decode(packet: &[u8]) -> Result<Self, Error> {
        if Kind::of(packet)? != Kind::Reset {
            return Err(Error::Decode("not a reset packet"));
        }
        let mut r = Reader::new(&packet[1..]);
        let out = Self { session: r.u64()?, path: r.u32()?, number: r.u64()?, tag: r.array()? };
        r.finish()?;
        Ok(out)
    }
}

fn reset_tag(token: &[u8; 16], path: u32, number: u64) -> [u8; 16] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token);
    let tag = hmac::sign(&key, &Writer::new().u32(path).u64(number).finish());
    tag.as_ref()[..16].try_into().expect("tag is 32 bytes")
}

/// Where a relay delivers packets for one node within one network. Assigned by the
/// relay. Begins with the [`RelayTag`] of that relay, and the rest is only meaningful to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelayAddress(pub u64);

impl RelayAddress {
    pub fn new(relay: RelayTag, rest: [u8; 5]) -> Self {
        let ([a, b, c], [d, e, f, g, h]) = (relay.0, rest);
        Self(u64::from_be_bytes([a, b, c, d, e, f, g, h]))
    }

    /// The relay that has assigned it, unless that is an old version.
    pub fn relay(&self) -> RelayTag {
        let [a, b, c, ..] = self.0.to_be_bytes();
        RelayTag([a, b, c])
    }
}

/// The start of a relay's ID, which is enough to tell apart relays that know each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelayTag(pub [u8; 3]);

impl From<&NodeId> for RelayTag {
    fn from(relay: &NodeId) -> Self {
        let [a, b, c, ..] = *relay.as_bytes();
        Self([a, b, c])
    }
}

/// Tells relays to which nodes a packet may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupTag(pub u64);

/// A packet on its way through a relay, which passes it on unchanged.
///
/// The header is not encrypted. The relay checks that `source` belongs to the
/// sender, but the packet inside proves by itself who sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relayed<'a> {
    pub destination: RelayAddress,
    pub source: RelayAddress,
    pub packet: &'a [u8],
}

impl<'a> Relayed<'a> {
    /// Bytes that are added to the packet.
    pub const OVERHEAD: usize = 1 + 8 + 8;

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.packet.is_empty() || self.packet.len() > MAX_PACKET {
            return Err(Error::TooLarge);
        }
        Ok(Writer::new()
            .u8(Kind::Relayed.byte())
            .u64(self.destination.0)
            .u64(self.source.0)
            .fixed(self.packet)
            .finish())
    }

    pub fn decode(datagram: &'a [u8]) -> Result<Self, Error> {
        if Kind::of(datagram)? != Kind::Relayed {
            return Err(Error::Decode("not a relayed packet"));
        }
        let mut r = Reader::new(&datagram[1..]);
        let (destination, source) = (RelayAddress(r.u64()?), RelayAddress(r.u64()?));
        match r.rest() {
            packet if (1..=MAX_PACKET).contains(&packet.len()) => {
                Ok(Self { destination, source, packet })
            }
            _ => Err(Error::Decode("bad relayed length")),
        }
    }
}

/// A [`Relayed`] packet on its way from one relay to another.
///
/// Like that, it has no protection of its own. The receiver checks that it comes from the
/// network address of a relay that may send packets of this group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarded<'a> {
    /// Relays between the receiver and the one that has assigned the destination.
    pub route: Vec<RelayTag>,
    /// To which both nodes belong.
    pub group: GroupTag,
    pub inner: Relayed<'a>,
}

impl<'a> Forwarded<'a> {
    /// As many as fit into the largest datagram.
    pub const MAX_ROUTE: usize = 2;

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let packet = self.inner.packet;
        if self.route.len() > Self::MAX_ROUTE || packet.is_empty() || packet.len() > MAX_PACKET {
            return Err(Error::TooLarge);
        }
        let w = Writer::new().u8(Kind::Forwarded.byte()).u8(self.route.len() as u8);
        let w = self.route.iter().fold(w, |w, r| w.fixed(&r.0)).u64(self.group.0);
        let w = w.u64(self.inner.destination.0).u64(self.inner.source.0);
        Ok(w.fixed(packet).finish())
    }

    pub fn decode(datagram: &'a [u8]) -> Result<Self, Error> {
        if Kind::of(datagram)? != Kind::Forwarded {
            return Err(Error::Decode("not a forwarded packet"));
        }
        let mut r = Reader::new(&datagram[1..]);
        let count = usize::from(r.u8()?);
        if count > Self::MAX_ROUTE {
            return Err(Error::Decode("route too long"));
        }
        let route = (0..count).map(|_| r.array().map(RelayTag)).collect::<Result<_, _>>()?;
        let group = GroupTag(r.u64()?);
        let (destination, source) = (RelayAddress(r.u64()?), RelayAddress(r.u64()?));
        let packet = r.rest();
        if !(1..=MAX_PACKET).contains(&packet.len()) {
            return Err(Error::Decode("bad forwarded length"));
        }
        Ok(Self { route, group, inner: Relayed { destination, source, packet } })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_packets_survive_and_fit() {
        let (destination, source) = (RelayAddress(0x0102030405060708), RelayAddress(9));
        let packet = [7; MAX_PACKET];
        for len in [1, MAX_PACKET] {
            let inner = Relayed { destination, source, packet: &packet[..len] };
            for count in 0..=Forwarded::MAX_ROUTE {
                let route = vec![RelayTag([1, 2, 3]); count];
                let f = Forwarded { route, group: GroupTag(4), inner };
                let bytes = f.encode().unwrap();
                assert_eq!(bytes.len(), 26 + 3 * count + len);
                assert!(bytes.len() <= MAX_DATAGRAM);
                assert_eq!(Forwarded::decode(&bytes), Ok(f));
                assert!(Forwarded::decode(&bytes[..26 + 3 * count]).is_err());
                assert!(Relayed::decode(&bytes).is_err());
            }
        }
        let inner = Relayed { destination, source, packet: &packet };
        let route = vec![RelayTag([0; 3]); 3];
        assert!(Forwarded { route, group: GroupTag(0), inner }.encode().is_err());
        assert!(Forwarded::decode(&[7, 3, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn addresses_tell_who_has_assigned_them() {
        let relay = NodeId::from_bytes([0xab; 32]);
        let a = RelayAddress::new((&relay).into(), [1, 2, 3, 4, 5]);
        assert_eq!((a, a.relay()), (RelayAddress(0xababab0102030405), RelayTag([0xab; 3])));
    }
}

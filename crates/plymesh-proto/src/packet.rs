//! Outer packet formats. The first byte holds the version in its high four bits
//! and the packet kind in its low four.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;

use crate::Error;
use crate::wire::{Reader, Writer};

/// Largest packet this protocol sends, chosen to fit an IPv6 link with the
/// minimum MTU.
pub const MAX_PACKET: usize = 1200;
/// Largest datagram or frame: a packet with the header for a relay. Still fits in
/// an IPv6 link with the minimum MTU, which leaves 1232 bytes.
pub const MAX_DATAGRAM: usize = MAX_PACKET + RELAYED_HEADER;
const VERSION: u8 = 0;

pub(crate) const COOKIE_LEN: usize = 20;
/// Largest handshake fragment.
pub(crate) const MAX_FRAGMENT: usize = MAX_PACKET - (1 + 8 + 8 + 4 + 1 + COOKIE_LEN + 1);
const NO_FRAGMENT: u8 = 255;

/// Kind, session, generation, step, path and number.
pub(crate) const DATA_HEADER: usize = 1 + 8 + 1 + 1 + 4 + 8;
pub(crate) const TAG: usize = 16;
/// Kind, destination and source.
const RELAYED_HEADER: usize = 1 + 8 + 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    FromInitiator = 1,
    FromResponder = 2,
    Cookie = 3,
    Data = 4,
    Reset = 5,
    Relayed = 6,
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

    pub fn encode(&self) -> Vec<u8> {
        Writer::new()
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
/// relay, and only meaningful to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelayAddress(pub u64);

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

//! Messages exchanged inside established sessions: between a node and its relay,
//! and between two nodes about their addresses.
//!
//! Each message fits in one packet. Packets can get lost, so whoever expects an
//! answer repeats the request with the same number, and repeating one has no further
//! effect.
//!
//! Unknown messages, address types and reasons decode without an error, so that new
//! ones can be added.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::identity::NodeId;
use crate::session::MAX_PAYLOAD;
use crate::wire::{Reader, Writer};
use crate::{Error, MAX_PACKET, RelayAddress};

/// Application protocol of sessions between nodes and relays.
pub const RELAY_PROTOCOL: &[u8] = b"plymesh-relay/0";
/// Longest access token.
pub const MAX_TOKEN: usize = 256;
/// Longest [`Document::Credential`].
pub const MAX_CREDENTIAL: usize = 8192;
/// Most candidates in one message.
pub const MAX_CANDIDATES: usize = 32;
/// Data in every part of an upload except the last.
pub const PART_SIZE: usize = MAX_PAYLOAD - 8;
/// Most parts of an upload, enough for the longest revocation list.
pub const MAX_PARTS: usize = 48;

/// What nodes and relays tell each other in the [`params`](crate::params) of the handshake.
/// Each byte is something that the sender supports. Unknown ones are ignored.
pub mod feature {
    use crate::params;

    const KEY: u16 = 1;

    /// For [`Config::with_params`](crate::handshake::Config::with_params).
    pub fn encode(features: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        params::put(&mut out, KEY, features);
        out
    }

    /// Whether the sender of the parameters supports something.
    pub fn is_in(params: &[u8], feature: u8) -> bool {
        params::get(params, KEY).is_some_and(|all| all.contains(&feature))
    }

    /// A node understands [`Limit`](super::Limit)s.
    pub const LIMITS: u8 = 1;
    /// Nodes can [`Attach`](super::ToRelay::Attach) further ways to a relay.
    pub const WAYS: u8 = 2;
    /// The relay can ask a service about a [`Credential`](super::Document::Credential).
    pub const CREDENTIALS: u8 = 3;
}

/// Most ways to a relay in addition to the usual one.
pub const MAX_WAYS: u8 = 3;

/// Codes with which a relay closes a session.
pub mod close {
    pub const SHUTTING_DOWN: u16 = 1;
    pub const BUSY: u16 = 2;
    /// Nothing was heard from the node, or it did not register in time.
    pub const IDLE: u16 = 3;
    /// The same node registered with another session.
    pub const REPLACED: u16 = 4;
}

/// From a node to its relay. Answers carry the same `request` number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToRelay {
    /// Asks for permission to use the relay without a permit.
    Register { request: u32, access: Access },
    /// Asks where to send packets for another node, on behalf of the sender's own
    /// address `from`. Only finds nodes of the same group.
    Lookup { request: u32, from: RelayAddress, node: NodeId },
    /// Part of a document too long for one packet. See [`split`] and [`Assembler`].
    Upload { request: u32, document: Document, index: u8, count: u8, data: Vec<u8> },
    /// Asks for a [`FromRelay::Pong`]. Nodes send this regularly to stay connected.
    ///
    /// The padding is only there to fill the packet, see [`padding_for`].
    Ping { nonce: u64, padding: usize },
    /// Answers a [`FromRelay::Ping`].
    Pong { nonce: u64 },
    /// Asks for another address that leads to where this message comes from, which must be
    /// UDP. `address` is one that the node has registered. Sent regularly, or the way ends.
    ///
    /// The token is the one from the last [`FromRelay::Challenge`] for this way.
    Attach { way: u8, address: RelayAddress, token: u64 },
    /// The node does not use this way any more.
    Detach { way: u8 },
    /// Whether nodes may register as [`Access::Guest`] of this one in the group of `address`.
    /// Those that already have can no longer reach it once this is off.
    Host { request: u32, address: RelayAddress, on: bool },
    /// The node gives up a registration.
    Leave { address: RelayAddress },
}

/// What an upload contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Document {
    /// The sender's [`Permit`](crate::issuer::Permit), which registers it in the group of that
    /// issuer.
    Permit = 1,
    RevocationList = 2,
    /// A secret that the service of the operator understands, such as a login token. It asks
    /// for permission like [`ToRelay::Register`]. Only for relays with
    /// [`feature::CREDENTIALS`].
    Credential = 3,
}

/// Why a node believes it may use a relay.
#[derive(Clone, PartialEq, Eq)]
pub enum Access {
    /// The relay knows this node's [`NodeId`].
    Listed,
    /// A secret issued by the operator of the relay.
    Token(Vec<u8>),
    /// Only to reach this node, which must have asked for guests with [`ToRelay::Host`]. The
    /// relay lets the guest reach nobody else.
    Guest(NodeId),
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Access::Listed => f.write_str("Listed"),
            Access::Token(_) => f.write_str("Token(..)"),
            Access::Guest(host) => write!(f, "Guest({host})"),
        }
    }
}

/// From a relay to a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromRelay {
    /// The node can be reached at `address`. `observed` is where its packets come
    /// from, as seen by the relay. `revocations` is the sequence number of the newest
    /// revocation list the relay has for this group, or zero. The limit is only for nodes
    /// with [`feature::LIMITS`].
    Registered {
        request: u32,
        address: RelayAddress,
        observed: Candidate,
        revocations: u64,
        limit: Option<Limit>,
    },
    /// Answers a lookup, with `None` if the node is not connected.
    Found {
        request: u32,
        address: Option<RelayAddress>,
    },
    Refused {
        request: u32,
        reason: Refusal,
    },
    /// An uploaded revocation list is in effect, or a newer one already was, or guests are let in
    /// or kept out as the node wants.
    Accepted {
        request: u32,
    },
    /// The node can no longer use `address`. Sent only once.
    Removed {
        address: RelayAddress,
        reason: Refusal,
    },
    /// Checks that the node receives packets at a new address. The packet is as large as
    /// the one that came from there.
    Ping {
        nonce: u64,
        padding: usize,
    },
    /// Answers a [`ToRelay::Ping`].
    Pong {
        nonce: u64,
        observed: Candidate,
    },
    /// The node has to prove that it receives packets on this way, where this is sent.
    Challenge {
        way: u8,
        token: u64,
    },
    /// Packets for `extra` now arrive on this way, where this is sent, too. Otherwise, it is
    /// like `address`.
    Attached {
        way: u8,
        address: RelayAddress,
        extra: RelayAddress,
    },
}

/// How much a node may send through a relay. The relay drops the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// Bytes per second of complete datagrams, or zero for no limit.
    pub rate: u64,
    /// This is for all addresses of the node together whose limit is shared.
    pub is_shared: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The node may not use this relay.
    NotAllowed,
    /// The relay is at its limit; trying again later may work.
    Busy,
    /// Not registered, or not any more.
    NotRegistered,
    /// The permit has expired or is not valid yet. The clock may be wrong.
    NotValidNow,
    Revoked,
    /// The credential has expired. The node needs a new one.
    CredentialExpired,
    Other(u8),
}

/// Continues a sentence about the relay.
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAllowed => "it does not accept the token or permit",
            Self::Busy => "it is full",
            Self::NotRegistered => "the node is not registered there",
            Self::NotValidNow => "the permit is not valid now, or the time of a computer is wrong",
            Self::Revoked => "this node has been removed from the network",
            Self::CredentialExpired => "the credential has expired",
            Self::Other(n) => return write!(f, "it does not let this node in, for reason {n}"),
        })
    }
}

/// How to reach a [`Candidate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Transport {
    Udp = 1,
    /// The node accepts connections there.
    Tcp = 2,
    /// The node connects from there, and lets this side in if it connects at the same time.
    /// Such addresses are only valid for a few seconds.
    TcpPunch = 3,
}

/// An address at which a node might be reachable directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Candidate {
    pub transport: Transport,
    pub addr: SocketAddr,
}

/// All candidates of a node. Replaces those with a lower `revision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidates {
    pub revision: u32,
    pub list: Vec<Candidate>,
}

mod to_relay {
    pub const REGISTER: u8 = 1;
    pub const LOOKUP: u8 = 2;
    pub const UPLOAD: u8 = 3;
    pub const PING: u8 = 4;
    pub const PONG: u8 = 5;
    pub const ATTACH: u8 = 6;
    pub const DETACH: u8 = 7;
    pub const HOST: u8 = 8;
    pub const LEAVE: u8 = 9;
}

mod from_relay {
    pub const REGISTERED: u8 = 1;
    pub const FOUND: u8 = 2;
    pub const REFUSED: u8 = 3;
    pub const ACCEPTED: u8 = 4;
    pub const REMOVED: u8 = 5;
    pub const PING: u8 = 6;
    pub const PONG: u8 = 7;
    pub const REGISTERED_WITH_LIMIT: u8 = 8;
    pub const CHALLENGE: u8 = 9;
    pub const ATTACHED: u8 = 10;
}

const CANDIDATES: u8 = 1;

/// Padding with which a ping fills a packet of the given size, as far as possible.
pub fn padding_for(packet: usize) -> usize {
    const EMPTY: usize = MAX_PACKET - MAX_PAYLOAD + 1 + 8;
    packet.min(MAX_PACKET).saturating_sub(EMPTY)
}

pub(crate) fn read_padding(r: &mut Reader<'_>) -> Result<usize, Error> {
    let padding = r.rest();
    match padding.iter().all(|b| *b == 0) {
        true => Ok(padding.len()),
        false => Err(Error::Decode("trailing bytes")),
    }
}

impl ToRelay {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        use to_relay::*;
        let w = Writer::new();
        Ok(match self {
            ToRelay::Register { request, access } => {
                let w = w.u8(REGISTER).u32(*request);
                match access {
                    Access::Listed => w.u8(0).var(&[]),
                    Access::Token(t) if t.len() > MAX_TOKEN => return Err(Error::TooLarge),
                    Access::Token(t) => w.u8(1).var(t),
                    Access::Guest(host) => w.u8(2).var(host.as_bytes()),
                }
            }
            ToRelay::Lookup { request, from, node } => {
                w.u8(LOOKUP).u32(*request).u64(from.0).fixed(node.as_bytes())
            }
            ToRelay::Upload { request, document, index, count, data } => {
                check_part(*index, *count, data.len(), PART_SIZE)?;
                let w = w.u8(UPLOAD).u32(*request).u8(*document as u8);
                w.u8(*index).u8(*count).fixed(data)
            }
            ToRelay::Ping { nonce, padding } => w.u8(PING).u64(*nonce).fixed(&vec![0; *padding]),
            ToRelay::Pong { nonce } => w.u8(PONG).u64(*nonce),
            ToRelay::Attach { way, address, token } => {
                w.u8(ATTACH).u8(*way).u64(address.0).u64(*token)
            }
            ToRelay::Detach { way } => w.u8(DETACH).u8(*way),
            ToRelay::Host { request, address, on } => {
                w.u8(HOST).u32(*request).u64(address.0).u8((*on).into())
            }
            ToRelay::Leave { address } => w.u8(LEAVE).u64(address.0),
        }
        .finish())
    }

    /// Returns `None` for unknown messages.
    pub fn decode(buf: &[u8]) -> Result<Option<Self>, Error> {
        use to_relay::*;
        let mut r = Reader::new(buf);
        let msg = match r.u8()? {
            REGISTER => {
                let request = r.u32()?;
                let access = match (r.u8()?, r.var(MAX_TOKEN)?) {
                    (0, []) => Access::Listed,
                    (1, token) => Access::Token(token.to_vec()),
                    (2, host) => {
                        let host = host.try_into().map_err(|_| Error::Decode("bad host"))?;
                        Access::Guest(NodeId::from_bytes(host))
                    }
                    _ => return Err(Error::Decode("bad access kind")),
                };
                ToRelay::Register { request, access }
            }
            LOOKUP => ToRelay::Lookup {
                request: r.u32()?,
                from: RelayAddress(r.u64()?),
                node: NodeId::from_bytes(r.array()?),
            },
            UPLOAD => {
                let (request, document) = (r.u32()?, r.u8()?);
                let (index, count, data) = (r.u8()?, r.u8()?, r.rest());
                check_part(index, count, data.len(), PART_SIZE)?;
                let document = match document {
                    1 => Document::Permit,
                    2 => Document::RevocationList,
                    3 => Document::Credential,
                    _ => return Ok(None),
                };
                ToRelay::Upload { request, document, index, count, data: data.to_vec() }
            }
            PING => ToRelay::Ping { nonce: r.u64()?, padding: read_padding(&mut r)? },
            PONG => ToRelay::Pong { nonce: r.u64()? },
            ATTACH => {
                ToRelay::Attach { way: r.u8()?, address: RelayAddress(r.u64()?), token: r.u64()? }
            }
            DETACH => ToRelay::Detach { way: r.u8()? },
            HOST => ToRelay::Host {
                request: r.u32()?,
                address: RelayAddress(r.u64()?),
                on: read_flag(&mut r)?,
            },
            LEAVE => ToRelay::Leave { address: RelayAddress(r.u64()?) },
            _ => return Ok(None),
        };
        r.finish()?;
        Ok(Some(msg))
    }
}

/// Every part but the last must be full, so that a document has only one division.
pub(crate) fn check_part(index: u8, count: u8, len: usize, full: usize) -> Result<(), Error> {
    let len_ok = match u16::from(index) + 1 == u16::from(count) {
        true => (1..=full).contains(&len),
        false => len == full,
    };
    if index < count && usize::from(count) <= MAX_PARTS && len_ok {
        Ok(())
    } else {
        Err(Error::Decode("bad part"))
    }
}

/// Divides a document into [`ToRelay::Upload`] messages. The sender repeats all of
/// them until it gets an answer.
pub fn split(request: u32, document: Document, data: &[u8]) -> Result<Vec<ToRelay>, Error> {
    let parts = data.chunks(PART_SIZE);
    if data.is_empty() || parts.len() > MAX_PARTS {
        return Err(Error::TooLarge);
    }
    let count = parts.len() as u8;
    let part = |(index, data): (usize, &[u8])| ToRelay::Upload {
        request,
        document,
        index: index as u8,
        count,
        data: data.to_vec(),
    };
    Ok(parts.enumerate().map(part).collect())
}

/// Puts one document together again.
#[derive(Debug)]
pub struct Assembler {
    parts: Vec<Option<Vec<u8>>>,
}

impl Assembler {
    /// `count` is the number of parts according to the first one that arrived.
    pub fn new(count: u8) -> Self {
        Self { parts: vec![None; usize::from(count).min(MAX_PARTS)] }
    }

    /// Adds a part and returns the document if it is complete.
    pub fn add(&mut self, index: u8, count: u8, data: Vec<u8>) -> Result<Option<Vec<u8>>, Error> {
        if usize::from(count) != self.parts.len() {
            return Err(Error::Decode("number of parts changed"));
        }
        let slot = self.parts.get_mut(usize::from(index)).ok_or(Error::Decode("bad part"))?;
        slot.get_or_insert(data);
        Ok(self.parts.iter().cloned().collect::<Option<Vec<_>>>().map(|p| p.concat()))
    }
}

impl FromRelay {
    pub fn encode(&self) -> Vec<u8> {
        use from_relay::*;
        let w = Writer::new();
        match self {
            FromRelay::Registered { request, address, observed, revocations, limit } => {
                let kind = if limit.is_some() { REGISTERED_WITH_LIMIT } else { REGISTERED };
                let w = w.u8(kind).u32(*request).u64(address.0).u64(*revocations);
                let w = observed.write(w);
                match limit {
                    Some(l) => w.u64(l.rate).u8(l.is_shared.into()),
                    None => w,
                }
            }
            FromRelay::Found { request, address } => {
                let w = w.u8(FOUND).u32(*request);
                match address {
                    Some(a) => w.u8(1).u64(a.0),
                    None => w.u8(0),
                }
            }
            FromRelay::Refused { request, reason } => w.u8(REFUSED).u32(*request).u8(reason.code()),
            FromRelay::Accepted { request } => w.u8(ACCEPTED).u32(*request),
            FromRelay::Removed { address, reason } => {
                w.u8(REMOVED).u64(address.0).u8(reason.code())
            }
            FromRelay::Ping { nonce, padding } => w.u8(PING).u64(*nonce).fixed(&vec![0; *padding]),
            FromRelay::Pong { nonce, observed } => observed.write(w.u8(PONG).u64(*nonce)),
            FromRelay::Challenge { way, token } => w.u8(CHALLENGE).u8(*way).u64(*token),
            FromRelay::Attached { way, address, extra } => {
                w.u8(ATTACHED).u8(*way).u64(address.0).u64(extra.0)
            }
        }
        .finish()
    }

    /// Returns `None` for unknown messages.
    pub fn decode(buf: &[u8]) -> Result<Option<Self>, Error> {
        use from_relay::*;
        let mut r = Reader::new(buf);
        let msg = match r.u8()? {
            kind @ (REGISTERED | REGISTERED_WITH_LIMIT) => FromRelay::Registered {
                request: r.u32()?,
                address: RelayAddress(r.u64()?),
                revocations: r.u64()?,
                observed: read_observed(&mut r)?,
                limit: match kind {
                    REGISTERED => None,
                    _ => Some(Limit { rate: r.u64()?, is_shared: read_flag(&mut r)? }),
                },
            },
            FOUND => {
                let request = r.u32()?;
                let is_found = read_flag(&mut r)?;
                let address = is_found.then(|| r.u64().map(RelayAddress)).transpose()?;
                FromRelay::Found { request, address }
            }
            REFUSED => {
                FromRelay::Refused { request: r.u32()?, reason: Refusal::from_code(r.u8()?) }
            }
            ACCEPTED => FromRelay::Accepted { request: r.u32()? },
            REMOVED => FromRelay::Removed {
                address: RelayAddress(r.u64()?),
                reason: Refusal::from_code(r.u8()?),
            },
            PING => FromRelay::Ping { nonce: r.u64()?, padding: read_padding(&mut r)? },
            PONG => FromRelay::Pong { nonce: r.u64()?, observed: read_observed(&mut r)? },
            CHALLENGE => FromRelay::Challenge { way: r.u8()?, token: r.u64()? },
            ATTACHED => FromRelay::Attached {
                way: r.u8()?,
                address: RelayAddress(r.u64()?),
                extra: RelayAddress(r.u64()?),
            },
            _ => return Ok(None),
        };
        r.finish()?;
        Ok(Some(msg))
    }
}

pub(crate) fn read_flag(r: &mut Reader<'_>) -> Result<bool, Error> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Decode("bad flag")),
    }
}

fn read_observed(r: &mut Reader<'_>) -> Result<Candidate, Error> {
    Candidate::read(r)?.ok_or(Error::Decode("bad address"))
}

impl Refusal {
    fn code(self) -> u8 {
        match self {
            Refusal::NotAllowed => 1,
            Refusal::Busy => 2,
            Refusal::NotRegistered => 3,
            Refusal::NotValidNow => 4,
            Refusal::Revoked => 5,
            Refusal::CredentialExpired => 6,
            Refusal::Other(code) => code,
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            1 => Refusal::NotAllowed,
            2 => Refusal::Busy,
            3 => Refusal::NotRegistered,
            4 => Refusal::NotValidNow,
            5 => Refusal::Revoked,
            6 => Refusal::CredentialExpired,
            _ => Refusal::Other(code),
        }
    }
}

impl Candidate {
    fn write(&self, w: Writer) -> Writer {
        let mut addr = match self.addr.ip() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        addr.extend_from_slice(&self.addr.port().to_be_bytes());
        w.u8(self.transport as u8).u8(addr.len() as u8).fixed(&addr)
    }

    /// Returns `None` for unknown kinds of address.
    fn read(r: &mut Reader<'_>) -> Result<Option<Self>, Error> {
        let (transport, len) = (r.u8()?, r.u8()?);
        let mut addr = Reader::new(r.fixed(len.into())?);
        let transport = match transport {
            1 => Transport::Udp,
            2 => Transport::Tcp,
            3 => Transport::TcpPunch,
            _ => return Ok(None),
        };
        let ip = match len {
            6 => IpAddr::from(addr.array::<4>()?),
            18 => IpAddr::from(addr.array::<16>()?),
            _ => return Ok(None),
        };
        Ok(Some(Self { transport, addr: SocketAddr::new(ip, addr.u16()?) }))
    }

    /// Whether the address can belong to a single node. The peer chooses what it
    /// claims, and must not make us send to whole groups of machines.
    fn is_plausible(&self) -> bool {
        let ip = self.addr.ip().to_canonical();
        let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
        self.addr.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && !broadcast
    }
}

impl Candidates {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.list.len() > MAX_CANDIDATES {
            return Err(Error::TooLarge);
        }
        let w = Writer::new().u8(CANDIDATES).u32(self.revision).u8(self.list.len() as u8);
        Ok(self.list.iter().fold(w, |w, c| c.write(w)).finish())
    }

    /// Returns `None` for unknown messages. Leaves out candidates of unknown kinds and
    /// addresses that cannot belong to a single node.
    pub fn decode(buf: &[u8]) -> Result<Option<Self>, Error> {
        let mut r = Reader::new(buf);
        if r.u8()? != CANDIDATES {
            return Ok(None);
        }
        let (revision, count) = (r.u32()?, usize::from(r.u8()?));
        if count > MAX_CANDIDATES {
            return Err(Error::TooLarge);
        }
        let mut list = Vec::with_capacity(count);
        for _ in 0..count {
            list.extend(Candidate::read(&mut r)?.filter(Candidate::is_plausible));
        }
        r.finish()?;
        Ok(Some(Self { revision, list }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::MAX_PAYLOAD;

    fn candidate(transport: Transport, addr: &str) -> Candidate {
        Candidate { transport, addr: addr.parse().unwrap() }
    }

    /// Every message must survive a round trip, and no truncated or extended form of
    /// it may be accepted.
    fn check<T: PartialEq + fmt::Debug>(
        msg: T,
        bytes: &[u8],
        decode: fn(&[u8]) -> Result<Option<T>, Error>,
    ) {
        assert!(bytes.len() <= MAX_PAYLOAD);
        assert_eq!(decode(bytes), Ok(Some(msg)));
        for len in 0..bytes.len() {
            assert!(decode(&bytes[..len]).is_err(), "length {len}");
        }
        assert!(decode(&[bytes, &[1]].concat()).is_err());
        assert_eq!(decode(&[&[99], bytes].concat()), Ok(None), "unknown kind");
    }

    #[test]
    fn pings_can_have_the_size_of_any_packet() {
        assert_eq!(padding_for(0), 0);
        assert_eq!(padding_for(usize::MAX), MAX_PAYLOAD - 9);
        for padding in [1, padding_for(MAX_PACKET)] {
            let (to, from) =
                (ToRelay::Ping { nonce: 1, padding }, FromRelay::Ping { nonce: 1, padding });
            let (mut a, mut b) = (to.encode().unwrap(), from.encode());
            assert_eq!((a.len(), b.len()), (9 + padding, 9 + padding));
            assert_eq!(ToRelay::decode(&a), Ok(Some(to)));
            assert_eq!(FromRelay::decode(&b), Ok(Some(from)));
            (a[9], b[8 + padding]) = (1, 1);
            assert!(ToRelay::decode(&a).is_err() && FromRelay::decode(&b).is_err());
        }
    }

    #[test]
    fn messages_survive_round_trips() {
        let (node, address) = (NodeId::from_bytes([7; 32]), RelayAddress(5));
        for m in [
            ToRelay::Register { request: 1, access: Access::Listed },
            ToRelay::Register { request: 1, access: Access::Token(vec![1; MAX_TOKEN]) },
            ToRelay::Lookup { request: 2, from: address, node },
            ToRelay::Ping { nonce: 3, padding: 0 },
            ToRelay::Pong { nonce: 4 },
            ToRelay::Attach { way: 1, address, token: 6 },
            ToRelay::Detach { way: 2 },
            ToRelay::Register { request: 1, access: Access::Guest(node) },
            ToRelay::Host { request: 1, address, on: true },
            ToRelay::Host { request: 1, address, on: false },
            ToRelay::Leave { address },
        ] {
            check(m.clone(), &m.encode().unwrap(), ToRelay::decode);
        }
        let observed = candidate(Transport::Tcp, "[2001:db8::1]:443");
        let limit = Some(Limit { rate: u64::MAX, is_shared: true });
        for m in [
            FromRelay::Registered { request: 1, address, observed, revocations: 9, limit: None },
            FromRelay::Registered { request: 1, address, observed, revocations: 9, limit },
            FromRelay::Found { request: 2, address: Some(address) },
            FromRelay::Found { request: 2, address: None },
            FromRelay::Refused { request: 3, reason: Refusal::Busy },
            FromRelay::Refused { request: 3, reason: Refusal::Other(200) },
            FromRelay::Accepted { request: 4 },
            FromRelay::Removed { address, reason: Refusal::Revoked },
            FromRelay::Removed { address, reason: Refusal::CredentialExpired },
            FromRelay::Ping { nonce: 3, padding: 0 },
            FromRelay::Pong { nonce: 4, observed },
            FromRelay::Challenge { way: 1, token: 6 },
            FromRelay::Attached { way: 1, address, extra: RelayAddress(8) },
        ] {
            check(m.clone(), &m.encode(), FromRelay::decode);
        }
        for code in 0..=255 {
            assert_eq!(Refusal::from_code(code).code(), code);
        }

        let one = candidate(Transport::Udp, "192.0.2.1:4000");
        let ready = candidate(Transport::TcpPunch, "192.0.2.1:4001");
        for list in [vec![], vec![one, observed, ready], vec![observed; MAX_CANDIDATES]] {
            let m = Candidates { revision: 4, list };
            check(m.clone(), &m.encode().unwrap(), Candidates::decode);
        }
    }

    #[test]
    fn documents_survive_loss_and_reordering() {
        for len in [1, PART_SIZE, PART_SIZE + 1, 5 * PART_SIZE, MAX_PARTS * PART_SIZE] {
            let data: Vec<u8> = (0..len).map(|n| (n / 7) as u8).collect();
            let parts = split(1, Document::Credential, &data).unwrap();
            let mut assembler = Assembler::new(parts.len() as u8);
            let mut done = None;
            // Each part arrives twice, the first time in reverse and without the first.
            for m in parts[1..].iter().rev().chain(&parts) {
                assert_eq!(done, None, "complete too early");
                let bytes = m.encode().unwrap();
                assert!(bytes.len() <= MAX_PAYLOAD);
                let Ok(Some(ToRelay::Upload { index, count, data, .. })) = ToRelay::decode(&bytes)
                else {
                    panic!("not decoded");
                };
                done = assembler.add(index, count, data).unwrap();
                if index == 0 {
                    break;
                }
            }
            assert_eq!(done, Some(data));
        }
        let long = vec![0; MAX_PARTS * PART_SIZE + 1];
        assert_eq!(split(1, Document::Permit, &long), Err(Error::TooLarge));
        assert_eq!(split(1, Document::Permit, &[]), Err(Error::TooLarge));
    }

    #[test]
    fn irregular_parts_are_rejected() {
        let part = |index, count, len| ToRelay::Upload {
            request: 0,
            document: Document::Permit,
            index,
            count,
            data: vec![0; len],
        };
        for (index, count, len) in
            [(0, 0, 1), (1, 1, 1), (0, 2, 5), (0, 1, 0), (0, 1, PART_SIZE + 1), (255, 0, 1)]
        {
            assert!(part(index, count, len).encode().is_err(), "{index}/{count}: {len}");
            let mut bytes = vec![3, 0, 0, 0, 0, 1, index, count];
            bytes.resize(8 + len, 0);
            assert!(ToRelay::decode(&bytes).is_err(), "{index}/{count}: {len}");
        }
        let mut a = Assembler::new(2);
        assert!(a.add(0, 3, vec![0]).is_err() && a.add(2, 2, vec![0]).is_err());
    }

    #[test]
    fn limits_are_enforced() {
        let access = Access::Token(vec![0; MAX_TOKEN + 1]);
        assert_eq!(ToRelay::Register { request: 0, access }.encode(), Err(Error::TooLarge));
        let list = vec![candidate(Transport::Udp, "192.0.2.1:1"); MAX_CANDIDATES + 1];
        assert_eq!(Candidates { revision: 0, list }.encode(), Err(Error::TooLarge));
        assert_eq!(Candidates::decode(&[1, 0, 0, 0, 0, 33]), Err(Error::TooLarge));
    }

    #[test]
    fn unknown_and_implausible_candidates_are_left_out() {
        let good = candidate(Transport::Udp, "192.0.2.1:4000");
        let bad = ["0.0.0.0:1", "224.0.0.1:1", "255.255.255.255:1", "[::]:1", "[ff02::1]:1"]
            .into_iter()
            .chain(["192.0.2.1:0", "[::ffff:224.0.0.1]:1"])
            .map(|a| candidate(Transport::Udp, a));
        let list = bad.chain([good]).collect();
        let bytes = Candidates { revision: 1, list }.encode().unwrap();
        assert_eq!(Candidates::decode(&bytes).unwrap().unwrap().list, [good]);

        // A future transport, and a future address format.
        let mut bytes = vec![1, 0, 0, 0, 1, 3, 9, 3, 1, 2, 3, 1, 1, 0];
        bytes.extend_from_slice(&good.write(Writer::new()).finish());
        assert_eq!(Candidates::decode(&bytes).unwrap().unwrap().list, [good]);
    }

    #[test]
    fn format_is_fixed() {
        let observed = candidate(Transport::Udp, "192.0.2.1:4000");
        let address = RelayAddress(2);
        let registered =
            |limit| FromRelay::Registered { request: 1, address, observed, revocations: 3, limit };
        let mut expected = vec![
            1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3, 1, 6, 192, 0, 2, 1, 15,
            160,
        ];
        assert_eq!(registered(None).encode(), expected);
        expected[0] = 8;
        expected.extend([0, 0, 0, 0, 0, 0, 1, 0, 1]);
        let limit = Limit { rate: 256, is_shared: true };
        assert_eq!(registered(Some(limit)).encode(), expected);
        let m = ToRelay::Register { request: 1, access: Access::Token(b"ab".to_vec()) };
        assert_eq!(m.encode().unwrap(), [1, 0, 0, 0, 1, 1, 0, 2, b'a', b'b']);
        assert_eq!(format!("{m:?}"), "Register { request: 1, access: Token(..) }");
    }
}

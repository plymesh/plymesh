//! Messages exchanged inside established sessions: between a node and its relay,
//! and between two nodes about their addresses.
//!
//! Each message fits in one packet. Packets can get lost, so whoever expects an
//! answer repeats the request, and repeating one has no further effect.
//!
//! Unknown messages, address types and refusal reasons decode without an error, so
//! that new ones can be added.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::Error;
use crate::identity::NodeId;
use crate::wire::{Reader, Writer};

/// Longest access token.
pub const MAX_TOKEN: usize = 256;
/// Most candidates in one message.
pub const MAX_CANDIDATES: usize = 32;

/// Where a relay delivers packets for one of its nodes. Assigned by the relay, and
/// only meaningful to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelayAddress(pub u64);

/// From a node to its relay. Answers carry the same `request` number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToRelay {
    /// Asks for permission to use the relay.
    Register { request: u32, access: Access },
    /// Asks where to send packets for another node.
    Lookup { request: u32, node: NodeId },
}

/// Why a node believes it may use a relay.
#[derive(Clone, PartialEq, Eq)]
pub enum Access {
    /// The relay knows this node's [`NodeId`].
    Listed,
    /// A secret issued by the operator of the relay.
    Token(Vec<u8>),
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Access::Listed => "Listed",
            Access::Token(_) => "Token(..)",
        })
    }
}

/// From a relay to a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromRelay {
    /// The node can be reached at `address`. `observed` is where its packets come
    /// from, as seen by the relay.
    Registered {
        request: u32,
        address: RelayAddress,
        observed: Candidate,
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
    Other(u8),
}

/// How to reach a [`Candidate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Transport {
    Udp = 1,
    Tcp = 2,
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

const REGISTER: u8 = 1;
const LOOKUP: u8 = 2;
const REGISTERED: u8 = 1;
const FOUND: u8 = 2;
const REFUSED: u8 = 3;
const CANDIDATES: u8 = 1;

impl ToRelay {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Ok(match self {
            ToRelay::Register { request, access } => {
                let w = Writer::new().u8(REGISTER).u32(*request);
                match access {
                    Access::Listed => w.u8(0).var(&[]),
                    Access::Token(t) if t.len() > MAX_TOKEN => return Err(Error::TooLarge),
                    Access::Token(t) => w.u8(1).var(t),
                }
            }
            ToRelay::Lookup { request, node } => {
                Writer::new().u8(LOOKUP).u32(*request).fixed(node.as_bytes())
            }
        }
        .finish())
    }

    /// Returns `None` for unknown messages.
    pub fn decode(buf: &[u8]) -> Result<Option<Self>, Error> {
        let mut r = Reader::new(buf);
        let kind = r.u8()?;
        if !matches!(kind, REGISTER | LOOKUP) {
            return Ok(None);
        }
        let request = r.u32()?;
        let msg = if kind == REGISTER {
            let access = match (r.u8()?, r.var(MAX_TOKEN)?) {
                (0, []) => Access::Listed,
                (1, token) => Access::Token(token.to_vec()),
                _ => return Err(Error::Decode("bad access kind")),
            };
            ToRelay::Register { request, access }
        } else {
            ToRelay::Lookup { request, node: NodeId::from_bytes(r.array()?) }
        };
        r.finish()?;
        Ok(Some(msg))
    }
}

impl FromRelay {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            FromRelay::Registered { request, address, observed } => {
                observed.write(Writer::new().u8(REGISTERED).u32(*request).u64(address.0))
            }
            FromRelay::Found { request, address } => {
                let w = Writer::new().u8(FOUND).u32(*request);
                match address {
                    Some(a) => w.u8(1).u64(a.0),
                    None => w.u8(0),
                }
            }
            FromRelay::Refused { request, reason } => {
                Writer::new().u8(REFUSED).u32(*request).u8(reason.code())
            }
        }
        .finish()
    }

    /// Returns `None` for unknown messages.
    pub fn decode(buf: &[u8]) -> Result<Option<Self>, Error> {
        let mut r = Reader::new(buf);
        let kind = r.u8()?;
        if !matches!(kind, REGISTERED | FOUND | REFUSED) {
            return Ok(None);
        }
        let request = r.u32()?;
        let msg = match kind {
            REGISTERED => {
                let address = RelayAddress(r.u64()?);
                let observed = Candidate::read(&mut r)?.ok_or(Error::Decode("bad address"))?;
                FromRelay::Registered { request, address, observed }
            }
            FOUND => {
                let address = match r.u8()? {
                    0 => None,
                    1 => Some(RelayAddress(r.u64()?)),
                    _ => return Err(Error::Decode("bad flag")),
                };
                FromRelay::Found { request, address }
            }
            _ => FromRelay::Refused { request, reason: Refusal::from_code(r.u8()?) },
        };
        r.finish()?;
        Ok(Some(msg))
    }
}

impl Refusal {
    fn code(self) -> u8 {
        match self {
            Refusal::NotAllowed => 1,
            Refusal::Busy => 2,
            Refusal::NotRegistered => 3,
            Refusal::Other(code) => code,
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            1 => Refusal::NotAllowed,
            2 => Refusal::Busy,
            3 => Refusal::NotRegistered,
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
        assert!(decode(&[bytes, &[0]].concat()).is_err());
        assert_eq!(decode(&[&[99], bytes].concat()), Ok(None), "unknown kind");
    }

    #[test]
    fn messages_survive_round_trips() {
        let node = NodeId::from_bytes([7; 32]);
        for access in [Access::Listed, Access::Token(vec![1; MAX_TOKEN])] {
            let m = ToRelay::Register { request: 1, access };
            check(m.clone(), &m.encode().unwrap(), ToRelay::decode);
        }
        let m = ToRelay::Lookup { request: 2, node };
        check(m.clone(), &m.encode().unwrap(), ToRelay::decode);

        let address = RelayAddress(5);
        let observed = candidate(Transport::Tcp, "[2001:db8::1]:443");
        for m in [
            FromRelay::Registered { request: 1, address, observed },
            FromRelay::Found { request: 2, address: Some(address) },
            FromRelay::Found { request: 2, address: None },
            FromRelay::Refused { request: 3, reason: Refusal::Busy },
            FromRelay::Refused { request: 3, reason: Refusal::Other(200) },
        ] {
            check(m.clone(), &m.encode(), FromRelay::decode);
        }

        let one = candidate(Transport::Udp, "192.0.2.1:4000");
        for list in [vec![], vec![one, observed], vec![observed; MAX_CANDIDATES]] {
            let m = Candidates { revision: 4, list };
            check(m.clone(), &m.encode().unwrap(), Candidates::decode);
        }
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
        let m = FromRelay::Registered { request: 1, address: RelayAddress(2), observed };
        let expected = [1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 1, 6, 192, 0, 2, 1, 15, 160];
        assert_eq!(m.encode(), expected);
        let m = ToRelay::Register { request: 1, access: Access::Token(b"ab".to_vec()) };
        assert_eq!(m.encode().unwrap(), [1, 0, 0, 0, 1, 1, 0, 2, b'a', b'b']);
        assert_eq!(format!("{m:?}"), "Register { request: 1, access: Token(..) }");
    }
}

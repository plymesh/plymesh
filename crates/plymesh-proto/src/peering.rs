//! Messages between two relays that pass on packets for each other.
//!
//! Both are configured to do so by whoever runs them. Each answers for its own nodes: a
//! relay tells where a node can be reached and from whom a packet comes, and the other one
//! has to believe that. The nodes prove to each other who they are.
//!
//! Like those between a node and its relay, messages can get lost. Whoever expects an
//! answer asks again.

use std::fmt;

use crate::control::{MAX_PARTS, check_part, read_flag, read_padding};
use crate::identity::NodeId;
use crate::membership::NetworkId;
use crate::packet::GroupTag;
use crate::session::MAX_PAYLOAD;
use crate::wire::{Reader, Writer};
use crate::{Error, RelayAddress};

/// Application protocol of sessions between relays.
pub const PROTOCOL: &[u8] = b"plymesh-peer/0";
/// Data in every part of a revocation list except the last.
pub const PART_SIZE: usize = MAX_PAYLOAD - 1 - 32 - 8 - 2;

/// Nodes that can reach each other through relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Group {
    /// Admitted by token or by being listed.
    Access,
    Network(NetworkId),
}

impl Group {
    /// What the addresses of its nodes depend on.
    pub fn scope(&self) -> &[u8] {
        match self {
            Group::Access => &[],
            Group::Network(id) => id.as_bytes(),
        }
    }

    pub fn tag(&self) -> GroupTag {
        let start = |b: &[u8]| b[..8].try_into().expect("IDs are 32 bytes");
        GroupTag(match self {
            Group::Access => 0,
            Group::Network(id) => u64::from_be_bytes(start(id.as_bytes())),
        })
    }

    fn write(&self, w: Writer) -> Writer {
        match self {
            Group::Access => w.u8(0),
            Group::Network(id) => w.u8(1).fixed(id.as_bytes()),
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        match read_flag(r)? {
            false => Ok(Group::Access),
            true => Ok(Group::Network(NetworkId::from_bytes(r.array()?))),
        }
    }
}

impl fmt::Display for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Group::Access => f.write_str("access"),
            Group::Network(id) => id.fmt(f),
        }
    }
}

/// From one relay to the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Asks for a [`Message::Pong`]. The padding is only there to fill the packet.
    Ping {
        nonce: u64,
        padding: usize,
    },
    Pong {
        nonce: u64,
    },
    /// Asks whether the relay shares this group.
    Ask {
        group: Group,
    },
    /// It does. `sequence` is that of the newest revocation list it has, or zero.
    Shares {
        group: Group,
        sequence: u64,
    },
    /// It does not share this group.
    Refuses {
        group: Group,
    },
    /// Part of a revocation list that is newer. Answered with [`Message::Shares`].
    List {
        network: NetworkId,
        sequence: u64,
        index: u8,
        count: u8,
        data: Vec<u8>,
    },
    /// Asks whether a node is connected to the relay itself.
    Lookup {
        request: u32,
        group: Group,
        node: NodeId,
    },
    /// Answers a lookup, with `None` if it is not.
    Found {
        request: u32,
        address: Option<RelayAddress>,
    },
}

mod kind {
    pub const PING: u8 = 1;
    pub const PONG: u8 = 2;
    pub const ASK: u8 = 3;
    pub const SHARES: u8 = 4;
    pub const REFUSES: u8 = 5;
    pub const LIST: u8 = 6;
    pub const LOOKUP: u8 = 7;
    pub const FOUND: u8 = 8;
}

impl Message {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        use kind::*;
        let w = Writer::new();
        Ok(match self {
            Message::Ping { nonce, padding } => w.u8(PING).u64(*nonce).fixed(&vec![0; *padding]),
            Message::Pong { nonce } => w.u8(PONG).u64(*nonce),
            Message::Ask { group } => group.write(w.u8(ASK)),
            Message::Shares { group, sequence } => group.write(w.u8(SHARES)).u64(*sequence),
            Message::Refuses { group } => group.write(w.u8(REFUSES)),
            Message::List { network, sequence, index, count, data } => {
                check_part(*index, *count, data.len(), PART_SIZE)?;
                let w = w.u8(LIST).fixed(network.as_bytes()).u64(*sequence);
                w.u8(*index).u8(*count).fixed(data)
            }
            Message::Lookup { request, group, node } => {
                group.write(w.u8(LOOKUP).u32(*request)).fixed(node.as_bytes())
            }
            Message::Found { request, address } => {
                let w = w.u8(FOUND).u32(*request);
                match address {
                    Some(a) => w.u8(1).u64(a.0),
                    None => w.u8(0),
                }
            }
        }
        .finish())
    }

    /// Returns `None` for unknown messages.
    pub fn decode(buf: &[u8]) -> Result<Option<Self>, Error> {
        use kind::*;
        let mut r = Reader::new(buf);
        let msg = match r.u8()? {
            PING => Message::Ping { nonce: r.u64()?, padding: read_padding(&mut r)? },
            PONG => Message::Pong { nonce: r.u64()? },
            ASK => Message::Ask { group: Group::read(&mut r)? },
            SHARES => Message::Shares { group: Group::read(&mut r)?, sequence: r.u64()? },
            REFUSES => Message::Refuses { group: Group::read(&mut r)? },
            LIST => {
                let (network, sequence) = (NetworkId::from_bytes(r.array()?), r.u64()?);
                let (index, count, data) = (r.u8()?, r.u8()?, r.rest());
                check_part(index, count, data.len(), PART_SIZE)?;
                Message::List { network, sequence, index, count, data: data.to_vec() }
            }
            LOOKUP => Message::Lookup {
                request: r.u32()?,
                group: Group::read(&mut r)?,
                node: NodeId::from_bytes(r.array()?),
            },
            FOUND => {
                let (request, is_found) = (r.u32()?, read_flag(&mut r)?);
                let address = is_found.then(|| r.u64().map(RelayAddress)).transpose()?;
                Message::Found { request, address }
            }
            _ => return Ok(None),
        };
        r.finish()?;
        Ok(Some(msg))
    }

    /// Divides a signed revocation list. The sender repeats all parts until the other relay
    /// has it.
    pub fn list(network: NetworkId, sequence: u64, signed: &[u8]) -> Result<Vec<Self>, Error> {
        let parts = signed.chunks(PART_SIZE);
        if signed.is_empty() || parts.len() > MAX_PARTS {
            return Err(Error::TooLarge);
        }
        let count = parts.len() as u8;
        let part = |(i, data): (usize, &[u8])| {
            let (index, data) = (i as u8, data.to_vec());
            Message::List { network, sequence, index, count, data }
        };
        Ok(parts.enumerate().map(part).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::Assembler;

    #[test]
    fn messages_survive_round_trips() {
        let (node, address) = (NodeId::from_bytes([7; 32]), RelayAddress(5));
        let network = NetworkId::from_bytes([8; 32]);
        let (access, group) = (Group::Access, Group::Network(network));
        for m in [
            Message::Ping { nonce: 1, padding: 0 },
            Message::Pong { nonce: 2 },
            Message::Ask { group: access },
            Message::Ask { group },
            Message::Shares { group, sequence: 3 },
            Message::Refuses { group },
            Message::Lookup { request: 4, group, node },
            Message::Found { request: 5, address: Some(address) },
            Message::Found { request: 5, address: None },
        ] {
            let bytes = m.encode().unwrap();
            assert_eq!(Message::decode(&bytes), Ok(Some(m)));
            for len in 0..bytes.len() {
                assert!(Message::decode(&bytes[..len]).is_err(), "length {len}");
            }
            assert!(Message::decode(&[&bytes[..], &[1]].concat()).is_err());
        }
        assert_eq!(Message::decode(&[99, 1]), Ok(None));
        assert_eq!((access.tag(), group.tag()), (GroupTag(0), GroupTag(0x0808080808080808)));
    }

    #[test]
    fn lists_survive_division() {
        let network = NetworkId::from_bytes([8; 32]);
        for len in [1, PART_SIZE, PART_SIZE + 1, MAX_PARTS * PART_SIZE] {
            let data: Vec<u8> = (0..len).map(|n| (n / 7) as u8).collect();
            let parts = Message::list(network, 3, &data).unwrap();
            let mut assembler = Assembler::new(parts.len() as u8);
            let mut done = None;
            for m in parts.iter().rev() {
                let bytes = m.encode().unwrap();
                assert!(bytes.len() <= MAX_PAYLOAD);
                let Ok(Some(Message::List { index, count, data, .. })) = Message::decode(&bytes)
                else {
                    panic!("not decoded");
                };
                done = assembler.add(index, count, data).unwrap();
            }
            assert_eq!(done, Some(data));
        }
        assert!(Message::list(network, 3, &[]).is_err());
        assert!(Message::list(network, 3, &vec![0; MAX_PARTS * PART_SIZE + 1]).is_err());
        let short = Message::List {
            network,
            sequence: 1,
            index: 0,
            count: 2,
            data: vec![0; PART_SIZE - 1],
        };
        assert!(short.encode().is_err());
    }
}

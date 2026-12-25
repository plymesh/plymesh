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
use crate::mesh::{LinkReport, MAX_BETWEEN, MAX_RELAYS, read_tags, write_tags};
use crate::packet::{GroupTag, RelayTag};
use crate::session::MAX_PAYLOAD;
use crate::wire::{Reader, Writer};
use crate::{Error, RelayAddress};

/// Application protocol of sessions between relays.
pub const PROTOCOL: &[u8] = b"plymesh-peer/0";
/// Kind, and both lists of relays.
const ROUTED_HEADER: usize = 1 + 2 + 3 * MAX_PASSED;
/// Data in every part of a document except the last. Leaves room for [`Message::Routed`].
pub const PART_SIZE: usize = MAX_PAYLOAD - 1 - 32 - 8 - 2 - ROUTED_HEADER;
/// Relays that a message can visit after the one that sends it.
pub const MAX_PASSED: usize = MAX_BETWEEN + 1;

/// Nodes that can reach each other through relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Group {
    /// Admitted by token or by being listed.
    Access,
    Network(NetworkId),
    /// Made up by the service that decides about access to a relay. Not shared with other
    /// relays.
    Named([u8; 32]),
}

impl Group {
    /// What the addresses of its nodes depend on.
    pub fn scope(&self) -> &[u8] {
        match self {
            Group::Access => &[],
            Group::Network(id) => id.as_bytes(),
            Group::Named(id) => id,
        }
    }

    pub fn tag(&self) -> GroupTag {
        let start = |b: &[u8]| b[..8].try_into().expect("IDs are 32 bytes");
        GroupTag(match self {
            Group::Access => 0,
            Group::Network(id) => u64::from_be_bytes(start(id.as_bytes())),
            Group::Named(id) => u64::from_be_bytes(start(id)),
        })
    }

    fn write(&self, w: Writer) -> Writer {
        match self {
            Group::Access => w.u8(0),
            Group::Network(id) => w.u8(1).fixed(id.as_bytes()),
            Group::Named(id) => w.u8(2).fixed(id),
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u8()? {
            0 => Ok(Group::Access),
            1 => Ok(Group::Network(NetworkId::from_bytes(r.array()?))),
            2 => Ok(Group::Named(r.array()?)),
            _ => Err(Error::Decode("bad group")),
        }
    }
}

impl fmt::Display for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Group::Access => f.write_str("access"),
            Group::Network(id) => id.fmt(f),
            Group::Named(id) => {
                f.write_str("named-")?;
                id[..4].iter().try_for_each(|b| write!(f, "{b:02x}"))
            }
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
    /// A message to a relay that this one may have no session with. Relays in between pass
    /// it on.
    Routed {
        /// Where it goes after the receiver. If there is nothing left, it is for the receiver.
        ahead: Vec<RelayTag>,
        /// Where it has been before the sender, beginning with the first one.
        behind: Vec<RelayTag>,
        /// Any other message, encoded.
        message: Vec<u8>,
    },
    /// To the controller: the plan that is used, see [`plan_id`](crate::mesh::plan_id), and
    /// the state of all links in it. Answered with a plan if there is another one.
    Report {
        plan: u64,
        links: Vec<LinkReport>,
    },
    /// Part of a [`Plan`](crate::mesh::Plan) for the receiver.
    Plan {
        id: u64,
        index: u8,
        count: u8,
        data: Vec<u8>,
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
    pub const ROUTED: u8 = 9;
    pub const REPORT: u8 = 10;
    pub const PLAN: u8 = 11;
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
            Message::Routed { ahead, behind, message } => {
                let is_long = ahead.len() + behind.len() > MAX_PASSED;
                if is_long || message.is_empty() || message.len() > MAX_PAYLOAD - ROUTED_HEADER {
                    return Err(Error::TooLarge);
                }
                write_tags(write_tags(w.u8(ROUTED), ahead), behind).fixed(message)
            }
            Message::Report { plan, links } => {
                if links.len() > MAX_RELAYS {
                    return Err(Error::TooLarge);
                }
                let w = w.u8(REPORT).u64(*plan).u8(links.len() as u8);
                links.iter().fold(w, |w, l| l.write(w))
            }
            Message::Plan { id, index, count, data } => {
                check_part(*index, *count, data.len(), PART_SIZE)?;
                w.u8(PLAN).u64(*id).u8(*index).u8(*count).fixed(data)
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
            ROUTED => {
                let ahead = read_tags(&mut r, MAX_PASSED)?;
                let behind = read_tags(&mut r, MAX_PASSED - ahead.len())?;
                let message = r.rest().to_vec();
                if message.is_empty() || message.len() > MAX_PAYLOAD - ROUTED_HEADER {
                    return Err(Error::Decode("bad routed length"));
                }
                Message::Routed { ahead, behind, message }
            }
            REPORT => {
                let (plan, count) = (r.u64()?, usize::from(r.u8()?));
                if count > MAX_RELAYS {
                    return Err(Error::Decode("too many links"));
                }
                let links = (0..count).map(|_| LinkReport::read(&mut r));
                Message::Report { plan, links: links.collect::<Result<_, _>>()? }
            }
            PLAN => {
                let (id, index, count) = (r.u64()?, r.u8()?, r.u8()?);
                let data = r.rest().to_vec();
                check_part(index, count, data.len(), PART_SIZE)?;
                Message::Plan { id, index, count, data }
            }
            _ => return Ok(None),
        };
        r.finish()?;
        Ok(Some(msg))
    }

    /// Divides a signed revocation list. The sender repeats all parts until the other relay
    /// has it.
    pub fn list(network: NetworkId, sequence: u64, signed: &[u8]) -> Result<Vec<Self>, Error> {
        divide(signed, |index, count, data| Message::List { network, sequence, index, count, data })
    }

    /// Divides an encoded plan.
    pub fn plan(id: u64, plan: &[u8]) -> Result<Vec<Self>, Error> {
        divide(plan, |index, count, data| Message::Plan { id, index, count, data })
    }
}

fn divide(
    document: &[u8],
    message: impl Fn(u8, u8, Vec<u8>) -> Message,
) -> Result<Vec<Message>, Error> {
    let parts = document.chunks(PART_SIZE);
    if document.is_empty() || parts.len() > MAX_PARTS {
        return Err(Error::TooLarge);
    }
    let count = parts.len() as u8;
    Ok(parts.zip(0..).map(|(data, index)| message(index, count, data.to_vec())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::Assembler;
    use crate::mesh::Quality;

    #[test]
    fn messages_survive_round_trips() {
        let (node, address) = (NodeId::from_bytes([7; 32]), RelayAddress(5));
        let network = NetworkId::from_bytes([8; 32]);
        let (access, group) = (Group::Access, Group::Network(network));
        let (a, b) = (RelayTag([1; 3]), RelayTag([2; 3]));
        let up = LinkReport { relay: a, quality: Some(Quality { micros: 6, loss: 10_000 }) };
        let down = LinkReport { relay: b, quality: None };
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
            Message::Report { plan: 1, links: vec![] },
            Message::Report { plan: 1, links: vec![up, down] },
        ] {
            let bytes = m.encode().unwrap();
            assert_eq!(Message::decode(&bytes), Ok(Some(m)));
            for len in 0..bytes.len() {
                assert!(Message::decode(&bytes[..len]).is_err(), "length {len}");
            }
            assert!(Message::decode(&[&bytes[..], &[1]].concat()).is_err());
        }
        assert_eq!(Message::decode(&[99, 1]), Ok(None));
        let bad = LinkReport { relay: a, quality: Some(Quality { micros: 6, loss: 10_001 }) };
        assert!(
            Message::decode(&Message::Report { plan: 1, links: vec![bad] }.encode().unwrap())
                .is_err()
        );
        assert_eq!((access.tag(), group.tag()), (GroupTag(0), GroupTag(0x0808080808080808)));
    }

    #[test]
    fn everything_fits_on_the_longest_way() {
        let network = NetworkId::from_bytes([8; 32]);
        let all = [
            Message::list(network, 1, &[1; 3 * PART_SIZE]).unwrap(),
            Message::plan(1, &[1; 3 * PART_SIZE]).unwrap(),
            vec![Message::Report {
                plan: 1,
                links: vec![
                    LinkReport {
                        relay: RelayTag([1; 3]),
                        quality: Some(Quality { micros: 1, loss: 2 }),
                    };
                    MAX_RELAYS
                ],
            }],
        ];
        for message in all.concat() {
            let message = message.encode().unwrap();
            for ahead in 0..=MAX_PASSED {
                let tags = |count| vec![RelayTag([9; 3]); count];
                let behind = tags(MAX_PASSED - ahead);
                let m = Message::Routed { ahead: tags(ahead), behind, message: message.clone() };
                let bytes = m.encode().unwrap();
                assert!(bytes.len() <= MAX_PAYLOAD);
                assert_eq!(Message::decode(&bytes), Ok(Some(m)));
            }
            let tags = vec![RelayTag([9; 3]); 2];
            let m = Message::Routed { ahead: tags.clone(), behind: tags, message };
            assert!(m.encode().is_err());
        }
        assert!(Message::decode(&[9, 2, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 1]).is_err());
        assert!(Message::decode(&[9, 0, 0]).is_err());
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

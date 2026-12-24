//! What the controller of several relays tells each of them.
//!
//! It decides which relays belong together and which way packets take between them. Packets
//! do not pass through it, and the relays keep the last plan while it is away.

use aws_lc_rs::digest::{SHA256, digest};

use crate::control::read_flag;
use crate::identity::NodeId;
use crate::wire::{Reader, Writer};
use crate::{Error, RelayTag};

const VERSION: u8 = 0;
/// Relays that one controller can look after.
pub const MAX_RELAYS: usize = 64;
/// Relays between the first and the last one of a route.
pub const MAX_BETWEEN: usize = 2;
/// The one that is used, and one in case it fails.
pub const MAX_ROUTES: usize = 2;
const MAX_NAME: usize = 64;
/// Bytes.
pub const MAX_HOSTS: usize = 512;

/// How one relay reaches all others.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Bytes per second that the relay passes on for others, or zero for no limit.
    pub transit_rate: u64,
    pub others: Vec<Other>,
}

/// One of the other relays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Other {
    /// For logs and metrics.
    pub name: String,
    pub node: NodeId,
    /// Set if the two should be connected with each other.
    pub link: Option<LinkPlan>,
    /// The best one first. Each names the relays between this one and the other.
    pub routes: Vec<Vec<RelayTag>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPlan {
    /// Host names or IP addresses with ports, separated by commas. May be empty.
    pub hosts: String,
    /// Bytes per second in each direction, or zero for no limit.
    pub rate: u64,
}

impl Plan {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.others.len() >= MAX_RELAYS {
            return Err(Error::TooLarge);
        }
        let mut w = Writer::new().u8(VERSION).u64(self.transit_rate).u8(self.others.len() as u8);
        for o in &self.others {
            let is_long = |r: &Vec<RelayTag>| r.len() > MAX_BETWEEN;
            if o.name.len() > MAX_NAME
                || o.link.as_ref().is_some_and(|l| l.hosts.len() > MAX_HOSTS)
                || o.routes.len() > MAX_ROUTES
                || o.routes.iter().any(is_long)
            {
                return Err(Error::TooLarge);
            }
            w = w.fixed(o.node.as_bytes()).var(o.name.as_bytes());
            w = match &o.link {
                Some(l) => w.u8(1).u64(l.rate).var(l.hosts.as_bytes()),
                None => w.u8(0),
            };
            w = o.routes.iter().fold(w.u8(o.routes.len() as u8), |w, r| write_tags(w, r));
        }
        Ok(w.finish())
    }

    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        if r.u8()? != VERSION {
            return Err(Error::Decode("unknown version"));
        }
        let transit_rate = r.u64()?;
        let count = usize::from(r.u8()?);
        if count >= MAX_RELAYS {
            return Err(Error::Decode("too many relays"));
        }
        let mut others = Vec::with_capacity(count);
        for _ in 0..count {
            let node = NodeId::from_bytes(r.array()?);
            let name = read_text(&mut r, MAX_NAME)?;
            let link = match read_flag(&mut r)? {
                true => {
                    let rate = r.u64()?;
                    Some(LinkPlan { hosts: read_text(&mut r, MAX_HOSTS)?, rate })
                }
                false => None,
            };
            let routes = usize::from(r.u8()?);
            if routes > MAX_ROUTES {
                return Err(Error::Decode("too many routes"));
            }
            let routes = (0..routes).map(|_| read_tags(&mut r, MAX_BETWEEN));
            others.push(Other { name, node, link, routes: routes.collect::<Result<_, _>>()? });
        }
        r.finish()?;
        Ok(Self { transit_rate, others })
    }
}

/// Identifies an encoded [`Plan`]. Zero stands for none.
pub fn plan_id(encoded: &[u8]) -> u64 {
    let hash = digest(&SHA256, encoded);
    u64::from_be_bytes(hash.as_ref()[..8].try_into().expect("SHA-256 is 32 bytes")).max(1)
}

/// The state of the link to another relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkReport {
    pub relay: RelayTag,
    /// What was measured, unless the two are not connected.
    pub quality: Option<Quality>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quality {
    /// Round-trip time in microseconds.
    pub micros: u32,
    /// Lost packets, in both directions together, of 10,000.
    pub loss: u16,
}

impl LinkReport {
    pub(crate) fn write(&self, w: Writer) -> Writer {
        let w = w.fixed(&self.relay.0);
        match self.quality {
            Some(q) => w.u8(1).u32(q.micros).u16(q.loss),
            None => w.u8(0),
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let relay = RelayTag(r.array()?);
        let quality = match read_flag(r)? {
            true => Some(Quality { micros: r.u32()?, loss: r.u16()? }),
            false => None,
        };
        if quality.is_some_and(|q| q.loss > 10_000) {
            return Err(Error::Decode("more lost than sent"));
        }
        Ok(Self { relay, quality })
    }
}

pub(crate) fn write_tags(w: Writer, tags: &[RelayTag]) -> Writer {
    tags.iter().fold(w.u8(tags.len() as u8), |w, t| w.fixed(&t.0))
}

pub(crate) fn read_tags(r: &mut Reader<'_>, max: usize) -> Result<Vec<RelayTag>, Error> {
    let count = usize::from(r.u8()?);
    if count > max {
        return Err(Error::Decode("route too long"));
    }
    (0..count).map(|_| r.array().map(RelayTag)).collect()
}

fn read_text(r: &mut Reader<'_>, max: usize) -> Result<String, Error> {
    let bytes = r.var(max)?.to_vec();
    String::from_utf8(bytes).map_err(|_| Error::Decode("not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_survive_round_trips() {
        let (a, b) = (RelayTag([1; 3]), RelayTag([2; 3]));
        let link = Some(LinkPlan { hosts: "a.example:443,[::1]:1".into(), rate: 7 });
        let other = |i, link, routes| {
            let name = format!("r{i}");
            Other { name, node: NodeId::from_bytes([i; 32]), link, routes }
        };
        let routes = vec![vec![], vec![a, b]];
        let others = vec![other(1, link, routes), other(2, None, vec![vec![a]])];
        let plan = Plan { transit_rate: 9, others };
        let bytes = plan.encode().unwrap();
        assert_eq!(Plan::decode(&bytes), Ok(plan.clone()));
        for len in 0..bytes.len() {
            assert!(Plan::decode(&bytes[..len]).is_err(), "length {len}");
        }
        assert!(Plan::decode(&[&bytes[..], &[1]].concat()).is_err());
        assert!(plan_id(&bytes) != plan_id(&bytes[1..]) && plan_id(&[]) != 0);

        let encoded =
            |routes| Plan { transit_rate: 0, others: vec![other(1, None, routes)] }.encode();
        assert!(encoded(vec![vec![a; 3]]).is_err());
        assert!(encoded(vec![vec![]; 3]).is_err());
        let many = |count| Plan { transit_rate: 0, others: vec![other(1, None, vec![]); count] };
        let full = many(MAX_RELAYS - 1);
        assert_eq!(Plan::decode(&full.encode().unwrap()), Ok(full));
        assert!(many(MAX_RELAYS).encode().is_err());
    }
}

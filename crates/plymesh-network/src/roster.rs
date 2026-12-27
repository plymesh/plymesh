//! All members of a network with their names and addresses.
//!
//! A certificate only tells who someone is. The roster also tells who is there, so that members
//! can find each other by name. The administrator signs it, and members pass it on.

use std::collections::HashSet;
use std::net::IpAddr;

use plymesh_proto::identity::NodeId;
use plymesh_proto::wire::{Reader, Writer, sha256};
use plymesh_proto::{Error, params};

use crate::{MAX_ADDRESSES, MAX_SUBNETS, NetworkId, NetworkKey, NetworkRelay, Subnet, relay};

/// Most members of a network.
pub const MAX_MEMBERS: usize = 4096;
/// Longest signed roster.
pub const MAX_ROSTER: usize = 1 << 20;
/// Longest name of a member or a network.
pub const MAX_NAME: usize = 63;

const ROSTER: &[u8] = b"plymesh-roster-v1";

/// Whether this can be the name of a member or a network. It can be part of a host name.
pub fn is_name(name: &str) -> bool {
    let is_good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=MAX_NAME).contains(&name.len())
        && name.bytes().all(is_good)
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// One member.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    pub node: NodeId,
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub subnets: Vec<Subnet>,
}

impl Entry {
    /// Without any addresses.
    pub fn new(node: NodeId, name: impl Into<String>) -> Self {
        Self { node, name: name.into(), addresses: Vec::new(), subnets: Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Roster {
    /// Increases with every change. Only a roster with a higher number replaces another.
    pub sequence: u64,
    /// The name of the network.
    pub name: String,
    /// The node that has the network key. It is not a member, but tells them everything that is
    /// new.
    pub control: NodeId,
    /// The range that the addresses of members are from.
    pub range: Subnet,
    /// Those that all members use, and the node that has the key.
    pub relays: Vec<NetworkRelay>,
    /// By ascending ID.
    pub members: Vec<Entry>,
}

impl Roster {
    /// Without any members and relays.
    pub fn new(sequence: u64, name: impl Into<String>, control: NodeId, range: Subnet) -> Self {
        let (relays, members) = (Vec::new(), Vec::new());
        Self { sequence, name: name.into(), control, range, relays, members }
    }

    pub fn get(&self, node: &NodeId) -> Option<&Entry> {
        self.members.binary_search_by(|e| e.node.cmp(node)).ok().map(|i| &self.members[i])
    }

    /// Adds a member or replaces what is known about it.
    pub fn insert(&mut self, entry: Entry) {
        match self.members.binary_search_by(|e| e.node.cmp(&entry.node)) {
            Ok(i) => self.members[i] = entry,
            Err(i) => self.members.insert(i, entry),
        }
    }

    pub fn remove(&mut self, node: &NodeId) -> Option<Entry> {
        let i = self.members.binary_search_by(|e| e.node.cmp(node)).ok()?;
        Some(self.members.remove(i))
    }

    /// Names and addresses belong to one member each.
    fn check(&self) -> Result<(), Error> {
        if self.members.len() > MAX_MEMBERS {
            return Err(Error::TooLarge);
        }
        let (mut names, mut addresses) = (HashSet::new(), HashSet::new());
        let names_ok = self.members.iter().all(|e| is_name(&e.name) && names.insert(&e.name));
        if !names_ok || !is_name(&self.name) {
            return Err(Error::Decode("bad or repeated name"));
        }
        if !self.members.iter().flat_map(|e| &e.addresses).all(|ip| addresses.insert(ip)) {
            return Err(Error::Decode("repeated address"));
        }
        if !self.members.windows(2).all(|w| w[0].node < w[1].node) {
            return Err(Error::Decode("not sorted"));
        }
        relay::check(&self.relays)
    }

    fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let w = Writer::new().var(self.name.as_bytes()).fixed(self.control.as_bytes());
        let w = w.ip(self.range.addr()).u8(self.range.prefix());
        let mut w = relay::write(w, &self.relays).u16(self.members.len() as u16);
        for e in &self.members {
            if e.addresses.len() > MAX_ADDRESSES || e.subnets.len() > MAX_SUBNETS {
                return Err(Error::TooLarge);
            }
            w = w.fixed(e.node.as_bytes()).var(e.name.as_bytes());
            w = e.addresses.iter().fold(w.u8(e.addresses.len() as u8), |w, ip| w.ip(*ip));
            let subnets = e.subnets.iter();
            w = subnets.fold(w.u8(e.subnets.len() as u8), |w, s| w.ip(s.addr()).u8(s.prefix()));
        }
        Ok(w.finish())
    }

    fn decode(sequence: u64, content: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(content);
        let name = read_name(&mut r)?;
        let control = NodeId::from_bytes(r.array()?);
        let range = read_subnet(&mut r)?;
        let relays = relay::read(&mut r)?;
        let count = usize::from(r.u16()?);
        if count > MAX_MEMBERS {
            return Err(Error::TooLarge);
        }
        let mut members = Vec::new();
        for _ in 0..count {
            let (node, name) = (NodeId::from_bytes(r.array()?), read_name(&mut r)?);
            let n = r.count(MAX_ADDRESSES)?;
            let addresses = (0..n).map(|_| r.ip()).collect::<Result<_, _>>()?;
            let n = r.count(MAX_SUBNETS)?;
            let subnets = (0..n).map(|_| read_subnet(&mut r)).collect::<Result<_, _>>()?;
            members.push(Entry { node, name, addresses, subnets });
        }
        params::check(r.rest())?;
        let out = Self { sequence, name, control, range, relays, members };
        out.check()?;
        Ok(out)
    }

    pub fn sign(&self, key: &NetworkKey) -> Result<Vec<u8>, Error> {
        let content = self.encode()?;
        let body = Writer::new().u64(self.sequence).fixed(&sha256(&content)).finish();
        let signed = Writer::new().var(&key.sign(ROSTER, &body)?).fixed(&content).finish();
        if signed.len() > MAX_ROSTER { Err(Error::TooLarge) } else { Ok(signed) }
    }

    /// Verifies a signed roster. The caller must keep the one with the highest
    /// [`sequence`](Self::sequence), and never go back to an older one.
    pub fn verify(signed: &[u8], network: &NetworkId) -> Result<Self, Error> {
        let (head, content) = split(signed)?;
        let body = network.open(ROSTER, head)?;
        let mut r = Reader::new(body);
        let (sequence, hash) = (r.u64()?, r.array::<32>()?);
        params::check(r.rest())?;
        if sha256(content) != hash {
            return Err(Error::Decode("another roster was signed"));
        }
        Self::decode(sequence, content)
    }
}

/// The signature only covers a hash, because the content is longer than what is signed
/// elsewhere.
fn split(signed: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if signed.len() > MAX_ROSTER {
        return Err(Error::TooLarge);
    }
    let mut r = Reader::new(signed);
    Ok((r.var(u16::MAX.into())?, r.rest()))
}

fn read_name(r: &mut Reader<'_>) -> Result<String, Error> {
    let name = std::str::from_utf8(r.var(MAX_NAME)?).map_err(|_| Error::Decode("bad name"))?;
    Ok(name.to_owned())
}

fn read_subnet(r: &mut Reader<'_>) -> Result<Subnet, Error> {
    Subnet::new(r.ip()?, r.u8()?)
}

#[cfg(fuzzing)]
pub(crate) fn fuzz(data: &[u8]) {
    let _ = split(data);
    if let Ok(roster) = Roster::decode(1, data) {
        assert!(data.starts_with(&roster.encode().unwrap()));
    }
}

#[cfg(test)]
mod tests {
    use plymesh_proto::issuer::Invalid;

    use super::*;

    fn node(n: u16) -> NodeId {
        NodeId::from_bytes([n.to_be_bytes(); 16].concat().try_into().unwrap())
    }

    fn roster(count: u16) -> Roster {
        let range = Subnet::new("10.20.0.0".parse().unwrap(), 16).unwrap();
        let mut out = Roster::new(7, "home", node(0), range);
        let hosts = vec!["relay.example.com:443".into(), "192.0.2.1:443".into()];
        out.relays.push(NetworkRelay { node: node(1), hosts, token: Some("secret".into()) });
        let hosts = vec!["[2001:db8::1]:443".into()];
        out.relays.push(NetworkRelay { node: node(2), hosts, token: None });
        // In any order.
        for n in (0..count).rev() {
            let mut e = Entry::new(node(n), format!("machine-{n}"));
            let [a, b] = n.to_be_bytes();
            e.addresses = vec![[10, 20, a, b].into()];
            out.insert(e);
        }
        out
    }

    #[test]
    fn rosters_survive() {
        let key = NetworkKey::generate().unwrap();
        for count in [0, 1, 1000, MAX_MEMBERS as u16] {
            let mut all = roster(count);
            if let Some(e) = all.members.first_mut() {
                e.subnets.push(Subnet::new("192.168.8.0".parse().unwrap(), 24).unwrap());
                e.addresses.push("fd00::7".parse().unwrap());
            }
            let signed = all.sign(&key).unwrap();
            assert_eq!(Roster::verify(&signed, &key.id()), Ok(all));
        }
        let mut all = roster(3);
        assert_eq!(all.get(&node(2)).unwrap().name, "machine-2");
        assert_eq!(all.remove(&node(1)).unwrap().node, node(1));
        assert!(all.get(&node(1)).is_none() && all.remove(&node(1)).is_none());
        all.insert(Entry::new(node(2), "other"));
        assert_eq!((all.members.len(), &all.members[1].name[..]), (2, "other"));
    }

    #[test]
    fn every_byte_is_protected() {
        let (key, other) = (NetworkKey::generate().unwrap(), NetworkKey::generate().unwrap());
        let signed = roster(3).sign(&key).unwrap();
        for at in (0..signed.len()).filter(|at| at % 61 == 0 || *at > signed.len() - 200) {
            let mut bad = signed.clone();
            bad[at] ^= 1;
            assert!(Roster::verify(&bad, &key.id()).is_err(), "{at}");
        }
        for len in [0, 1, 40, signed.len() - 1] {
            assert!(Roster::verify(&signed[..len], &key.id()).is_err());
        }
        let wrong = Roster::verify(&signed, &other.id());
        assert_eq!(wrong, Err(Error::Certificate(Invalid::OtherIssuer)));
    }

    #[test]
    fn names_and_addresses_belong_to_one_member() {
        let key = NetworkKey::generate().unwrap();
        let fails = |change: fn(&mut Roster)| {
            let mut bad = roster(3);
            change(&mut bad);
            assert!(bad.sign(&key).is_err());
        };
        fails(|r| r.members[1].name = "machine-0".into());
        fails(|r| r.members[1].addresses = r.members[0].addresses.clone());
        fails(|r| r.members.swap(0, 1));
        fails(|r| r.name = "My home".into());
        fails(|r| r.members[2].addresses = vec!["10.0.0.1".parse().unwrap(); 5]);
        fails(|r| *r = roster(MAX_MEMBERS as u16 + 1));
        fails(|r| r.relays[1].node = r.relays[0].node);
        fails(|r| r.relays[0].hosts.clear());
        fails(|r| r.relays[0].hosts[0] = "x".repeat(256));
        fails(|r| r.relays[0].token = Some(String::new()));
        fails(|r| {
            r.relays =
                (0..9).map(|n| NetworkRelay { node: node(n), ..r.relays[0].clone() }).collect()
        });
        for good in ["a", "nas-2", "0", &"x".repeat(63)] {
            assert!(is_name(good), "{good}");
        }
        for bad in ["", "-a", "a-", "A", "a.b", "ä", "a b", &"x".repeat(64)] {
            assert!(!is_name(bad), "{bad}");
        }
    }

    #[test]
    fn additions_are_ignored_unless_they_are_required() {
        for (key, is_known) in [(1, true), (params::REQUIRED | 1, false)] {
            let mut content = roster(2).encode().unwrap();
            params::put(&mut content, key, b"more");
            assert_eq!(Roster::decode(7, &content).ok(), is_known.then(|| roster(2)));
        }
    }
}

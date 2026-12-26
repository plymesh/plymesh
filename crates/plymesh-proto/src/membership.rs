//! Networks: groups of nodes admitted by an administrator, without a central
//! server.
//!
//! Whoever holds the [`NetworkKey`] signs a certificate for each member. Members
//! show it to each other, and to relays, inside an established session. It names the
//! [`NodeId`] of the member, so it is useless to anyone else.
//!
//! Certificates expire. To remove a member earlier, the administrator signs a
//! [`RevocationList`], which any member may pass on.
//!
//! Both can end with [`params`] that later versions add.
//!
//! Times are seconds since the Unix epoch.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use zeroize::Zeroizing;

use crate::identity::{KeyPair, MLDSA_PK, MLDSA_SIG, NodeId, PublicKeys, Signatures, key_id};
use crate::wire::{Reader, Writer};
use crate::{Error, params};

/// Difference between the clocks of two nodes that is tolerated, in seconds.
pub const CLOCK_SKEW: u64 = 5 * 60;
pub const MAX_ADDRESSES: usize = 4;
pub const MAX_SUBNETS: usize = 32;
/// Most nodes on a revocation list. Entries are no longer needed once all
/// certificates they concern have expired.
pub const MAX_REVOKED: usize = 1000;

const VERSION: u8 = 0;
const SECRET_PREFIX: &str = "pnsecret1";
const CERTIFICATE: &[u8] = b"plymesh-member-v1";
const REVOCATION: &[u8] = b"plymesh-revocation-v1";
/// Signed by the network key itself. Leaves room for keys it delegates to.
const DIRECT: u8 = 0;

key_id! {
    /// Identifies a network by a hash of its public keys.
    ///
    /// The text form is `pn1` followed by lowercase base32 with a checksum.
    NetworkId, "pn1"
}

/// Why a certificate or revocation list with a valid signature is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    OtherNetwork,
    OtherNode,
    NotYetValid,
    Expired,
    Revoked,
    /// Its period of validity is empty.
    NeverValid,
}

/// The key of a network's administrator.
pub struct NetworkKey(KeyPair);

impl NetworkKey {
    pub fn generate() -> Result<Self, Error> {
        KeyPair::generate().map(Self)
    }

    /// Text form for storage. Anyone who has it can admit nodes to the network.
    pub fn to_secret_string(&self) -> Zeroizing<String> {
        self.0.to_text(SECRET_PREFIX)
    }

    pub fn from_secret_str(s: &str) -> Result<Self, Error> {
        KeyPair::from_text(SECRET_PREFIX, s).map(Self)
    }

    pub fn id(&self) -> NetworkId {
        network_id(&self.0.public)
    }

    /// Signs a certificate.
    pub fn admit(&self, member: &Member) -> Result<Vec<u8>, Error> {
        self.sign(CERTIFICATE, &member.encode()?)
    }

    pub fn revoke(&self, list: &RevocationList) -> Result<Vec<u8>, Error> {
        self.sign(REVOCATION, &list.encode()?)
    }

    pub(crate) fn sign(&self, label: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
        let sigs = self.0.sign(&signed_content(label, &self.id(), body))?;
        Ok(Writer::new()
            .u8(VERSION)
            .u8(DIRECT)
            .fixed(&self.0.public.ed25519)
            .fixed(&self.0.public.mldsa)
            .var(body)
            .fixed(&sigs.ed25519)
            .fixed(&sigs.mldsa)
            .finish())
    }
}

impl fmt::Debug for NetworkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetworkKey({})", self.id())
    }
}

impl NetworkId {
    /// The content of something that the network key has signed.
    pub(crate) fn open<'a>(&self, label: &[u8], signed: &'a [u8]) -> Result<&'a [u8], Error> {
        Envelope::decode(signed)?.verify(label, self)
    }
}

fn network_id(keys: &PublicKeys) -> NetworkId {
    NetworkId::from_bytes(keys.fingerprint(b"plymesh-network-id-v1"))
}

fn signed_content(label: &[u8], network: &NetworkId, body: &[u8]) -> Vec<u8> {
    Writer::new().var(label).u8(VERSION).u8(DIRECT).fixed(network.as_bytes()).var(body).finish()
}

struct Envelope<'a> {
    keys: PublicKeys,
    body: &'a [u8],
    sigs: Signatures,
}

impl<'a> Envelope<'a> {
    fn decode(buf: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        if r.u8()? != VERSION {
            return Err(Error::Decode("unsupported version"));
        }
        if r.u8()? != DIRECT {
            return Err(Error::Decode("unsupported issuer"));
        }
        let out = Self {
            keys: PublicKeys { ed25519: r.array()?, mldsa: r.array::<MLDSA_PK>()? },
            body: r.var(u16::MAX.into())?,
            sigs: Signatures { ed25519: r.array()?, mldsa: r.array::<MLDSA_SIG>()? },
        };
        r.finish()?;
        Ok(out)
    }

    fn verify(&self, label: &[u8], network: &NetworkId) -> Result<&'a [u8], Error> {
        // Without this, anyone could sign with keys of their own.
        if network_id(&self.keys) != *network {
            return Err(Error::Certificate(Invalid::OtherNetwork));
        }
        self.keys.verify(&signed_content(label, network, self.body), &self.sigs)?;
        Ok(self.body)
    }
}

/// The network a certificate or revocation list claims to be from. Only good for
/// finding out which network to verify it against.
pub fn claimed_network(signed: &[u8]) -> Result<NetworkId, Error> {
    Ok(network_id(&Envelope::decode(signed)?.keys))
}

/// A range of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Subnet {
    addr: IpAddr,
    prefix: u8,
}

impl Subnet {
    /// `addr` must not have bits set beyond the first `prefix`.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, Error> {
        let (bits, width) = to_bits(addr);
        let host_bits = width.checked_sub(prefix.into()).ok_or(Error::Decode("bad prefix"))?;
        if host_bits > 0 && bits << (128 - host_bits) != 0 {
            return Err(Error::Decode("subnet has host bits"));
        }
        Ok(Self { addr, prefix })
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        let ((a, width), (b, other)) = (to_bits(self.addr), to_bits(addr));
        let host_bits = width.saturating_sub(self.prefix.into());
        width == other && (host_bits == 128 || a >> host_bits == b >> host_bits)
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Subnet {
    type Err = Error;

    /// For example `192.168.1.0/24`.
    fn from_str(s: &str) -> Result<Self, Error> {
        let parts = s.split_once('/').and_then(|(ip, n)| Some((ip.parse().ok()?, n.parse().ok()?)));
        let (addr, prefix) = parts.ok_or(Error::Decode("not a subnet"))?;
        Self::new(addr, prefix)
    }
}

fn to_bits(addr: IpAddr) -> (u128, u32) {
    match addr {
        IpAddr::V4(a) => (u32::from(a).into(), 32),
        IpAddr::V6(a) => (a.into(), 128),
    }
}

/// What a certificate says about a member.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Member {
    pub node: NodeId,
    /// Must be higher for each new certificate of the same node. Revocation covers
    /// certificates up to a given one.
    pub serial: u64,
    pub not_before: u64,
    pub not_after: u64,
    /// Addresses of the node inside the network.
    pub addresses: Vec<IpAddr>,
    /// Further ranges the node may forward traffic for.
    pub subnets: Vec<Subnet>,
}

pub(crate) fn write_ip(w: Writer, ip: IpAddr) -> Writer {
    match ip {
        IpAddr::V4(ip) => w.u8(4).fixed(&ip.octets()),
        IpAddr::V6(ip) => w.u8(16).fixed(&ip.octets()),
    }
}

pub(crate) fn read_ip(r: &mut Reader<'_>) -> Result<IpAddr, Error> {
    match r.u8()? {
        4 => Ok(r.array::<4>()?.into()),
        16 => Ok(r.array::<16>()?.into()),
        _ => Err(Error::Decode("bad address length")),
    }
}

pub(crate) fn read_count(r: &mut Reader<'_>, max: usize) -> Result<usize, Error> {
    let n = usize::from(r.u8()?);
    if n > max { Err(Error::TooLarge) } else { Ok(n) }
}

impl Member {
    /// Without any addresses.
    pub fn new(node: NodeId, serial: u64, not_before: u64, not_after: u64) -> Self {
        let (addresses, subnets) = (Vec::new(), Vec::new());
        Self { node, serial, not_before, not_after, addresses, subnets }
    }

    fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.addresses.len() > MAX_ADDRESSES || self.subnets.len() > MAX_SUBNETS {
            return Err(Error::TooLarge);
        }
        if self.not_before >= self.not_after {
            return Err(Error::Certificate(Invalid::NeverValid));
        }
        let mut w = Writer::new()
            .fixed(self.node.as_bytes())
            .u64(self.serial)
            .u64(self.not_before)
            .u64(self.not_after)
            .u8(self.addresses.len() as u8);
        for ip in &self.addresses {
            w = write_ip(w, *ip);
        }
        w = w.u8(self.subnets.len() as u8);
        for s in &self.subnets {
            w = write_ip(w, s.addr).u8(s.prefix);
        }
        Ok(w.finish())
    }

    fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let (node, serial) = (NodeId::from_bytes(r.array()?), r.u64()?);
        let (not_before, not_after) = (r.u64()?, r.u64()?);
        let n = read_count(&mut r, MAX_ADDRESSES)?;
        let addresses = (0..n).map(|_| read_ip(&mut r)).collect::<Result<_, _>>()?;
        let n = read_count(&mut r, MAX_SUBNETS)?;
        let subnets =
            (0..n).map(|_| Subnet::new(read_ip(&mut r)?, r.u8()?)).collect::<Result<_, Error>>()?;
        params::check(r.rest())?;
        Ok(Self { node, serial, not_before, not_after, addresses, subnets })
    }

    /// Like [`verify`](Self::verify), but the certificate may have expired or been revoked. This
    /// is for a node's own one, and for renewing those of others.
    pub fn open(certificate: &[u8], network: &NetworkId, holder: &NodeId) -> Result<Self, Error> {
        let member = Self::decode(network.open(CERTIFICATE, certificate)?)?;
        match member.node == *holder {
            true => Ok(member),
            false => Err(Error::Certificate(Invalid::OtherNode)),
        }
    }

    /// Whether the certificate is within its period of validity.
    pub fn check_time(&self, now: u64) -> Result<(), Error> {
        if now.saturating_add(CLOCK_SKEW) < self.not_before {
            return Err(Error::Certificate(Invalid::NotYetValid));
        }
        if now >= self.expires() {
            return Err(Error::Certificate(Invalid::Expired));
        }
        Ok(())
    }

    /// When to stop accepting the certificate.
    pub fn expires(&self) -> u64 {
        self.not_after.saturating_add(CLOCK_SKEW)
    }

    /// Checks everything about a certificate: that the key of `network` signed it for
    /// `holder`, whose identity a handshake must have proven, that it is valid `now`,
    /// and that it is not on `revoked`, the newest list known for this network.
    pub fn verify(
        certificate: &[u8],
        network: &NetworkId,
        holder: &NodeId,
        revoked: Option<&RevocationList>,
        now: u64,
    ) -> Result<Self, Error> {
        let member = Self::open(certificate, network, holder)?;
        member.check_time(now)?;
        if revoked.is_some_and(|list| list.covers(&member.node, member.serial)) {
            return Err(Error::Certificate(Invalid::Revoked));
        }
        Ok(member)
    }
}

/// Nodes whose certificates must no longer be accepted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct RevocationList {
    /// Increases with every list. Only a list with a higher number replaces another.
    pub sequence: u64,
    /// For each node, the highest serial number that is revoked.
    pub revoked: BTreeMap<NodeId, u64>,
}

impl RevocationList {
    pub fn new(sequence: u64, revoked: BTreeMap<NodeId, u64>) -> Self {
        Self { sequence, revoked }
    }

    pub fn covers(&self, node: &NodeId, serial: u64) -> bool {
        self.revoked.get(node).is_some_and(|last| serial <= *last)
    }

    /// Verifies a signed list. The caller must keep the one with the highest
    /// [`sequence`](Self::sequence), and never go back to an older one.
    pub fn verify(signed: &[u8], network: &NetworkId) -> Result<Self, Error> {
        Self::decode(network.open(REVOCATION, signed)?)
    }

    fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.revoked.len() > MAX_REVOKED {
            return Err(Error::TooLarge);
        }
        let w = Writer::new().u64(self.sequence).u16(self.revoked.len() as u16);
        Ok(self.revoked.iter().fold(w, |w, (id, n)| w.fixed(id.as_bytes()).u64(*n)).finish())
    }

    fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let (sequence, count) = (r.u64()?, r.u16()?);
        if usize::from(count) > MAX_REVOKED {
            return Err(Error::TooLarge);
        }
        let mut revoked = BTreeMap::new();
        for _ in 0..count {
            let id = NodeId::from_bytes(r.array()?);
            if revoked.last_key_value().is_some_and(|(last, _)| *last >= id) {
                return Err(Error::Decode("not sorted"));
            }
            revoked.insert(id, r.u64()?);
        }
        params::check(r.rest())?;
        Ok(Self { sequence, revoked })
    }
}

#[cfg(fuzzing)]
pub(crate) fn fuzz_bodies(data: &[u8]) {
    if let Ok(m) = Member::decode(data)
        && let Ok(encoded) = m.encode()
    {
        assert!(data.starts_with(&encoded));
    }
    if let Ok(list) = RevocationList::decode(data) {
        assert!(data.starts_with(&list.encode().unwrap()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn node(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn member(n: u8) -> Member {
        Member {
            node: node(n),
            serial: 5,
            not_before: NOW - 1000,
            not_after: NOW + 1000,
            addresses: vec!["10.1.0.7".parse().unwrap(), "fd00::7".parse().unwrap()],
            subnets: vec![Subnet::new("192.168.8.0".parse().unwrap(), 24).unwrap()],
        }
    }

    fn denied<T: fmt::Debug>(r: Result<T, Error>, reason: Invalid) {
        assert_eq!(r.unwrap_err(), Error::Certificate(reason));
    }

    #[test]
    fn valid_certificates_are_accepted() {
        let key = NetworkKey::generate().unwrap();
        let cert = key.admit(&member(1)).unwrap();
        assert_eq!(claimed_network(&cert), Ok(key.id()));
        assert_eq!(Member::verify(&cert, &key.id(), &node(1), None, NOW), Ok(member(1)));
        let restored = NetworkKey::from_secret_str(&key.to_secret_string()).unwrap();
        assert_eq!(restored.id(), key.id());
        assert_eq!(key.id().to_string().parse::<NetworkId>(), Ok(key.id()));
        assert!(key.id().to_string().parse::<NodeId>().is_err());
    }

    /// Later versions can say more, without old ones refusing everything.
    #[test]
    fn additions_are_ignored_unless_they_are_required() {
        let key = NetworkKey::generate().unwrap();
        let with = |mut body: Vec<u8>, last: u16| {
            params::put(&mut body, 1, b"name=alice");
            params::put(&mut body, last, b"more");
            body
        };
        let list = RevocationList::new(7, [(node(3), 1)].into());
        for (last, is_known) in
            [(2, true), (params::PRIVATE, true), (params::REQUIRED, false), (u16::MAX, false)]
        {
            let cert = key.sign(CERTIFICATE, &with(member(1).encode().unwrap(), last)).unwrap();
            let read = Member::verify(&cert, &key.id(), &node(1), None, NOW);
            assert_eq!(read.ok(), is_known.then(|| member(1)), "{last}");
            let signed = key.sign(REVOCATION, &with(list.encode().unwrap(), last)).unwrap();
            let read = RevocationList::verify(&signed, &key.id());
            assert_eq!(read.ok(), is_known.then(|| list.clone()), "{last}");
        }
    }

    #[test]
    fn certificates_are_bound_to_node_and_network() {
        let (key, other) = (NetworkKey::generate().unwrap(), NetworkKey::generate().unwrap());
        let cert = key.admit(&member(1)).unwrap();
        denied(Member::verify(&cert, &key.id(), &node(2), None, NOW), Invalid::OtherNode);
        denied(Member::verify(&cert, &other.id(), &node(1), None, NOW), Invalid::OtherNetwork);
        // The keys of the wanted network, but a signature by someone else.
        let mut forged = other.admit(&member(1)).unwrap();
        let keys = 2..2 + 32 + MLDSA_PK;
        forged[keys.clone()].copy_from_slice(&cert[keys]);
        assert_eq!(
            Member::verify(&forged, &key.id(), &node(1), None, NOW),
            Err(Error::BadEd25519Signature)
        );
    }

    #[test]
    fn every_byte_is_protected() {
        let key = NetworkKey::generate().unwrap();
        let cert = key.admit(&member(1)).unwrap();
        for at in (0..cert.len()).filter(|at| at % 61 == 0 || (1986..2100).contains(at)) {
            let mut bad = cert.clone();
            bad[at] ^= 1;
            assert!(Member::verify(&bad, &key.id(), &node(1), None, NOW).is_err(), "{at}");
        }
        for len in [0, 1, 40, 2000, cert.len() - 1] {
            assert!(Member::verify(&cert[..len], &key.id(), &node(1), None, NOW).is_err());
        }
        let mut last = cert.clone();
        *last.last_mut().unwrap() ^= 1;
        assert_eq!(
            Member::verify(&last, &key.id(), &node(1), None, NOW),
            Err(Error::BadMlDsaSignature)
        );
    }

    #[test]
    fn validity_period_is_enforced() {
        let key = NetworkKey::generate().unwrap();
        let m = member(1);
        let cert = key.admit(&m).unwrap();
        let at = |now| Member::verify(&cert, &key.id(), &node(1), None, now);
        denied(at(m.not_before - CLOCK_SKEW - 1), Invalid::NotYetValid);
        assert!(at(m.not_before - CLOCK_SKEW).is_ok());
        assert!(at(m.expires() - 1).is_ok());
        denied(at(m.expires()), Invalid::Expired);
        denied(key.admit(&Member { not_after: m.not_before, ..m }), Invalid::NeverValid);
    }

    #[test]
    fn revocation_covers_old_certificates_only() {
        let key = NetworkKey::generate().unwrap();
        let list = RevocationList { sequence: 1, revoked: [(node(1), 5), (node(3), 1)].into() };
        let list = RevocationList::verify(&key.revoke(&list).unwrap(), &key.id()).unwrap();
        let check = |m: &Member| {
            let cert = key.admit(m).unwrap();
            Member::verify(&cert, &key.id(), &m.node, Some(&list), NOW)
        };
        denied(check(&member(1)), Invalid::Revoked);
        assert!(check(&member(2)).is_ok());
        assert!(check(&Member { serial: 6, ..member(1) }).is_ok(), "admitted again");
    }

    #[test]
    fn signatures_are_not_interchangeable() {
        let key = NetworkKey::generate().unwrap();
        let other = NetworkKey::generate().unwrap();
        let list = RevocationList { sequence: 1, revoked: [(node(1), 5)].into() };
        let signed = key.revoke(&list).unwrap();
        denied(RevocationList::verify(&signed, &other.id()), Invalid::OtherNetwork);
        assert!(Member::verify(&signed, &key.id(), &node(1), None, NOW).is_err());
        let cert = key.admit(&member(1)).unwrap();
        assert_eq!(RevocationList::verify(&cert, &key.id()), Err(Error::BadEd25519Signature));
    }

    #[test]
    fn limits_are_enforced() {
        let key = NetworkKey::generate().unwrap();
        let revoked = |n: u16| {
            let id =
                |n: u16| NodeId::from_bytes([n.to_be_bytes(); 16].concat().try_into().unwrap());
            RevocationList { sequence: 1, revoked: (0..n).map(|n| (id(n), 1)).collect() }
        };
        let full = revoked(MAX_REVOKED as u16);
        assert_eq!(RevocationList::verify(&key.revoke(&full).unwrap(), &key.id()), Ok(full));
        assert_eq!(key.revoke(&revoked(MAX_REVOKED as u16 + 1)), Err(Error::TooLarge));
        let addresses = vec!["10.0.0.1".parse().unwrap(); MAX_ADDRESSES + 1];
        assert_eq!(key.admit(&Member { addresses, ..member(1) }), Err(Error::TooLarge));
    }

    #[test]
    fn subnets() {
        let net = |a: &str, p| Subnet::new(a.parse().unwrap(), p);
        assert!(net("10.0.0.1", 24).is_err());
        assert!(net("10.0.0.0", 33).is_err() && net("::", 129).is_err());
        assert!(net("::1", 0).is_err() && net("0.0.0.1", 0).is_err());
        let contains = |n: Subnet, a: &str| n.contains(a.parse().unwrap());
        let lan = net("10.0.1.0", 24).unwrap();
        assert!(contains(lan, "10.0.1.255") && !contains(lan, "10.0.2.0"));
        assert!(!contains(lan, "::a00:101"));
        assert!(contains(net("0.0.0.0", 0).unwrap(), "255.1.1.1"));
        assert!(contains(net("::", 0).unwrap(), "ffff::1"));
        assert!(!contains(net("::", 0).unwrap(), "1.1.1.1"));
        let host = net("10.0.0.1", 32).unwrap();
        assert!(contains(host, "10.0.0.1") && !contains(host, "10.0.0.2"));
        for text in ["10.0.1.0/24", "10.0.0.1/32", "::/0", "fd00::/64"] {
            assert_eq!(text.parse::<Subnet>().unwrap().to_string(), text);
        }
        for bad in ["", "10.0.1.0", "10.0.1.0/", "10.0.1.1/24", "10.0.1.0/33", "x/24"] {
            assert!(bad.parse::<Subnet>().is_err(), "{bad}");
        }
    }
}

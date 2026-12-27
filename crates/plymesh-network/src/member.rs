//! Certificates of members.

use std::net::IpAddr;

use plymesh_proto::identity::NodeId;
use plymesh_proto::issuer::{CLOCK_SKEW, Invalid, RevocationList, check_time};
use plymesh_proto::wire::{Reader, Writer};
use plymesh_proto::{Error, params};

use crate::{NetworkId, NetworkKey, Subnet};

pub const MAX_ADDRESSES: usize = 4;
pub const MAX_SUBNETS: usize = 32;

const CERTIFICATE: &[u8] = b"plymesh-member-v1";

/// What a certificate says about a member.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Member {
    pub node: NodeId,
    /// Must be higher for each new certificate of the same node, and the same as that of the
    /// [`Permit`](plymesh_proto::issuer::Permit) that comes with it. So one revocation list
    /// covers both.
    pub serial: u64,
    pub not_before: u64,
    pub not_after: u64,
    /// Addresses of the node inside the network.
    pub addresses: Vec<IpAddr>,
    /// Further ranges the node may forward traffic for.
    pub subnets: Vec<Subnet>,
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
            w = w.ip(*ip);
        }
        w = w.u8(self.subnets.len() as u8);
        for s in &self.subnets {
            w = w.ip(s.addr()).u8(s.prefix());
        }
        Ok(w.finish())
    }

    fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let (node, serial) = (NodeId::from_bytes(r.array()?), r.u64()?);
        let (not_before, not_after) = (r.u64()?, r.u64()?);
        let n = r.count(MAX_ADDRESSES)?;
        let addresses = (0..n).map(|_| r.ip()).collect::<Result<_, _>>()?;
        let n = r.count(MAX_SUBNETS)?;
        let subnets =
            (0..n).map(|_| Subnet::new(r.ip()?, r.u8()?)).collect::<Result<_, Error>>()?;
        params::check(r.rest())?;
        Ok(Self { node, serial, not_before, not_after, addresses, subnets })
    }

    pub fn sign(&self, key: &NetworkKey) -> Result<Vec<u8>, Error> {
        key.sign(CERTIFICATE, &self.encode()?)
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
        check_time(self.not_before, self.not_after, now)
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

#[cfg(fuzzing)]
pub(crate) fn fuzz(data: &[u8]) {
    if let Ok(m) = Member::decode(data)
        && let Ok(encoded) = m.encode()
    {
        assert!(data.starts_with(&encoded));
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use plymesh_proto::issuer::Permit;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn node(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn member(n: u8) -> Member {
        Member {
            addresses: vec!["10.1.0.7".parse().unwrap(), "fd00::7".parse().unwrap()],
            subnets: vec!["192.168.8.0/24".parse().unwrap()],
            ..Member::new(node(n), 5, NOW - 1000, NOW + 1000)
        }
    }

    fn denied<T: fmt::Debug>(r: Result<T, Error>, reason: Invalid) {
        assert_eq!(r.unwrap_err(), Error::Certificate(reason));
    }

    #[test]
    fn certificates_are_checked() {
        let (key, other) = (NetworkKey::generate().unwrap(), NetworkKey::generate().unwrap());
        let m = member(1);
        let cert = m.sign(&key).unwrap();
        let verify = |network: &NetworkId, holder, now| {
            Member::verify(&cert, network, &node(holder), None, now)
        };
        assert_eq!(verify(&key.id(), 1, NOW), Ok(m.clone()));
        denied(verify(&key.id(), 2, NOW), Invalid::OtherNode);
        denied(verify(&other.id(), 1, NOW), Invalid::OtherIssuer);
        denied(verify(&key.id(), 1, m.not_before - CLOCK_SKEW - 1), Invalid::NotYetValid);
        assert!(verify(&key.id(), 1, m.expires() - 1).is_ok());
        denied(verify(&key.id(), 1, m.expires()), Invalid::Expired);
        denied(Member { not_after: m.not_before, ..m }.sign(&key), Invalid::NeverValid);
        for at in (0..cert.len()).filter(|at| at % 61 == 0 || (1986..2100).contains(at)) {
            let mut bad = cert.clone();
            bad[at] ^= 1;
            assert!(Member::verify(&bad, &key.id(), &node(1), None, NOW).is_err(), "{at}");
        }
    }

    #[test]
    fn revocation_covers_old_certificates_only() {
        let key = NetworkKey::generate().unwrap();
        let list = RevocationList::new(1, [(node(1), 5), (node(3), 1)].into());
        let check = |m: &Member| {
            Member::verify(&m.sign(&key).unwrap(), &key.id(), &m.node, Some(&list), NOW)
        };
        denied(check(&member(1)), Invalid::Revoked);
        assert!(check(&member(2)).is_ok());
        assert!(check(&Member { serial: 6, ..member(1) }).is_ok(), "admitted again");
    }

    /// Relays only get permits, so nothing can be used as both.
    #[test]
    fn certificates_and_permits_are_not_interchangeable() {
        let key = NetworkKey::generate().unwrap();
        let permit = Permit::new(node(1), 5, NOW - 1000, NOW + 1000);
        let permit = key.permit(&permit).unwrap();
        assert!(Permit::verify(&permit, &key.id(), &node(1), None, NOW).is_ok());
        assert!(Member::verify(&permit, &key.id(), &node(1), None, NOW).is_err());
        let cert = member(1).sign(&key).unwrap();
        assert!(Permit::verify(&cert, &key.id(), &node(1), None, NOW).is_err());
    }

    /// Later versions can say more, without old ones refusing everything.
    #[test]
    fn additions_are_ignored_unless_they_are_required() {
        for (last, is_known) in [(2, true), (params::REQUIRED, false)] {
            let mut body = member(1).encode().unwrap();
            params::put(&mut body, 1, b"name=alice");
            params::put(&mut body, last, b"more");
            assert_eq!(Member::decode(&body).ok(), is_known.then(|| member(1)), "{last}");
        }
    }

    #[test]
    fn limits_are_enforced() {
        let key = NetworkKey::generate().unwrap();
        let addresses = vec!["10.0.0.1".parse().unwrap(); MAX_ADDRESSES + 1];
        assert_eq!(Member { addresses, ..member(1) }.sign(&key), Err(Error::TooLarge));
    }
}

//! Groups of nodes that may use the same relays, decided by whoever holds a key.
//!
//! The holder of an [`IssuerKey`] signs a [`Permit`] for each node, which shows it to relays
//! inside an established session. It names the [`NodeId`] of the node, so it is useless to
//! anyone else. Relays only need the [`IssuerId`]. They connect nodes that have permits from the
//! same issuer with each other.
//!
//! Permits expire. To exclude a node earlier, the issuer signs a [`RevocationList`], which any
//! node may pass on.
//!
//! The same key can sign anything else that starts with a label of its own, see
//! [`IssuerKey::sign`]. Everything can end with [`params`] that later versions add.
//!
//! Times are seconds since the Unix epoch.

use std::collections::BTreeMap;
use std::fmt;

use zeroize::Zeroizing;

use crate::control::read_flag;
use crate::identity::{KeyPair, MLDSA_PK, MLDSA_SIG, NodeId, PublicKeys, Signatures, key_id};
use crate::wire::{Reader, Writer};
use crate::{Error, params};

/// Difference between the clocks of two nodes that is tolerated, in seconds.
pub const CLOCK_SKEW: u64 = 5 * 60;
/// Most nodes on a revocation list. Entries are no longer needed once everything they concern
/// has expired.
pub const MAX_REVOKED: usize = 1000;

const VERSION: u8 = 0;
const SECRET_PREFIX: &str = "pnsecret1";
const PERMIT: &[u8] = b"plymesh-permit-v1";
const REVOCATION: &[u8] = b"plymesh-revocation-v1";
/// Signed by the key itself. Leaves room for keys it delegates to.
const DIRECT: u8 = 0;

key_id! {
    /// Identifies an issuer by a hash of its public keys.
    ///
    /// The text form is `pn1` followed by lowercase base32 with a checksum.
    IssuerId, "pn1"
}

/// Why something with a valid signature is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    OtherIssuer,
    OtherNode,
    NotYetValid,
    Expired,
    Revoked,
    /// Its period of validity is empty.
    NeverValid,
}

/// The key that decides who belongs to a group.
pub struct IssuerKey(KeyPair);

impl IssuerKey {
    pub fn generate() -> Result<Self, Error> {
        KeyPair::generate().map(Self)
    }

    /// Text form for storage. Anyone who has it can admit nodes.
    pub fn to_secret_string(&self) -> Zeroizing<String> {
        self.0.to_text(SECRET_PREFIX)
    }

    pub fn from_secret_str(s: &str) -> Result<Self, Error> {
        KeyPair::from_text(SECRET_PREFIX, s).map(Self)
    }

    pub fn id(&self) -> IssuerId {
        issuer_id(&self.0.public)
    }

    pub fn permit(&self, permit: &Permit) -> Result<Vec<u8>, Error> {
        self.sign(PERMIT, &permit.encode()?)
    }

    pub fn revoke(&self, list: &RevocationList) -> Result<Vec<u8>, Error> {
        self.sign(REVOCATION, &list.encode()?)
    }

    /// Signs anything else. The label says what it is, so that nothing can be passed off as
    /// something of another kind. The content can have up to 65535 bytes.
    pub fn sign(&self, label: &[u8], content: &[u8]) -> Result<Vec<u8>, Error> {
        if content.len() > u16::MAX.into() {
            return Err(Error::TooLarge);
        }
        let sigs = self.0.sign(&signed_content(label, &self.id(), content))?;
        Ok(Writer::new()
            .u8(VERSION)
            .u8(DIRECT)
            .fixed(&self.0.public.ed25519)
            .fixed(&self.0.public.mldsa)
            .var(content)
            .fixed(&sigs.ed25519)
            .fixed(&sigs.mldsa)
            .finish())
    }
}

impl fmt::Debug for IssuerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IssuerKey({})", self.id())
    }
}

impl IssuerId {
    /// The content of something that the key has signed with this label.
    pub fn open<'a>(&self, label: &[u8], signed: &'a [u8]) -> Result<&'a [u8], Error> {
        Envelope::decode(signed)?.verify(label, self)
    }
}

fn issuer_id(keys: &PublicKeys) -> IssuerId {
    IssuerId::from_bytes(keys.fingerprint(b"plymesh-network-id-v1"))
}

fn signed_content(label: &[u8], issuer: &IssuerId, content: &[u8]) -> Vec<u8> {
    Writer::new().var(label).u8(VERSION).u8(DIRECT).fixed(issuer.as_bytes()).var(content).finish()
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

    fn verify(&self, label: &[u8], issuer: &IssuerId) -> Result<&'a [u8], Error> {
        // Without this, anyone could sign with keys of their own.
        if issuer_id(&self.keys) != *issuer {
            return Err(Error::Certificate(Invalid::OtherIssuer));
        }
        self.keys.verify(&signed_content(label, issuer, self.body), &self.sigs)?;
        Ok(self.body)
    }
}

/// Who claims to have signed something. Only good for finding out whom to verify it against.
pub fn claimed_issuer(signed: &[u8]) -> Result<IssuerId, Error> {
    Ok(issuer_id(&Envelope::decode(signed)?.keys))
}

/// Whether something is within its period of validity.
pub fn check_time(not_before: u64, not_after: u64, now: u64) -> Result<(), Error> {
    if now.saturating_add(CLOCK_SKEW) < not_before {
        return Err(Error::Certificate(Invalid::NotYetValid));
    }
    if now >= not_after.saturating_add(CLOCK_SKEW) {
        return Err(Error::Certificate(Invalid::Expired));
    }
    Ok(())
}

/// What an issuer allows a node. It says nothing about what the node does.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Permit {
    pub node: NodeId,
    /// Must be higher for each new permit of the same node. Revocation covers those up to a
    /// given one.
    pub serial: u64,
    pub not_before: u64,
    pub not_after: u64,
    /// The node may let nodes without any permit reach it, see
    /// [`ToRelay::Host`](crate::control::ToRelay::Host).
    pub may_host: bool,
}

impl Permit {
    /// For a node that may not have guests.
    pub fn new(node: NodeId, serial: u64, not_before: u64, not_after: u64) -> Self {
        Self { node, serial, not_before, not_after, may_host: false }
    }

    fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.not_before >= self.not_after {
            return Err(Error::Certificate(Invalid::NeverValid));
        }
        Ok(Writer::new()
            .fixed(self.node.as_bytes())
            .u64(self.serial)
            .u64(self.not_before)
            .u64(self.not_after)
            .u8(self.may_host.into())
            .finish())
    }

    fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let (node, serial) = (NodeId::from_bytes(r.array()?), r.u64()?);
        let (not_before, not_after, may_host) = (r.u64()?, r.u64()?, read_flag(&mut r)?);
        params::check(r.rest())?;
        Ok(Self { node, serial, not_before, not_after, may_host })
    }

    /// When to stop accepting the permit.
    pub fn expires(&self) -> u64 {
        self.not_after.saturating_add(CLOCK_SKEW)
    }

    /// Checks everything about a permit: that the key of `issuer` signed it for `holder`, whose
    /// identity a handshake must have proven, that it is valid `now`, and that it is not on
    /// `revoked`, the newest list known from this issuer.
    pub fn verify(
        signed: &[u8],
        issuer: &IssuerId,
        holder: &NodeId,
        revoked: Option<&RevocationList>,
        now: u64,
    ) -> Result<Self, Error> {
        let permit = Self::decode(issuer.open(PERMIT, signed)?)?;
        if permit.node != *holder {
            return Err(Error::Certificate(Invalid::OtherNode));
        }
        check_time(permit.not_before, permit.not_after, now)?;
        if revoked.is_some_and(|list| list.covers(&permit.node, permit.serial)) {
            return Err(Error::Certificate(Invalid::Revoked));
        }
        Ok(permit)
    }
}

/// Nodes whose permits, and whatever else has a serial number, must no longer be accepted.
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
    pub fn verify(signed: &[u8], issuer: &IssuerId) -> Result<Self, Error> {
        Self::decode(issuer.open(REVOCATION, signed)?)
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
    if let Ok(p) = Permit::decode(data)
        && let Ok(encoded) = p.encode()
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

    fn permit(n: u8) -> Permit {
        Permit { may_host: n == 1, ..Permit::new(node(n), 5, NOW - 1000, NOW + 1000) }
    }

    fn denied<T: fmt::Debug>(r: Result<T, Error>, reason: Invalid) {
        assert_eq!(r.unwrap_err(), Error::Certificate(reason));
    }

    #[test]
    fn valid_permits_are_accepted() {
        let key = IssuerKey::generate().unwrap();
        for n in [1, 2] {
            let signed = key.permit(&permit(n)).unwrap();
            assert_eq!(claimed_issuer(&signed), Ok(key.id()));
            assert_eq!(Permit::verify(&signed, &key.id(), &node(n), None, NOW), Ok(permit(n)));
        }
        let restored = IssuerKey::from_secret_str(&key.to_secret_string()).unwrap();
        assert_eq!(restored.id(), key.id());
        assert_eq!(key.id().to_string().parse::<IssuerId>(), Ok(key.id()));
        assert!(key.id().to_string().parse::<NodeId>().is_err());
    }

    /// Later versions can say more, without old ones refusing everything.
    #[test]
    fn additions_are_ignored_unless_they_are_required() {
        let key = IssuerKey::generate().unwrap();
        let with = |mut body: Vec<u8>, last: u16| {
            params::put(&mut body, 1, b"rate=5");
            params::put(&mut body, last, b"more");
            body
        };
        let list = RevocationList::new(7, [(node(3), 1)].into());
        for (last, is_known) in
            [(2, true), (params::PRIVATE, true), (params::REQUIRED, false), (u16::MAX, false)]
        {
            let signed = key.sign(PERMIT, &with(permit(1).encode().unwrap(), last)).unwrap();
            let read = Permit::verify(&signed, &key.id(), &node(1), None, NOW);
            assert_eq!(read.ok(), is_known.then(|| permit(1)), "{last}");
            let signed = key.sign(REVOCATION, &with(list.encode().unwrap(), last)).unwrap();
            let read = RevocationList::verify(&signed, &key.id());
            assert_eq!(read.ok(), is_known.then(|| list.clone()), "{last}");
        }
    }

    #[test]
    fn permits_are_bound_to_node_and_issuer() {
        let (key, other) = (IssuerKey::generate().unwrap(), IssuerKey::generate().unwrap());
        let signed = key.permit(&permit(1)).unwrap();
        denied(Permit::verify(&signed, &key.id(), &node(2), None, NOW), Invalid::OtherNode);
        denied(Permit::verify(&signed, &other.id(), &node(1), None, NOW), Invalid::OtherIssuer);
        // The keys of the wanted issuer, but a signature by someone else.
        let mut forged = other.permit(&permit(1)).unwrap();
        let keys = 2..2 + 32 + MLDSA_PK;
        forged[keys.clone()].copy_from_slice(&signed[keys]);
        assert_eq!(
            Permit::verify(&forged, &key.id(), &node(1), None, NOW),
            Err(Error::BadEd25519Signature)
        );
    }

    #[test]
    fn every_byte_is_protected() {
        let key = IssuerKey::generate().unwrap();
        let signed = key.permit(&permit(1)).unwrap();
        for at in (0..signed.len()).filter(|at| at % 61 == 0 || (1986..2060).contains(at)) {
            let mut bad = signed.clone();
            bad[at] ^= 1;
            assert!(Permit::verify(&bad, &key.id(), &node(1), None, NOW).is_err(), "{at}");
        }
        for len in [0, 1, 40, 2000, signed.len() - 1] {
            assert!(Permit::verify(&signed[..len], &key.id(), &node(1), None, NOW).is_err());
        }
        let mut last = signed.clone();
        *last.last_mut().unwrap() ^= 1;
        assert_eq!(
            Permit::verify(&last, &key.id(), &node(1), None, NOW),
            Err(Error::BadMlDsaSignature)
        );
    }

    #[test]
    fn validity_period_is_enforced() {
        let key = IssuerKey::generate().unwrap();
        let p = permit(1);
        let signed = key.permit(&p).unwrap();
        let at = |now| Permit::verify(&signed, &key.id(), &node(1), None, now);
        denied(at(p.not_before - CLOCK_SKEW - 1), Invalid::NotYetValid);
        assert!(at(p.not_before - CLOCK_SKEW).is_ok());
        assert!(at(p.expires() - 1).is_ok());
        denied(at(p.expires()), Invalid::Expired);
        denied(key.permit(&Permit { not_after: p.not_before, ..p }), Invalid::NeverValid);
    }

    #[test]
    fn revocation_covers_old_permits_only() {
        let key = IssuerKey::generate().unwrap();
        let list = RevocationList { sequence: 1, revoked: [(node(1), 5), (node(3), 1)].into() };
        let list = RevocationList::verify(&key.revoke(&list).unwrap(), &key.id()).unwrap();
        let check = |p: &Permit| {
            Permit::verify(&key.permit(p).unwrap(), &key.id(), &p.node, Some(&list), NOW)
        };
        denied(check(&permit(1)), Invalid::Revoked);
        assert!(check(&permit(2)).is_ok());
        assert!(check(&Permit { serial: 6, ..permit(1) }).is_ok(), "admitted again");
    }

    #[test]
    fn signatures_are_not_interchangeable() {
        let key = IssuerKey::generate().unwrap();
        let other = IssuerKey::generate().unwrap();
        let list = RevocationList { sequence: 1, revoked: [(node(1), 5)].into() };
        let signed = key.revoke(&list).unwrap();
        denied(RevocationList::verify(&signed, &other.id()), Invalid::OtherIssuer);
        assert!(Permit::verify(&signed, &key.id(), &node(1), None, NOW).is_err());
        let permit = key.permit(&permit(1)).unwrap();
        assert_eq!(RevocationList::verify(&permit, &key.id()), Err(Error::BadEd25519Signature));
        let more = key.sign(b"test", b"content").unwrap();
        assert_eq!(key.id().open(b"test", &more), Ok(&b"content"[..]));
        assert_eq!(key.id().open(b"text", &more), Err(Error::BadEd25519Signature));
    }

    #[test]
    fn limits_are_enforced() {
        let key = IssuerKey::generate().unwrap();
        let revoked = |n: u16| {
            let id =
                |n: u16| NodeId::from_bytes([n.to_be_bytes(); 16].concat().try_into().unwrap());
            RevocationList { sequence: 1, revoked: (0..n).map(|n| (id(n), 1)).collect() }
        };
        let full = revoked(MAX_REVOKED as u16);
        assert_eq!(RevocationList::verify(&key.revoke(&full).unwrap(), &key.id()), Ok(full));
        assert_eq!(key.revoke(&revoked(MAX_REVOKED as u16 + 1)), Err(Error::TooLarge));
        assert_eq!(key.sign(b"test", &[0; 65536]), Err(Error::TooLarge));
    }
}

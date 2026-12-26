//! Node identity: an Ed25519 and an ML-DSA-65 key that always sign together.

use std::fmt;

use aws_lc_rs::digest::{Context, SHA256, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::fill;
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair,
    UnparsedPublicKey,
};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::packet::RelayAddress;
use crate::wire::Writer;

/// Suite 1: Ed25519 + ML-DSA-65.
pub(crate) const SUITE: u16 = 1;
pub(crate) const ED25519_PK: usize = 32;
pub(crate) const ED25519_SIG: usize = 64;
pub(crate) const MLDSA_PK: usize = 1952;
pub(crate) const MLDSA_SIG: usize = 3309;
const SEED: usize = 32;

const SECRET_PREFIX: &str = "pmsecret1";

/// Defines an identifier that is a hash of public keys, with a text form.
macro_rules! key_id {
    ($(#[$doc:meta])* $name:ident, $prefix:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&$crate::identity::encode_text($prefix, &self.0))
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(self, f)
            }
        }

        impl std::str::FromStr for $name {
            type Err = $crate::Error;

            fn from_str(s: &str) -> Result<Self, $crate::Error> {
                Ok(Self(*$crate::identity::decode_text::<32>($prefix, s)?))
            }
        }
    };
}
pub(crate) use key_id;

key_id! {
    /// Identifies a node by a hash of its public keys.
    ///
    /// The text form is `pm1` followed by lowercase base32 with a checksum.
    NodeId, "pm1"
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PublicKeys {
    pub ed25519: [u8; ED25519_PK],
    pub mldsa: [u8; MLDSA_PK],
}

impl PublicKeys {
    pub fn node_id(&self) -> NodeId {
        NodeId(self.fingerprint(b"plymesh-node-id-v1"))
    }

    pub fn fingerprint(&self, label: &[u8]) -> [u8; 32] {
        let mut h = Context::new(&SHA256);
        h.update(label);
        h.update(&SUITE.to_be_bytes());
        h.update(&self.ed25519);
        h.update(digest(&SHA256, &self.mldsa).as_ref());
        h.finish().as_ref().try_into().expect("SHA-256 is 32 bytes")
    }

    /// Both signatures must be valid.
    pub fn verify(&self, msg: &[u8], sigs: &Signatures) -> Result<(), Error> {
        UnparsedPublicKey::new(&ED25519, &self.ed25519)
            .verify(msg, &sigs.ed25519)
            .map_err(|_| Error::BadEd25519Signature)?;
        UnparsedPublicKey::new(&ML_DSA_65, &self.mldsa)
            .verify(msg, &sigs.mldsa)
            .map_err(|_| Error::BadMlDsaSignature)
    }
}

pub(crate) struct Signatures {
    pub ed25519: [u8; ED25519_SIG],
    pub mldsa: [u8; MLDSA_SIG],
}

/// An Ed25519 and an ML-DSA-65 key that always sign together. Only the seeds are
/// ever stored.
pub(crate) struct KeyPair {
    seeds: Zeroizing<[u8; 2 * SEED]>,
    ed25519: Ed25519KeyPair,
    mldsa: PqdsaKeyPair,
    pub public: PublicKeys,
}

impl KeyPair {
    pub fn generate() -> Result<Self, Error> {
        let mut seeds = Zeroizing::new([0; 2 * SEED]);
        fill(&mut seeds[..])?;
        Self::from_seeds(seeds)
    }

    fn from_seeds(seeds: Zeroizing<[u8; 2 * SEED]>) -> Result<Self, Error> {
        let (a, b) = seeds.split_at(SEED);
        let ed25519 = Ed25519KeyPair::from_seed_unchecked(a).map_err(|_| Error::Crypto)?;
        let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, b).map_err(|_| Error::Crypto)?;
        let public = PublicKeys {
            ed25519: ed25519.public_key().as_ref().try_into().map_err(|_| Error::Crypto)?,
            mldsa: mldsa.public_key().as_ref().try_into().map_err(|_| Error::Crypto)?,
        };
        Ok(Self { seeds, ed25519, mldsa, public })
    }

    pub fn to_text(&self, prefix: &str) -> Zeroizing<String> {
        Zeroizing::new(encode_text(prefix, &self.seeds[..]))
    }

    pub fn from_text(prefix: &str, s: &str) -> Result<Self, Error> {
        Self::from_seeds(decode_text(prefix, s)?)
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Signatures, Error> {
        let mut mldsa = [0; MLDSA_SIG];
        if self.mldsa.sign(msg, &mut mldsa)? != MLDSA_SIG {
            return Err(Error::Crypto);
        }
        let ed25519 = self.ed25519.try_sign(msg)?;
        Ok(Signatures { ed25519: ed25519.as_ref().try_into().map_err(|_| Error::Crypto)?, mldsa })
    }

    /// A key for another use, which reveals nothing about the seeds.
    fn derive(&self, label: &[u8]) -> hmac::Key {
        let salt = hmac::Key::new(hmac::HMAC_SHA256, label);
        hmac::Key::new(hmac::HMAC_SHA256, hmac::sign(&salt, &self.seeds[..]).as_ref())
    }
}

/// The private half of a node identity.
///
/// Do not use one key on several running nodes: besides being indistinguishable
/// to peers, each could be used to reset the other's sessions.
pub struct SecretKey {
    pair: KeyPair,
    reset_key: hmac::Key,
}

impl SecretKey {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::new(KeyPair::generate()?))
    }

    fn new(pair: KeyPair) -> Self {
        // Derived rather than random, so that a restarted node can still reset the
        // sessions it has forgotten.
        let reset_key = pair.derive(b"plymesh-reset-key-v1");
        Self { pair, reset_key }
    }

    /// Text form for storage. Anyone who has it can impersonate this node.
    pub fn to_secret_string(&self) -> Zeroizing<String> {
        self.pair.to_text(SECRET_PREFIX)
    }

    pub fn from_secret_str(s: &str) -> Result<Self, Error> {
        Ok(Self::new(KeyPair::from_text(SECRET_PREFIX, s)?))
    }

    pub fn node_id(&self) -> NodeId {
        self.public().node_id()
    }

    pub(crate) fn public(&self) -> &PublicKeys {
        &self.pair.public
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> Result<Signatures, Error> {
        self.pair.sign(msg)
    }

    /// Proves to a peer that this node no longer knows `session_id`.
    pub(crate) fn reset_token(&self, session_id: u64) -> [u8; 16] {
        let tag = hmac::sign(&self.reset_key, &session_id.to_be_bytes());
        tag.as_ref()[..16].try_into().expect("tag is 32 bytes")
    }

    /// The address of `node` within `scope` when this node acts as a relay. It stays
    /// the same after restarts, and only those told about it can know it. The start tells
    /// which relay it is, so that relays can pass on packets for each other.
    pub fn relay_address(&self, scope: &[u8], node: &NodeId) -> RelayAddress {
        self.relay_address_with(scope, node, &[])
    }

    /// The same for one of the further ways to a node.
    pub fn extra_relay_address(&self, scope: &[u8], node: &NodeId, way: u8) -> RelayAddress {
        self.relay_address_with(scope, node, &[way])
    }

    fn relay_address_with(&self, scope: &[u8], node: &NodeId, way: &[u8]) -> RelayAddress {
        let msg = Writer::new().fixed(node.as_bytes()).var(scope).fixed(way).finish();
        let tag = hmac::sign(&self.pair.derive(b"plymesh-relay-address-v1"), &msg);
        let rest = tag.as_ref()[..5].try_into().expect("tag is 32 bytes");
        RelayAddress::new((&self.node_id()).into(), rest)
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey({})", self.node_id())
    }
}

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const CHECKSUM: usize = 2;

fn checksum(prefix: &str, data: &[u8]) -> [u8; CHECKSUM] {
    let mut h = Context::new(&SHA256);
    h.update(prefix.as_bytes());
    h.update(data);
    h.finish().as_ref()[..CHECKSUM].try_into().expect("SHA-256 is 32 bytes")
}

pub(crate) fn encode_text(prefix: &str, data: &[u8]) -> String {
    let mut out = String::with_capacity(prefix.len() + (data.len() + CHECKSUM) * 8 / 5 + 1);
    out.push_str(prefix);
    let (mut acc, mut bits) = (0u32, 0);
    for b in data.iter().copied().chain(checksum(prefix, data)) {
        acc = acc << 8 | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[(acc >> bits & 31) as usize].into());
        }
    }
    if bits > 0 {
        out.push(ALPHABET[(acc << (5 - bits) & 31) as usize].into());
    }
    out
}

pub(crate) fn decode_text<const N: usize>(
    prefix: &str,
    s: &str,
) -> Result<Zeroizing<[u8; N]>, Error> {
    let data = decode_text_any(prefix, s)?;
    let mut out = Zeroizing::new([0; N]);
    if data.len() != N {
        return Err(Error::Decode("wrong length"));
    }
    out.copy_from_slice(&data);
    Ok(out)
}

/// The same if the length is not known.
pub(crate) fn decode_text_any(prefix: &str, s: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let body = s.strip_prefix(prefix).ok_or(Error::Decode("wrong prefix"))?;
    let total = body.len() * 5 / 8;
    if total < CHECKSUM || body.len() != (total * 8).div_ceil(5) {
        return Err(Error::Decode("wrong length"));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(total));
    let (mut acc, mut bits) = (0u32, 0);
    for c in body.bytes() {
        let v = ALPHABET.iter().position(|a| *a == c).ok_or(Error::Decode("bad character"))?;
        acc = acc << 5 | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
        }
    }
    // Exactly one text per value.
    let leftover = acc & ((1 << bits) - 1);
    acc.zeroize();
    if leftover != 0 {
        return Err(Error::Decode("not canonical"));
    }
    let (data, sum) = bytes.split_at(total - CHECKSUM);
    if sum != checksum(prefix, data) {
        return Err(Error::Decode("bad checksum"));
    }
    Ok(Zeroizing::new(data.to_vec()))
}

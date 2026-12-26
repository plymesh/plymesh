//! Lets a node into a network that has no certificate yet.
//!
//! The administrator gives an [`InviteCode`] to the user of the new node. It contains a secret,
//! from which both sides derive two values that say nothing about each other:
//!
//! - The [`Pass`] is for relays. With it, the new node can reach the administrator's node, and
//!   nobody else. Relays know it from an [`Invitation`], which the network key has signed.
//! - The [`Proof`] is for the administrator's node. The new node only shows it there, inside a
//!   session, and gets a certificate for it. So a relay cannot use the invitation itself.

use std::fmt;
use std::net::SocketAddr;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::rand::fill;
use zeroize::{Zeroize, Zeroizing};

use crate::control::MAX_TOKEN;
use crate::handshake::sha256;
use crate::identity::{NodeId, decode_text_any, encode_text};
use crate::membership::{NetworkId, NetworkKey, read_count, read_ip, write_ip};
use crate::wire::{Reader, Writer};
use crate::{Error, params};

const INVITATION: &[u8] = b"plymesh-invitation-v1";
const CODE_PREFIX: &str = "plymesh1";
const SECRET: usize = 16;
/// Most relays in a code, and most hosts of each.
pub const MAX_RELAYS: usize = 4;
/// Most addresses in a code.
pub const MAX_DIRECT: usize = 8;
const MAX_HOST: usize = 255;

/// What is known only to the administrator and the user of the new node.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteSecret([u8; SECRET]);

/// Shown to relays.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Pass(pub [u8; 32]);

/// Shown to the administrator's node.
#[derive(Clone)]
pub struct Proof(pub [u8; 32]);

impl InviteSecret {
    pub fn generate() -> Result<Self, Error> {
        let mut secret = [0; SECRET];
        fill(&mut secret)?;
        Ok(Self(secret))
    }

    fn derive(&self, label: &[u8]) -> [u8; 32] {
        sha256(&Zeroizing::new([label, &self.0].concat()))
    }

    pub fn pass(&self) -> Pass {
        Pass(self.derive(b"plymesh-invite-pass-v1"))
    }

    pub fn proof(&self) -> Proof {
        Proof(self.derive(b"plymesh-invite-proof-v1"))
    }
}

impl Drop for InviteSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Pass {
    /// By which relays recognise it.
    pub fn hash(&self) -> [u8; 32] {
        sha256(&self.0)
    }
}

impl Proof {
    /// Takes the same time for every wrong one.
    pub fn is(&self, other: &Self) -> bool {
        verify_slices_are_equal(&self.0, &other.0).is_ok()
    }
}

macro_rules! hidden {
    ($($name:ident),*) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )*};
}
hidden!(InviteSecret, Pass, Proof);

/// Tells relays to connect whoever has a pass with one member.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Invitation {
    /// See [`Pass::hash`].
    pub pass: [u8; 32],
    /// The member to reach.
    pub admin: NodeId,
    pub not_after: u64,
}

impl Invitation {
    pub fn new(pass: &Pass, admin: NodeId, not_after: u64) -> Self {
        Self { pass: pass.hash(), admin, not_after }
    }

    fn encode(&self) -> Vec<u8> {
        let w = Writer::new().fixed(&self.pass).fixed(self.admin.as_bytes());
        w.u64(self.not_after).finish()
    }

    fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let (pass, admin) = (r.array()?, NodeId::from_bytes(r.array()?));
        let not_after = r.u64()?;
        params::check(r.rest())?;
        Ok(Self { pass, admin, not_after })
    }

    /// The caller must check whether it is still valid.
    pub fn verify(signed: &[u8], network: &NetworkId) -> Result<Self, Error> {
        Self::decode(network.open(INVITATION, signed)?)
    }
}

impl NetworkKey {
    pub fn invite(&self, invitation: &Invitation) -> Result<Vec<u8>, Error> {
        self.sign(INVITATION, &invitation.encode())
    }
}

/// A relay through which the administrator's node can be reached.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteRelay {
    pub node: NodeId,
    /// Host names or IP addresses, each with a port.
    pub hosts: Vec<String>,
    /// If there is none, the pass is for this relay.
    pub token: Option<String>,
}

impl fmt::Debug for InviteRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InviteRelay({}@{})", self.node, self.hosts.join(","))
    }
}

/// Everything that a new node needs. The text form is `plymesh1` followed by lowercase base32
/// with a checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InviteCode {
    pub admin: NodeId,
    pub secret: InviteSecret,
    pub relays: Vec<InviteRelay>,
    /// UDP addresses of the administrator's node, for those that need no relay.
    pub direct: Vec<SocketAddr>,
}

impl InviteCode {
    pub fn new(admin: NodeId, secret: InviteSecret) -> Self {
        Self { admin, secret, relays: Vec::new(), direct: Vec::new() }
    }

    pub fn encode(&self) -> Result<Zeroizing<String>, Error> {
        let mut w = Writer::new().u8(0).fixed(self.admin.as_bytes()).fixed(&self.secret.0);
        let is_long = |r: &InviteRelay| {
            let token = r.token.as_ref().map_or(0, String::len);
            r.hosts.len() > MAX_RELAYS
                || r.hosts.iter().any(|h| h.len() > MAX_HOST)
                || token > MAX_TOKEN
        };
        if self.relays.len() > MAX_RELAYS
            || self.direct.len() > MAX_DIRECT
            || self.relays.iter().any(is_long)
        {
            return Err(Error::TooLarge);
        }
        w = w.u8(self.relays.len() as u8);
        for r in &self.relays {
            w = w.fixed(r.node.as_bytes()).u8(r.hosts.len() as u8);
            w = r.hosts.iter().fold(w, |w, h| w.u8(h.len() as u8).fixed(h.as_bytes()));
            w = match &r.token {
                None => w.u8(0),
                Some(t) => w.u8(1).var(t.as_bytes()),
            };
        }
        w = w.u8(self.direct.len() as u8);
        w = self.direct.iter().fold(w, |w, a| write_ip(w, a.ip()).u16(a.port()));
        Ok(Zeroizing::new(encode_text(CODE_PREFIX, &Zeroizing::new(w.finish()))))
    }

    /// Spaces and line breaks are ignored, because long texts get some on their way.
    pub fn decode(text: &str) -> Result<Self, Error> {
        let text: Zeroizing<String> =
            Zeroizing::new(text.chars().filter(|c| !c.is_whitespace()).collect());
        let bytes = decode_text_any(CODE_PREFIX, &text)?;
        let mut r = Reader::new(&bytes);
        if r.u8()? != 0 {
            return Err(Error::Decode("unsupported version"));
        }
        let (admin, secret) = (NodeId::from_bytes(r.array()?), InviteSecret(r.array()?));
        let text = |bytes: &[u8]| {
            let text = std::str::from_utf8(bytes).map_err(|_| Error::Decode("not a text"))?;
            Ok::<_, Error>(text.to_owned())
        };
        let mut relays = Vec::new();
        for _ in 0..read_count(&mut r, MAX_RELAYS)? {
            let node = NodeId::from_bytes(r.array()?);
            let count = read_count(&mut r, MAX_RELAYS)?;
            let mut hosts = Vec::new();
            for _ in 0..count {
                let len = r.u8()?;
                hosts.push(text(r.fixed(len.into())?)?);
            }
            let token = match r.u8()? {
                0 => None,
                1 => Some(text(r.var(MAX_TOKEN)?)?),
                _ => return Err(Error::Decode("bad flag")),
            };
            relays.push(InviteRelay { node, hosts, token });
        }
        let count = read_count(&mut r, MAX_DIRECT)?;
        let direct = (0..count).map(|_| Ok((read_ip(&mut r)?, r.u16()?).into()));
        let direct = direct.collect::<Result<_, Error>>()?;
        params::check(r.rest())?;
        Ok(Self { admin, secret, relays, direct })
    }
}

#[cfg(fuzzing)]
pub(crate) fn fuzz(data: &[u8]) {
    if let Ok(i) = Invitation::decode(data) {
        assert!(data.starts_with(&i.encode()));
    }
    let _ = InviteCode::decode(&encode_text(CODE_PREFIX, data)).map(|c| c.encode().unwrap());
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = InviteCode::decode(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::Invalid;

    fn node(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn code() -> InviteCode {
        let mut code = InviteCode::new(node(1), InviteSecret([7; SECRET]));
        let hosts = vec!["relay.example.org:443".into()];
        code.relays.push(InviteRelay { node: node(2), hosts, token: None });
        code
    }

    #[test]
    fn codes_survive() {
        let mut code = code();
        let text = code.encode().unwrap();
        assert!(text.starts_with("plymesh1") && text.len() < 190, "{}", text.len());
        assert_eq!(InviteCode::decode(&text), Ok(code.clone()));
        let (a, b) = text.split_at(60);
        assert_eq!(InviteCode::decode(&format!(" {a}\r\n  {b}\n")), Ok(code.clone()));
        code.relays.push(InviteRelay {
            node: node(3),
            hosts: vec!["a:1".into(), "[2001:db8::1]:2".into()],
            token: Some("secret".into()),
        });
        code.direct = vec!["192.0.2.1:5".parse().unwrap(), "[2001:db8::2]:6".parse().unwrap()];
        assert_eq!(InviteCode::decode(&code.encode().unwrap()), Ok(code.clone()));
        let shown = format!("{code:?}");
        assert!(!shown.contains("secret:\"") && !shown.contains("\"secret\""), "{shown}");
        code.direct = vec![code.direct[0]; MAX_DIRECT + 1];
        assert!(code.encode().is_err());
    }

    #[test]
    fn mistakes_in_codes_are_noticed() {
        let text = code().encode().unwrap();
        for at in 0..text.len() {
            let mut bad = text.as_bytes().to_vec();
            bad[at] = if bad[at] == b'a' { b'b' } else { b'a' };
            assert!(InviteCode::decode(std::str::from_utf8(&bad).unwrap()).is_err(), "{at}");
            assert!(InviteCode::decode(&text[..at]).is_err(), "{at}");
        }
    }

    #[test]
    fn invitations_are_signed_by_the_network() {
        let (key, other) = (NetworkKey::generate().unwrap(), NetworkKey::generate().unwrap());
        let pass = InviteSecret::generate().unwrap().pass();
        let invitation = Invitation::new(&pass, node(1), 1_800_000_000);
        let signed = key.invite(&invitation).unwrap();
        assert_eq!(Invitation::verify(&signed, &key.id()), Ok(invitation));
        let wrong = Invitation::verify(&signed, &other.id());
        assert_eq!(wrong, Err(Error::Certificate(Invalid::OtherNetwork)));
        let mut bad = signed.clone();
        bad[2000] ^= 1;
        assert!(Invitation::verify(&bad, &key.id()).is_err());
    }

    #[test]
    fn relays_do_not_learn_the_proof() {
        let [a, b] = [(); 2].map(|()| InviteSecret::generate().unwrap());
        assert!(a.proof().is(&a.proof()) && !a.proof().is(&b.proof()));
        assert_ne!(a.pass().0, a.proof().0);
        assert_ne!(a.pass().hash(), a.pass().0);
        assert_eq!(
            format!("{:?} {:?} {:?}", a, a.pass(), a.proof()),
            "InviteSecret(..) Pass(..) Proof(..)"
        );
    }
}

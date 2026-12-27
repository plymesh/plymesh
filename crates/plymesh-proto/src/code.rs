//! Reaches a node with nothing but a short text.
//!
//! A [`Code`] says which node it is, where it can be found, and contains a secret. Whoever has it
//! can connect, so users only give it to those who may. The secret stays between the two nodes:
//! the one that connects shows the [`Proof`] inside a session, where no relay can see it.
//!
//! To relays, whoever uses a code is a [`Guest`](crate::control::Access::Guest).

use std::fmt;
use std::net::SocketAddr;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::rand::fill;
use zeroize::{Zeroize, Zeroizing};

use crate::handshake::sha256;
use crate::identity::{NodeId, decode_text_any, encode_text};
use crate::wire::{Reader, Writer};
use crate::{Error, params};

const CODE_PREFIX: &str = "plymesh1";
const SECRET: usize = 16;
/// Most relays in a code, and most hosts of each.
pub const MAX_RELAYS: usize = 4;
/// Most addresses in a code.
pub const MAX_DIRECT: usize = 8;
const MAX_HOST: usize = 255;

/// What only the two users know.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret([u8; SECRET]);

/// Shows that someone has a code, without the code itself.
#[derive(Clone)]
pub struct Proof(pub [u8; 32]);

impl Secret {
    pub fn generate() -> Result<Self, Error> {
        let mut secret = [0; SECRET];
        fill(&mut secret)?;
        Ok(Self(secret))
    }

    fn derive(&self, label: &[u8]) -> [u8; 32] {
        sha256(&Zeroizing::new([label, &self.0].concat()))
    }

    pub fn proof(&self) -> Proof {
        Proof(self.derive(b"plymesh-code-proof-v1"))
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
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
hidden!(Secret, Proof);

/// A relay through which the node can be reached. It has to allow guests.
#[derive(Clone, PartialEq, Eq)]
pub struct CodeRelay {
    pub node: NodeId,
    /// Host names or IP addresses, each with a port.
    pub hosts: Vec<String>,
}

impl fmt::Debug for CodeRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CodeRelay({}@{})", self.node, self.hosts.join(","))
    }
}

/// Everything that is needed to connect to a node. The text form is `plymesh1` followed by lowercase base32
/// with a checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Code {
    pub node: NodeId,
    pub secret: Secret,
    pub relays: Vec<CodeRelay>,
    /// UDP addresses of the node, for those that need no relay.
    pub direct: Vec<SocketAddr>,
}

impl Code {
    pub fn new(node: NodeId, secret: Secret) -> Self {
        Self { node, secret, relays: Vec::new(), direct: Vec::new() }
    }

    pub fn encode(&self) -> Result<Zeroizing<String>, Error> {
        let mut w = Writer::new().u8(0).fixed(self.node.as_bytes()).fixed(&self.secret.0);
        let is_long = |r: &CodeRelay| {
            r.hosts.len() > MAX_RELAYS || r.hosts.iter().any(|h| h.len() > MAX_HOST)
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
        }
        w = w.u8(self.direct.len() as u8);
        w = self.direct.iter().fold(w, |w, a| w.ip(a.ip()).u16(a.port()));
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
        let (node, secret) = (NodeId::from_bytes(r.array()?), Secret(r.array()?));
        let text = |bytes: &[u8]| {
            let text = std::str::from_utf8(bytes).map_err(|_| Error::Decode("not a text"))?;
            Ok::<_, Error>(text.to_owned())
        };
        let mut relays = Vec::new();
        for _ in 0..r.count(MAX_RELAYS)? {
            let node = NodeId::from_bytes(r.array()?);
            let count = r.count(MAX_RELAYS)?;
            let mut hosts = Vec::new();
            for _ in 0..count {
                let len = r.u8()?;
                hosts.push(text(r.fixed(len.into())?)?);
            }
            relays.push(CodeRelay { node, hosts });
        }
        let count = r.count(MAX_DIRECT)?;
        let direct = (0..count).map(|_| Ok((r.ip()?, r.u16()?).into()));
        let direct = direct.collect::<Result<_, Error>>()?;
        params::check(r.rest())?;
        Ok(Self { node, secret, relays, direct })
    }
}

#[cfg(fuzzing)]
pub(crate) fn fuzz(data: &[u8]) {
    let _ = Code::decode(&encode_text(CODE_PREFIX, data)).map(|c| c.encode().unwrap());
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Code::decode(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn code() -> Code {
        let mut code = Code::new(node(1), Secret([7; SECRET]));
        let hosts = vec!["relay.example.org:443".into()];
        code.relays.push(CodeRelay { node: node(2), hosts });
        code
    }

    #[test]
    fn codes_survive() {
        let mut code = code();
        let text = code.encode().unwrap();
        assert!(text.starts_with("plymesh1") && text.len() < 190, "{}", text.len());
        assert_eq!(Code::decode(&text), Ok(code.clone()));
        let (a, b) = text.split_at(60);
        assert_eq!(Code::decode(&format!(" {a}\r\n  {b}\n")), Ok(code.clone()));
        code.relays
            .push(CodeRelay { node: node(3), hosts: vec!["a:1".into(), "[2001:db8::1]:2".into()] });
        code.direct = vec!["192.0.2.1:5".parse().unwrap(), "[2001:db8::2]:6".parse().unwrap()];
        assert_eq!(Code::decode(&code.encode().unwrap()), Ok(code.clone()));
        let shown = format!("{code:?}");
        assert!(shown.contains("secret: Secret(..)"), "{shown}");
        code.direct = vec![code.direct[0]; MAX_DIRECT + 1];
        assert!(code.encode().is_err());
    }

    #[test]
    fn mistakes_in_codes_are_noticed() {
        let text = code().encode().unwrap();
        for at in 0..text.len() {
            let mut bad = text.as_bytes().to_vec();
            bad[at] = if bad[at] == b'a' { b'b' } else { b'a' };
            assert!(Code::decode(std::str::from_utf8(&bad).unwrap()).is_err(), "{at}");
            assert!(Code::decode(&text[..at]).is_err(), "{at}");
        }
    }

    #[test]
    fn proofs_do_not_reveal_the_secret() {
        let [a, b] = [(); 2].map(|()| Secret::generate().unwrap());
        assert!(a.proof().is(&a.proof()) && !a.proof().is(&b.proof()));
        assert_eq!(format!("{:?} {:?}", a, a.proof()), "Secret(..) Proof(..)");
    }
}

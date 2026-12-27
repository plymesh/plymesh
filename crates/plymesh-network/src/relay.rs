//! The relays of a network.

use std::collections::HashSet;
use std::fmt;

use plymesh_proto::Error;
use plymesh_proto::control::MAX_TOKEN;
use plymesh_proto::identity::NodeId;
use plymesh_proto::wire::{Reader, Writer};

/// Most relays of a network.
pub const MAX_RELAYS: usize = 8;
const MAX_HOSTS: usize = 4;
const MAX_HOST: usize = 255;

/// A relay that all members of a network use.
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkRelay {
    pub node: NodeId,
    /// Host names or IP addresses, each with a port.
    pub hosts: Vec<String>,
    /// If there is none, the relay accepts permits of the network.
    pub token: Option<String>,
}

impl fmt::Debug for NetworkRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token = if self.token.is_some() { ", with a token" } else { "" };
        write!(f, "NetworkRelay({self}{token})")
    }
}

/// The address without the token.
impl fmt::Display for NetworkRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.node, self.hosts.join(","))
    }
}

pub(crate) fn check(relays: &[NetworkRelay]) -> Result<(), Error> {
    let is_good = |r: &NetworkRelay| {
        (1..=MAX_HOSTS).contains(&r.hosts.len())
            && r.hosts.iter().all(|h| (1..=MAX_HOST).contains(&h.len()))
            && r.token.as_ref().is_none_or(|t| (1..=MAX_TOKEN).contains(&t.len()))
    };
    let mut nodes = HashSet::new();
    if relays.len() > MAX_RELAYS || !relays.iter().all(is_good) {
        return Err(Error::TooLarge);
    }
    match relays.iter().all(|r| nodes.insert(r.node)) {
        true => Ok(()),
        false => Err(Error::Decode("repeated relay")),
    }
}

/// They have to be [checked](check) before.
pub(crate) fn write(w: Writer, relays: &[NetworkRelay]) -> Writer {
    let one = |w: Writer, r: &NetworkRelay| {
        let w = w.fixed(r.node.as_bytes()).u8(r.hosts.len() as u8);
        let w = r.hosts.iter().fold(w, |w, h| w.var(h.as_bytes()));
        w.var(r.token.as_deref().unwrap_or_default().as_bytes())
    };
    relays.iter().fold(w.u8(relays.len() as u8), one)
}

pub(crate) fn read(r: &mut Reader<'_>) -> Result<Vec<NetworkRelay>, Error> {
    let text = |bytes: &[u8]| {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Decode("not a text"))?;
        Ok::<_, Error>(text.to_owned())
    };
    let mut relays = Vec::new();
    for _ in 0..r.count(MAX_RELAYS)? {
        let (node, count) = (NodeId::from_bytes(r.array()?), r.count(MAX_HOSTS)?);
        let hosts = (0..count).map(|_| text(r.var(MAX_HOST)?)).collect::<Result<_, _>>()?;
        let token = Some(text(r.var(MAX_TOKEN)?)?).filter(|t| !t.is_empty());
        relays.push(NetworkRelay { node, hosts, token });
    }
    Ok(relays)
}

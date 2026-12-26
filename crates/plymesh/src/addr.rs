//! How to reach other nodes and relays.

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use plymesh_proto::control::{MAX_CREDENTIAL, MAX_TOKEN};
use plymesh_proto::identity::NodeId;
use plymesh_proto::invite::Pass;

/// A relay. The text form is `<node ID>@<host>:<port>`, with further addresses
/// separated by commas. Between them can be `<name>=<value>`, which is ignored, for ways to
/// reach the relay that later versions know.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct RelayAddr {
    /// Proves that this is the right relay.
    pub node: NodeId,
    /// Host names or IP addresses, each with a port. UDP, TCP and WebSocket use the
    /// same port.
    pub hosts: Vec<String>,
}

impl RelayAddr {
    pub fn new(node: NodeId, host: impl Into<String>) -> Self {
        Self { node, hosts: vec![host.into()] }
    }
}

/// Everything needed to connect to a node.
///
/// The text form is the node ID, followed by `?` and parameters separated by `&`:
/// `relay=` with a [`RelayAddr`], and `addr=` for UDP or `tcp=` with an IP address and port.
/// Other parameters are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct NodeAddr {
    pub node: NodeId,
    /// Relays the node is connected to.
    pub relays: BTreeSet<RelayAddr>,
    /// UDP addresses at which the node can be reached directly.
    pub direct: BTreeSet<SocketAddr>,
    /// The same for TCP.
    pub tcp: BTreeSet<SocketAddr>,
}

impl NodeAddr {
    pub fn new(node: NodeId) -> Self {
        Self { node, relays: BTreeSet::new(), direct: BTreeSet::new(), tcp: BTreeSet::new() }
    }

    pub fn with_relay(mut self, relay: RelayAddr) -> Self {
        self.relays.insert(relay);
        self
    }

    pub fn with_direct(mut self, addr: SocketAddr) -> Self {
        self.direct.insert(addr);
        self
    }

    pub fn with_tcp(mut self, addr: SocketAddr) -> Self {
        self.tcp.insert(addr);
        self
    }
}

impl From<NodeId> for NodeAddr {
    /// The node is then looked up, see [`Lookup`](crate::Lookup).
    fn from(node: NodeId) -> Self {
        Self::new(node)
    }
}

/// The text is not a valid address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidAddr(pub(crate) &'static str);

impl fmt::Display for InvalidAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid address: {}", self.0)
    }
}

impl std::error::Error for InvalidAddr {}

impl fmt::Display for RelayAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.node, self.hosts.join(","))
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl RelayAddr {
    /// Returns nothing if there are only ways that later versions know.
    fn read(s: &str) -> Result<Option<Self>, InvalidAddr> {
        let (node, hosts) = s.split_once('@').ok_or(InvalidAddr("a relay needs `@`"))?;
        let node = node.parse().map_err(|_| InvalidAddr("not a node ID"))?;
        let known =
            hosts.split(',').filter(|h| !h.split_once('=').is_some_and(|(n, _)| is_name(n)));
        let hosts: Vec<_> = known.map(str::to_owned).collect();
        for host in &hosts {
            let port = host.rsplit_once(':').filter(|(name, _)| !name.is_empty());
            if port.is_none_or(|(_, port)| port.parse::<u16>().is_err()) {
                return Err(InvalidAddr("a relay needs a host name and a port"));
            }
            // Others may send this, and somebody may see it in a terminal.
            let is_wrong = |c: char| "&?@".contains(c) || c.is_whitespace() || c.is_control();
            if host.contains(is_wrong) {
                return Err(InvalidAddr("not a host name"));
            }
        }
        Ok((!hosts.is_empty()).then_some(Self { node, hosts }))
    }
}

impl FromStr for RelayAddr {
    type Err = InvalidAddr;

    fn from_str(s: &str) -> Result<Self, InvalidAddr> {
        Self::read(s)?.ok_or(InvalidAddr("no known way to reach the relay"))
    }
}

impl fmt::Display for NodeAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.node.fmt(f)?;
        let relays = self.relays.iter().map(|r| format!("relay={r}"));
        let direct = self.direct.iter().map(|a| format!("addr={a}"));
        let params = relays.chain(direct).chain(self.tcp.iter().map(|a| format!("tcp={a}")));
        for (i, p) in params.enumerate() {
            write!(f, "{}{p}", if i == 0 { '?' } else { '&' })?;
        }
        Ok(())
    }
}

impl FromStr for NodeAddr {
    type Err = InvalidAddr;

    fn from_str(s: &str) -> Result<Self, InvalidAddr> {
        let (node, params) = s.split_once('?').unwrap_or((s, ""));
        let mut out = Self::new(node.parse().map_err(|_| InvalidAddr("not a node ID"))?);
        for p in params.split('&').filter(|p| !p.is_empty()) {
            match p.split_once('=') {
                Some(("relay", v)) => out.relays.extend(RelayAddr::read(v)?),
                Some((kind @ ("addr" | "tcp"), v)) => {
                    let addr = v.parse().map_err(|_| InvalidAddr("not an IP address and port"))?;
                    let set = if kind == "tcp" { &mut out.tcp } else { &mut out.direct };
                    set.insert(addr);
                }
                // From a later version, and only one of several ways.
                Some(_) => {}
                None => return Err(InvalidAddr("a parameter needs `=`")),
            }
        }
        Ok(out)
    }
}

/// Why this node may use a relay.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Access {
    /// The relay is public, or its operator has listed this node.
    Listed,
    /// A secret from the operator of the relay.
    Token(String),
    /// A certificate from the administrator of a network that the relay serves. The
    /// relay connects this node only with others of that network.
    Certificate(Vec<u8>),
    /// Something that a service of the relay's operator understands, for example a token from
    /// a login. There can be one for each relay. It can expire, see
    /// [`credential_expired`](crate::Endpoint::credential_expired).
    Credential(String),
    /// Somebody has invited this node to a network that the relay serves. It can only reach that
    /// member until it has a certificate.
    Invited(Pass),
}

/// Something about a network that a relay should know, signed by the network key. It is only
/// accepted from members, so the relay needs an [`Access::Certificate`] of the same network.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notice {
    /// See [`RevocationList`](crate::proto::membership::RevocationList).
    RevocationList(Vec<u8>),
    /// See [`Invitation`](crate::proto::invite::Invitation).
    Invitation(Vec<u8>),
}

impl fmt::Debug for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RevocationList(_) => "RevocationList(..)",
            Self::Invitation(_) => "Invitation(..)",
        })
    }
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Access::Listed => "Listed",
            Access::Token(_) => "Token(..)",
            Access::Certificate(_) => "Certificate(..)",
            Access::Credential(_) => "Credential(..)",
            Access::Invited(_) => "Invited(..)",
        })
    }
}

impl Access {
    pub(crate) fn are_valid(all: &[Self]) -> bool {
        // The service decides about the node, so two answers would contradict each other.
        let credentials = all.iter().filter(|a| matches!(a, Access::Credential(_))).count();
        credentials <= 1 && all.iter().all(Self::is_valid)
    }

    fn is_valid(&self) -> bool {
        match self {
            Access::Listed | Access::Invited(_) => true,
            Access::Token(t) => t.len() <= MAX_TOKEN,
            Access::Certificate(c) => !c.is_empty() && c.len() <= 9000,
            Access::Credential(c) => !c.is_empty() && c.len() <= MAX_CREDENTIAL,
        }
    }
}

#[cfg(test)]
mod tests {
    use plymesh_proto::identity::SecretKey;

    use super::*;

    #[test]
    fn text_form_survives() {
        let ids = [(); 2].map(|()| SecretKey::generate().unwrap().node_id());
        let mut relay = RelayAddr::new(ids[1], "relay.example.org:443");
        relay.hosts.push("[2001:db8::1]:443".into());
        let mut addr = NodeAddr::new(ids[0]);
        for _ in 0..2 {
            let text = addr.to_string();
            assert_eq!(text.parse(), Ok(addr.clone()), "{text}");
            addr = addr
                .with_relay(relay.clone())
                .with_direct("192.0.2.1:5".parse().unwrap())
                .with_direct("[2001:db8::2]:6".parse().unwrap());
        }
        let later = format!("{addr}&quantum=yes");
        assert_eq!(later.parse(), Ok(addr));
        let later = format!("{},quic=relay.example.org:444", relay);
        assert_eq!(later.parse(), Ok(relay));
        // The node may have other relays, or can be looked up.
        let later = format!("{}@quic=relay.example.org:444", ids[1]);
        assert!(later.parse::<RelayAddr>().is_err());
        assert_eq!(format!("{}?relay={later}", ids[0]).parse(), Ok(NodeAddr::new(ids[0])));
    }

    #[test]
    fn mistakes_are_noticed() {
        let id = SecretKey::generate().unwrap().node_id();
        for bad in [
            "".to_owned(),
            "pm1abc".into(),
            format!("{id}?relay"),
            format!("{id}?relay=example.org:1"),
            format!("{id}?relay={id}@example.org"),
            format!("{id}?relay={id}@:1"),
            format!("{id}?relay={id}@"),
            format!("{id}?relay={id}@a\u{1b}[2J:1"),
            format!("{id}?addr=example.org:1"),
        ] {
            assert!(bad.parse::<NodeAddr>().is_err(), "{bad}");
        }
    }
}

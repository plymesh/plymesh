//! The configuration file.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::{fmt, fs, io};

use plymesh_proto::control::MAX_TOKEN;
use plymesh_proto::identity::NodeId;
use plymesh_proto::membership::NetworkId;
use serde::Deserialize;

use crate::core::{GroupLimits, Settings, hash_token};

/// The one of HTTPS, because some networks let nothing else through.
pub const DEFAULT_PORT: u16 = 443;
/// Shorter tokens could be guessed.
const MIN_TOKEN: usize = 16;
/// One megabit per second, in bytes.
const MBIT: u64 = 125_000;

/// A certificate with its private key, both in PEM format.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// The certificate comes first, followed by those that lead to a known authority.
    pub certificate: PathBuf,
    pub key: PathBuf,
}

/// The file as it is written. Tokens must not get into error messages.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    state_dir: PathBuf,
    listen: Option<Vec<SocketAddr>>,
    tls: Option<Tls>,
    #[serde(default)]
    access: Access,
    #[serde(default, rename = "network")]
    networks: Vec<Network>,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    log: Log,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Access {
    public: bool,
    nodes: Vec<String>,
    /// Of any type, because the error for a wrong one would contain the value.
    tokens: toml::Value,
    max_nodes: usize,
    rate_mbit: u64,
}

impl Default for Access {
    fn default() -> Self {
        Self {
            public: false,
            nodes: Vec::new(),
            tokens: toml::Value::Array(Vec::new()),
            max_nodes: default_max_nodes(),
            rate_mbit: 0,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    id: String,
    #[serde(default = "default_max_nodes")]
    max_nodes: usize,
    #[serde(default)]
    rate_mbit: u64,
}

fn default_max_nodes() -> usize {
    256
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Limits {
    max_nodes: usize,
    node_rate_mbit: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_nodes: 4096, node_rate_mbit: 100 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Log {
    /// A level, or directives as understood by `tracing-subscriber`.
    pub filter: String,
    pub json: bool,
}

impl Default for Log {
    fn default() -> Self {
        Self { filter: "info".into(), json: false }
    }
}

#[derive(Debug)]
pub struct Config {
    /// `None` listens on the default port, with IPv6 only if the system has it.
    pub listen: Option<Vec<SocketAddr>>,
    pub state_dir: PathBuf,
    /// `None` generates a certificate, which is good enough for nodes.
    pub tls: Option<Tls>,
    pub settings: Settings,
    pub log: Log,
}

/// Something the operator has to correct.
#[derive(Debug)]
pub struct Invalid(String);

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Invalid {}

fn invalid<T>(message: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid(message.into()))
}

fn limits(nodes: usize, rate_mbit: u64) -> GroupLimits {
    GroupLimits { nodes, rate: rate_mbit.saturating_mul(MBIT) }
}

pub fn default_listen() -> [SocketAddr; 2] {
    [(Ipv4Addr::UNSPECIFIED, DEFAULT_PORT).into(), (Ipv6Addr::UNSPECIFIED, DEFAULT_PORT).into()]
}

impl Config {
    pub fn load(path: &Path) -> io::Result<Self> {
        let named = |e: &dyn fmt::Display| format!("{}: {e}", path.display());
        let text = fs::read_to_string(path).map_err(|e| io::Error::new(e.kind(), named(&e)))?;
        let mut config = Self::parse(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, named(&e)))?;
        // Relative to the file, wherever the program was started.
        if let Some(dir) = path.parent() {
            config.state_dir = dir.join(&config.state_dir);
            if let Some(tls) = &mut config.tls {
                tls.certificate = dir.join(&tls.certificate);
                tls.key = dir.join(&tls.key);
            }
        }
        Ok(config)
    }

    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let file: File = toml::from_str(text).map_err(|e| {
            // The complete error quotes the line, which may contain a token.
            let before = e.span().and_then(|s| text.get(..s.start)).unwrap_or_default();
            Invalid(format!("line {}: {}", before.matches('\n').count() + 1, e.message()))
        })?;
        if let Some(listen) = &file.listen {
            let v4 = listen.iter().filter(|a| a.is_ipv4()).count();
            if listen.is_empty() || v4 > 1 || listen.len() - v4 > 1 {
                return invalid("listen needs one IPv4 address, one IPv6 address or both");
            }
        }
        let mut nodes = HashSet::new();
        for id in &file.access.nodes {
            let Ok(id) = id.parse::<NodeId>() else {
                return invalid(format!("access.nodes: {id:?} is not a node ID"));
            };
            nodes.insert(id);
        }
        let mut tokens = HashSet::new();
        let Some(list) = file.access.tokens.as_array() else {
            return invalid("access.tokens must be a list");
        };
        for (i, token) in list.iter().enumerate() {
            match token.as_str() {
                Some(t) if (MIN_TOKEN..=MAX_TOKEN).contains(&t.len()) => {
                    tokens.insert(hash_token(t.as_bytes()));
                }
                _ => {
                    return invalid(format!(
                        "access.tokens: entry {} must be text of {MIN_TOKEN} to {MAX_TOKEN} bytes",
                        i + 1
                    ));
                }
            }
        }
        let mut networks = HashMap::new();
        for n in &file.networks {
            let Ok(id) = n.id.parse::<NetworkId>() else {
                return invalid(format!("network: {:?} is not a network ID", n.id));
            };
            if networks.insert(id, limits(n.max_nodes, n.rate_mbit)).is_some() {
                return invalid(format!("network: {id} is listed twice"));
            }
        }
        Ok(Self {
            listen: file.listen,
            state_dir: file.state_dir,
            tls: file.tls,
            settings: Settings {
                public: file.access.public,
                nodes,
                tokens,
                access: limits(file.access.max_nodes, file.access.rate_mbit),
                networks,
                node_rate: file.limits.node_rate_mbit.saturating_mul(MBIT),
                sessions: file.limits.max_nodes,
            },
            log: file.log,
        })
    }
}

#[cfg(test)]
mod tests {
    use plymesh_proto::identity::SecretKey;
    use plymesh_proto::membership::NetworkKey;

    use super::*;

    #[test]
    fn nobody_is_allowed_by_default() {
        let c = Config::parse("state_dir = 'x'").unwrap();
        let s = &c.settings;
        assert!(!s.public && s.nodes.is_empty() && s.tokens.is_empty() && s.networks.is_empty());
        assert_eq!((c.listen, c.tls), (None, None));
    }

    #[test]
    fn reads_everything() {
        let node = SecretKey::generate().unwrap().node_id();
        let network = NetworkKey::generate().unwrap().id();
        let c = Config::parse(&format!(
            "state_dir = 'x'
            listen = ['127.0.0.1:1', '[::1]:2']
            [tls]
            certificate = 'c.pem'
            key = 'k.pem'
            [access]
            nodes = ['{node}']
            tokens = ['0123456789abcdef']
            max_nodes = 3
            rate_mbit = 8
            [[network]]
            id = '{network}'
            max_nodes = 5
            [limits]
            max_nodes = 7
            node_rate_mbit = 0
            [log]
            json = true"
        ))
        .unwrap();
        let s = c.settings;
        assert_eq!(c.listen.unwrap().len(), 2);
        assert_eq!(s.nodes, HashSet::from([node]));
        assert_eq!(s.tokens, HashSet::from([hash_token(b"0123456789abcdef")]));
        assert_eq!(s.access, GroupLimits { nodes: 3, rate: 1_000_000 });
        assert_eq!(s.networks, HashMap::from([(network, GroupLimits { nodes: 5, rate: 0 })]));
        assert_eq!((s.sessions, s.node_rate), (7, 0));
        assert_eq!(c.log, Log { filter: "info".into(), json: true });
        assert_eq!(c.tls, Some(Tls { certificate: "c.pem".into(), key: "k.pem".into() }));
    }

    #[test]
    fn the_example_is_valid() {
        let text = include_str!("../../../deploy/plymesh-relay.toml");
        let c = Config::parse(text).unwrap();
        assert!(c.settings.tokens.is_empty() && !c.settings.public);
        assert_eq!((c.listen.unwrap(), c.tls), (default_listen().to_vec(), None));

        // Everything that is commented out shows the default, except for TLS and access.
        let network = NetworkKey::generate().unwrap().id();
        let node = SecretKey::generate().unwrap().node_id();
        let all: String = text
            .lines()
            .map(|l| {
                l.strip_prefix("# ")
                    .filter(|l| l.contains(" = ") || l.starts_with('['))
                    .unwrap_or(l)
            })
            .map(|l| l.replace("pn1…", &network.to_string()).replace("pm1…", &node.to_string()))
            .map(|l| l.replace('…', "0123456789abcdef") + "\n")
            .collect();
        let expected = format!(
            "state_dir = 'x'
            [tls]
            certificate = 'cert.pem'
            key = 'key.pem'
            [access]
            tokens = ['0123456789abcdef']
            nodes = ['{node}']
            [[network]]
            id = '{network}'"
        );
        let (all, expected) = (Config::parse(&all).unwrap(), Config::parse(&expected).unwrap());
        assert_eq!(all.settings, expected.settings);
        assert_eq!((all.tls, all.log), (expected.tls, expected.log));
    }

    #[test]
    fn mistakes_are_reported() {
        let id = NetworkKey::generate().unwrap().id();
        for (text, expected) in [
            ("", "state_dir"),
            ("state_dir = 'x'\nlisten = []", "listen needs"),
            ("state_dir = 'x'\nlisten = ['0.0.0.0:1', '0.0.0.0:2']", "listen needs"),
            ("state_dir = 'x'\n[access]\nnode = []", "line 3: unknown field `node`"),
            ("state_dir = 'x'\n[access]\nnodes = ['pl1x']", "not a node ID"),
            (
                &format!("state_dir = 'x'\n[[network]]\nid = '{id}'\n[[network]]\nid = '{id}'"),
                "listed twice",
            ),
        ] {
            let e = Config::parse(text).unwrap_err().to_string();
            assert!(e.contains(expected), "{text}: {e}");
        }
    }

    #[test]
    fn errors_do_not_reveal_tokens() {
        for tokens in [
            "['hunter2']",                 // too short
            "[4815162342]",                // not text
            "['hunter2hunter2hunter2' 1]", // syntax error
            "'hunter2hunter2hunter2'",     // not a list
            "['hunter2hunter2hunter2'",    // never ends
        ] {
            let e = Config::parse(&format!("state_dir = 'x'\n[access]\ntokens = {tokens}\n"));
            let e = e.unwrap_err();
            for shown in [e.to_string(), format!("{e:?}")] {
                assert!(!shown.contains("hunter") && !shown.contains("4815"), "{shown}");
            }
        }
    }
}

//! The configuration file.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::{fmt, fs, io};

use plymesh_proto::control::MAX_TOKEN;
use plymesh_proto::identity::NodeId;
use plymesh_proto::membership::NetworkId;
use serde::Deserialize;
use toml::Value;

use crate::core::{GroupLimits, Settings, hash_token};

/// Where metrics are served by default. Only programs on the same computer can get them.
pub const METRICS: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9750));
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
    metrics: Option<Metrics>,
    #[serde(default)]
    log: Log,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Access {
    public: bool,
    /// These are lists of text or tables, see [`with_rates`].
    nodes: Value,
    /// The error for one of the wrong type would contain the value.
    tokens: Value,
    max_nodes: usize,
    rate_mbit: u64,
}

impl Default for Access {
    fn default() -> Self {
        Self {
            public: false,
            nodes: Value::Array(Vec::new()),
            tokens: Value::Array(Vec::new()),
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
    node_rate_mbit: Option<u64>,
}

fn default_max_nodes() -> usize {
    256
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Limits {
    max_nodes: usize,
    total_rate_mbit: u64,
    node_rate_mbit: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_nodes: 4096, total_rate_mbit: 0, node_rate_mbit: 100 }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Metrics {
    listen: SocketAddr,
}

impl Default for Metrics {
    fn default() -> Self {
        Self { listen: METRICS }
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
    /// Where to serve metrics, if at all.
    pub metrics: Option<SocketAddr>,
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

fn rate(mbit: u64) -> u64 {
    mbit.saturating_mul(MBIT)
}

/// Reads a list where each entry is either text or a table with the text and a rate. `f`
/// returns nothing if the text is wrong, which only gets into error messages if it is not
/// secret.
fn with_rates<T: Eq + Hash>(
    list: &Value,
    key: &str,
    is_secret: bool,
    f: impl Fn(&str) -> Result<T, String>,
) -> Result<HashMap<T, Option<u64>>, Invalid> {
    let mut out = HashMap::new();
    let Some(list) = list.as_array() else {
        return invalid(format!("access.{key}s must be a list"));
    };
    for (i, entry) in list.iter().enumerate() {
        let error = |what: String| invalid(format!("access.{key}s: entry {} {what}", i + 1));
        let name = if key == "node" { "id" } else { key };
        let (text, mbit) = match entry {
            Value::Table(t) => {
                if let Some(k) = t.keys().find(|k| *k != name && *k != "rate_mbit") {
                    let shown = if is_secret { String::new() } else { format!(" {k:?}") };
                    return error(format!("has an unknown field{shown}"));
                }
                let mbit = match t.get("rate_mbit").map(|r| r.as_integer().map(u64::try_from)) {
                    None => None,
                    Some(Some(Ok(mbit))) => Some(mbit),
                    Some(_) => return error("needs a whole number for rate_mbit".into()),
                };
                (t.get(name), mbit)
            }
            other => (Some(other), None),
        };
        let Some(text) = text.and_then(Value::as_str) else {
            return error(format!("must be text, or a table with {name} and rate_mbit"));
        };
        let value = match f(text) {
            Ok(value) => value,
            Err(problem) => return error(problem),
        };
        let limit = mbit.map(rate);
        if out.insert(value, limit).is_some_and(|old| old != limit) {
            return error("is there already with another rate".into());
        }
    }
    Ok(out)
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
        let nodes = with_rates(&file.access.nodes, "node", false, |id| {
            id.parse::<NodeId>().map_err(|_| format!("is {id:?}, which is not a node ID"))
        })?;
        let tokens = with_rates(&file.access.tokens, "token", true, |t| {
            match (MIN_TOKEN..=MAX_TOKEN).contains(&t.len()) {
                true => Ok(hash_token(t.as_bytes())),
                false => Err(format!("must have {MIN_TOKEN} to {MAX_TOKEN} bytes")),
            }
        })?;
        let mut networks = HashMap::new();
        for n in &file.networks {
            let Ok(id) = n.id.parse::<NetworkId>() else {
                return invalid(format!("network: {:?} is not a network ID", n.id));
            };
            let limits = GroupLimits {
                nodes: n.max_nodes,
                rate: rate(n.rate_mbit),
                node_rate: n.node_rate_mbit.map(rate),
            };
            if networks.insert(id, limits).is_some() {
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
                access: GroupLimits {
                    nodes: file.access.max_nodes,
                    rate: rate(file.access.rate_mbit),
                    node_rate: None,
                },
                networks,
                node_rate: rate(file.limits.node_rate_mbit),
                total_rate: rate(file.limits.total_rate_mbit),
                sessions: file.limits.max_nodes,
            },
            metrics: file.metrics.map(|m| m.listen),
            log: file.log,
        })
    }
}

#[cfg(test)]
mod tests {
    use plymesh_proto::identity::SecretKey;
    use plymesh_proto::membership::NetworkKey;

    use super::*;

    const TOKEN: &str = "0123456789abcdef";

    #[test]
    fn nobody_is_allowed_by_default() {
        let c = Config::parse("state_dir = 'x'").unwrap();
        let s = &c.settings;
        assert!(!s.public && s.nodes.is_empty() && s.tokens.is_empty() && s.networks.is_empty());
        assert_eq!((c.listen, c.tls, c.metrics), (None, None, None));
    }

    #[test]
    fn reads_everything() {
        let [node, fast, free] = [(); 3].map(|()| SecretKey::generate().unwrap().node_id());
        let [network, other] = [(); 2].map(|()| NetworkKey::generate().unwrap().id());
        let c = Config::parse(&format!(
            "state_dir = 'x'
            listen = ['127.0.0.1:1', '[::1]:2']
            [tls]
            certificate = 'c.pem'
            key = 'k.pem'
            [access]
            nodes = ['{node}', {{ id = '{fast}', rate_mbit = 200 }}, {{ id = '{free}' }}]
            tokens = [
                '0123456789abcdef',
                '0123456789abcdef',
                {{ token = 'abcdef0123456789', rate_mbit = 4 }},
            ]
            max_nodes = 3
            rate_mbit = 8
            [[network]]
            id = '{network}'
            max_nodes = 5
            [[network]]
            id = '{other}'
            rate_mbit = 16
            node_rate_mbit = 0
            [limits]
            max_nodes = 7
            total_rate_mbit = 80
            node_rate_mbit = 0
            [metrics]
            listen = '[::1]:3'
            [log]
            json = true"
        ))
        .unwrap();
        assert_eq!(c.metrics, Some("[::1]:3".parse().unwrap()));
        let usual = Config::parse("state_dir = 'x'\n[metrics]").unwrap();
        assert_eq!(usual.metrics, Some(METRICS));
        let s = c.settings;
        assert_eq!(c.listen.unwrap().len(), 2);
        let nodes = [(node, None), (fast, Some(25_000_000)), (free, None)];
        assert_eq!(s.nodes, HashMap::from(nodes));
        let tokens = [(b"0123456789abcdef", None), (b"abcdef0123456789", Some(500_000))];
        assert_eq!(s.tokens, HashMap::from(tokens.map(|(t, rate)| (hash_token(t), rate))));
        assert_eq!(s.access, GroupLimits { nodes: 3, rate: 1_000_000, node_rate: None });
        let networks = [
            (network, GroupLimits { nodes: 5, rate: 0, node_rate: None }),
            (other, GroupLimits { nodes: 256, rate: 2_000_000, node_rate: Some(0) }),
        ];
        assert_eq!(s.networks, HashMap::from(networks));
        assert_eq!((s.sessions, s.node_rate, s.total_rate), (7, 0, 10_000_000));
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
        let [a, b] = [(); 2].map(|()| SecretKey::generate().unwrap().node_id());
        let all: String = text
            .lines()
            .map(|l| {
                l.strip_prefix("# ")
                    .filter(|l| l.contains(" = ") || l.starts_with('['))
                    .unwrap_or(l)
            })
            .map(|l| l.replace("pn1…", &network.to_string()))
            .map(|l| l.replacen("pm1…", &a.to_string(), 1).replace("pm1…", &b.to_string()))
            .map(|l| l.replacen('…', TOKEN, 1).replace('…', "another-secret-token") + "\n")
            .collect();
        let expected = format!(
            "state_dir = 'x'
            [tls]
            certificate = 'cert.pem'
            key = 'key.pem'
            [access]
            tokens = ['{TOKEN}', {{ token = 'another-secret-token', rate_mbit = 4 }}]
            nodes = ['{a}', {{ id = '{b}', rate_mbit = 50 }}]
            [[network]]
            id = '{network}'
            node_rate_mbit = 100"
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
            ("state_dir = 'x'\n[access]\nnodes = ['pl1x']", "entry 1 is \"pl1x\", which is not"),
            ("state_dir = 'x'\n[access]\nnodes = 'pl1x'", "access.nodes must be a list"),
            (
                "state_dir = 'x'\n[access]\nnodes = [{ i = 1 }]",
                "entry 1 has an unknown field \"i\"",
            ),
            (
                "state_dir = 'x'\n[access]\nnodes = [{ rate_mbit = 1 }]",
                "a table with id and rate_mbit",
            ),
            ("state_dir = 'x'\n[access]\nnodes = [{ id = 'x', rate_mbit = -1 }]", "a whole number"),
            (
                &format!(
                    "state_dir = 'x'\n[access]\ntokens = ['{TOKEN}', {{ token = '{TOKEN}', \
                     rate_mbit = 1 }}]"
                ),
                "access.tokens: entry 2 is there already with another rate",
            ),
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
            // Each of these is wrong, too.
            "[{ token = 'hunter2' }]",
            "[{ hunter2hunter2hunter2 = 1 }]",
            "[{ token = 'hunter2hunter2hunter2', rate_mbit = 'hunter2' }]",
            "[{ token = 4815162342 }]",
            "['hunter2hunter2hunter2', { token = 'hunter2hunter2hunter2', rate_mbit = 1 }]",
        ] {
            let e = Config::parse(&format!("state_dir = 'x'\n[access]\ntokens = {tokens}\n"));
            let e = e.unwrap_err();
            for shown in [e.to_string(), format!("{e:?}")] {
                assert!(!shown.contains("hunter") && !shown.contains("4815"), "{shown}");
            }
        }
    }
}

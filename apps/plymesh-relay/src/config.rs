//! The configuration file.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fmt, fs, io};

use aws_lc_rs::hmac;
use plymesh_proto::control::MAX_TOKEN;
use plymesh_proto::identity::NodeId;
use plymesh_proto::issuer::IssuerId;
use plymesh_proto::mesh::{MAX_HOSTS, MAX_RELAYS};
use serde::Deserialize;
use toml::Value;

use crate::callback::Url;
use crate::core::{
    CallbackSettings, ControllerSettings, Group, GroupLimits, MeshLink, MeshRelay, MeshSettings,
    PeerSettings, Settings, hash_token,
};
use crate::front;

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

/// Another program on this computer that accepts connections for the relay.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Front {
    listen: String,
}

/// The file as it is written. Tokens must not get into error messages.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    state_dir: PathBuf,
    listen: Option<Vec<SocketAddr>>,
    tls: Option<Tls>,
    #[serde(default, rename = "front")]
    fronts: Vec<Front>,
    #[serde(default)]
    access: Access,
    #[serde(default, rename = "group")]
    groups: Vec<IssuerGroup>,
    #[serde(default, rename = "peer")]
    peers: Vec<Peer>,
    mesh: Option<Mesh>,
    controller: Option<Controller>,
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
    /// Whether these nodes may let others in that have no access.
    guests: bool,
    callback: Option<AccessCallback>,
}

/// A service that decides about nodes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessCallback {
    url: String,
    /// Text, but the error for something else would contain the value.
    secret: Value,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
    #[serde(default = "default_grace")]
    grace_hours: u64,
    #[serde(default = "default_max_groups")]
    max_groups: usize,
    /// These are for each group.
    #[serde(default = "default_max_nodes")]
    max_nodes: usize,
    #[serde(default)]
    rate_mbit: u64,
}

fn default_timeout() -> u64 {
    3000
}

fn default_grace() -> u64 {
    24
}

fn default_max_groups() -> usize {
    100
}

/// In milliseconds. Nodes that are not registered are disconnected after 10 seconds.
const TIMEOUTS: std::ops::RangeInclusive<u64> = 100..=5000;
const MAX_GRACE_HOURS: u64 = 30 * 24;
const MIN_SECRET: usize = 32;

impl AccessCallback {
    fn read(self) -> Result<(Callback, CallbackSettings), String> {
        let url = Url::parse(&self.url).map_err(|e| format!("url: {e}"))?;
        let secret = self.secret.as_str().filter(|s| s.len() >= MIN_SECRET);
        let Some(secret) = secret else {
            return Err(format!("secret must be text with at least {MIN_SECRET} bytes"));
        };
        let secret = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        if !TIMEOUTS.contains(&self.timeout_ms) {
            let (min, max) = (TIMEOUTS.start(), TIMEOUTS.end());
            return Err(format!("timeout_ms can be {min} to {max}"));
        }
        if self.grace_hours > MAX_GRACE_HOURS {
            return Err(format!("grace_hours can be at most {MAX_GRACE_HOURS}"));
        }
        let timeout = Duration::from_millis(self.timeout_ms);
        let limits =
            GroupLimits { nodes: self.max_nodes, rate: rate(self.rate_mbit), node_rate: None };
        let grace = self.grace_hours * 3600;
        let settings = CallbackSettings { grace, max_groups: self.max_groups, limits };
        Ok((Callback { url, secret, timeout }, settings))
    }
}

impl Default for Access {
    fn default() -> Self {
        Self {
            public: false,
            nodes: Value::Array(Vec::new()),
            tokens: Value::Array(Vec::new()),
            max_nodes: default_max_nodes(),
            rate_mbit: 0,
            guests: true,
            callback: None,
        }
    }
}

/// Nodes with permits from the same issuer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerGroup {
    issuer: String,
    #[serde(default = "default_max_nodes")]
    max_nodes: usize,
    #[serde(default)]
    rate_mbit: u64,
    node_rate_mbit: Option<u64>,
}

/// Another relay.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    name: String,
    /// In the same form as for nodes, `<node ID>@<host>:<port>`.
    address: Option<String>,
    /// Instead, if the other relay connects.
    id: Option<String>,
    /// By their issuers.
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    access: bool,
    #[serde(default)]
    rate_mbit: u64,
}

const MAX_PEER_NAME: usize = 32;

fn check_name(name: &str) -> Result<(), String> {
    let is_simple = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if !(1..=MAX_PEER_NAME).contains(&name.len()) || !name.chars().all(is_simple) {
        return Err(format!("the name needs 1 to {MAX_PEER_NAME} letters, digits or -_."));
    }
    Ok(())
}

/// Reads who a relay is, and where.
fn relay(address: Option<&str>, id: Option<&str>) -> Result<(NodeId, Vec<String>), String> {
    let (id, hosts) = match (address, id) {
        (Some(address), None) => address.split_once('@').ok_or("the address needs an `@`")?,
        (None, Some(id)) => (id, ""),
        _ => return Err("either address or id is needed".into()),
    };
    let node = id.parse().map_err(|_| format!("{id:?} is not a node ID"))?;
    if address.is_none() {
        return Ok((node, Vec::new()));
    }
    if hosts.len() > MAX_HOSTS {
        return Err(format!("the address is longer than {MAX_HOSTS} bytes"));
    }
    let hosts: Vec<_> = hosts.split(',').map(str::to_owned).collect();
    for host in &hosts {
        let port = host.rsplit_once(':').filter(|(name, _)| !name.is_empty());
        let is_valid = host.bytes().all(|b| b.is_ascii_graphic() && !b"@&?".contains(&b));
        if port.is_none_or(|(_, port)| port.parse::<u16>().is_err()) || !is_valid {
            return Err(format!("{host:?} is not a host name with a port"));
        }
    }
    Ok((node, hosts))
}

/// Several relays that pass on packets for each other.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mesh {
    /// Where the controller is, unless this relay has a `[controller]` itself.
    controller: Option<String>,
    #[serde(default)]
    access: bool,
}

/// Tells the relays of a mesh what to do.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Controller {
    #[serde(default, rename = "relay")]
    relays: Vec<ControlledRelay>,
    #[serde(default, rename = "link")]
    links: Vec<ControlledLink>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlledRelay {
    name: String,
    /// One of these, as for a [`Peer`].
    address: Option<String>,
    id: Option<String>,
    #[serde(default)]
    transit_mbit: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlledLink {
    between: [String; 2],
    #[serde(default)]
    rate_mbit: u64,
    #[serde(default)]
    cost: u32,
}

/// In milliseconds. More would be mistaken for a link that does not work.
const MAX_COST: u32 = 1000;

impl Controller {
    fn read(&self) -> Result<ControllerSettings, String> {
        if !(2..=MAX_RELAYS).contains(&self.relays.len()) {
            return Err(format!("2 to {MAX_RELAYS} relays are needed"));
        }
        let mut relays: Vec<MeshRelay> = Vec::new();
        for r in &self.relays {
            let error = |e| format!("relay {:?}: {e}", r.name);
            check_name(&r.name).map_err(error)?;
            let address = relay(r.address.as_deref(), r.id.as_deref());
            let (node, hosts) = address.map_err(error)?;
            if relays.iter().any(|other| other.name == r.name || other.node == node) {
                return Err(error("there is another one with this name or ID".into()));
            }
            let transit_rate = rate(r.transit_mbit);
            relays.push(MeshRelay { name: r.name.clone(), node, hosts, transit_rate });
        }
        let mut links: Vec<MeshLink> = Vec::new();
        for l in &self.links {
            let error =
                |e: String| format!("link between {:?} and {:?}: {e}", l.between[0], l.between[1]);
            let find = |name: &String| {
                let found = relays.iter().position(|r| r.name == *name);
                found.ok_or_else(|| error(format!("there is no relay {name:?}")))
            };
            let (a, b) = (find(&l.between[0])?, find(&l.between[1])?);
            if a == b {
                return Err(error("these are the same".into()));
            }
            if relays[a].hosts.is_empty() && relays[b].hosts.is_empty() {
                return Err(error("one of them needs an address".into()));
            }
            let is_same = |other: &MeshLink| [(a, b), (b, a)].contains(&other.between);
            if links.iter().any(is_same) {
                return Err(error("it is listed twice".into()));
            }
            if l.cost > MAX_COST {
                return Err(error(format!("the cost can be at most {MAX_COST}")));
            }
            links.push(MeshLink { between: (a, b), rate: rate(l.rate_mbit), cost: l.cost });
        }
        Ok(ControllerSettings { relays, links })
    }
}

impl Peer {
    fn read(&self, issuers: &HashMap<IssuerId, GroupLimits>) -> Result<PeerSettings, String> {
        check_name(&self.name)?;
        let (node, hosts) = relay(self.address.as_deref(), self.id.as_deref())?;
        let mut groups = Vec::new();
        for text in &self.groups {
            let id = text.parse().map_err(|_| format!("{text:?} is not the ID of an issuer"))?;
            if !issuers.contains_key(&id) {
                return Err(format!("{id} needs a [[group]] of its own, too"));
            }
            if !groups.contains(&Group::Issuer(id)) {
                groups.push(Group::Issuer(id));
            }
        }
        groups.extend(self.access.then_some(Group::Access));
        if groups.is_empty() {
            return Err("neither groups nor access is set, so nothing would be shared".into());
        }
        let (name, rate) = (self.name.clone(), rate(self.rate_mbit));
        Ok(PeerSettings { name, node, hosts, groups, rate })
    }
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

/// How to reach the service that decides about nodes.
#[derive(Debug, Clone)]
pub struct Callback {
    pub url: Url,
    /// What signs the requests.
    pub secret: hmac::Key,
    pub timeout: Duration,
}

#[derive(Debug)]
pub struct Config {
    /// `None` listens on the default port, with IPv6 only if the system has it.
    pub listen: Option<Vec<SocketAddr>>,
    pub state_dir: PathBuf,
    /// `None` generates a certificate, which is good enough for nodes.
    pub tls: Option<Tls>,
    /// Where other programs on this computer pass on connections.
    pub fronts: Vec<front::Address>,
    pub settings: Settings,
    /// Together with the one in `settings`.
    pub callback: Option<Callback>,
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
            for front in &mut config.fronts {
                if let front::Address::Unix(path) = front {
                    *path = dir.join(&*path);
                }
            }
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
        let fronts = file.fronts.iter().map(|f| f.listen.parse()).collect::<Result<_, _>>();
        let fronts = fronts.map_err(|e| Invalid(format!("front.listen: {e}")))?;
        let mut issuers = HashMap::new();
        for g in &file.groups {
            let Ok(id) = g.issuer.parse::<IssuerId>() else {
                return invalid(format!("group: {:?} is not the ID of an issuer", g.issuer));
            };
            let limits = GroupLimits {
                nodes: g.max_nodes,
                rate: rate(g.rate_mbit),
                node_rate: g.node_rate_mbit.map(rate),
            };
            if issuers.insert(id, limits).is_some() {
                return invalid(format!("group: {id} is listed twice"));
            }
        }
        let mut peers: Vec<PeerSettings> = Vec::new();
        for (i, p) in file.peers.iter().enumerate() {
            let error = |e| invalid(format!("peer {} ({:?}): {e}", i + 1, p.name));
            let peer = match p.read(&issuers) {
                Ok(peer) => peer,
                Err(e) => return error(e),
            };
            if peers.iter().any(|other| other.name == peer.name || other.node == peer.node) {
                return error("there is another one with this name or ID".into());
            }
            peers.push(peer);
        }
        let controller = file.controller.as_ref().map(Controller::read).transpose();
        let controller = controller.map_err(|e| Invalid(format!("controller: {e}")))?;
        let mesh = match &file.mesh {
            Some(m) => {
                let controller = m.controller.as_deref().map(|a| relay(Some(a), None)).transpose();
                let controller =
                    controller.map_err(|e| Invalid(format!("mesh.controller: {e}")))?;
                let mut groups: Vec<_> = issuers.keys().copied().map(Group::Issuer).collect();
                groups.sort_by_key(Group::to_string);
                groups.extend(m.access.then_some(Group::Access));
                Some(MeshSettings { controller, groups })
            }
            None => None,
        };
        let callback = file.access.callback.map(AccessCallback::read).transpose();
        let callback = callback.map_err(|e| Invalid(format!("access.callback: {e}")))?;
        let (callback, callback_settings) = callback.unzip();
        Ok(Self {
            listen: file.listen,
            state_dir: file.state_dir,
            tls: file.tls,
            fronts,
            settings: Settings {
                public: file.access.public,
                nodes,
                tokens,
                access: GroupLimits {
                    nodes: file.access.max_nodes,
                    rate: rate(file.access.rate_mbit),
                    node_rate: None,
                },
                guests: file.access.guests,
                issuers,
                callback: callback_settings,
                node_rate: rate(file.limits.node_rate_mbit),
                total_rate: rate(file.limits.total_rate_mbit),
                sessions: file.limits.max_nodes,
                peers,
                mesh,
                controller,
            },
            callback,
            metrics: file.metrics.map(|m| m.listen),
            log: file.log,
        })
    }
}

#[cfg(test)]
mod tests {
    use plymesh_proto::identity::SecretKey;
    use plymesh_proto::issuer::IssuerKey;

    use super::*;

    const TOKEN: &str = "0123456789abcdef";

    #[test]
    fn nobody_is_allowed_by_default() {
        let c = Config::parse("state_dir = 'x'").unwrap();
        let s = &c.settings;
        assert!(!s.public && s.nodes.is_empty() && s.tokens.is_empty() && s.issuers.is_empty());
        assert_eq!((c.listen, c.tls, c.metrics), (None, None, None));
        assert_eq!((&s.mesh, &s.controller), (&None, &None));
    }

    #[test]
    fn reads_everything() {
        let [node, fast, free] = [(); 3].map(|()| SecretKey::generate().unwrap().node_id());
        let [group, other] = [(); 2].map(|()| IssuerKey::generate().unwrap().id());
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
            [[group]]
            issuer = '{group}'
            max_nodes = 5
            [[group]]
            issuer = '{other}'
            rate_mbit = 16
            node_rate_mbit = 0
            [[peer]]
            name = 'hk'
            address = '{node}@hk.example.com:443,[::1]:9'
            groups = ['{group}', '{other}', '{group}']
            rate_mbit = 8
            [[peer]]
            name = 'sg'
            id = '{fast}'
            access = true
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
        let groups = [
            (group, GroupLimits { nodes: 5, rate: 0, node_rate: None }),
            (other, GroupLimits { nodes: 256, rate: 2_000_000, node_rate: Some(0) }),
        ];
        assert_eq!(s.issuers, HashMap::from(groups));
        assert_eq!((s.sessions, s.node_rate, s.total_rate), (7, 0, 10_000_000));
        let hosts = vec!["hk.example.com:443".into(), "[::1]:9".into()];
        let groups = vec![Group::Issuer(group), Group::Issuer(other)];
        let (hk, sg) = ("hk".into(), "sg".into());
        let peers = [
            PeerSettings { name: hk, node, hosts, groups, rate: 1_000_000 },
            PeerSettings {
                name: sg,
                node: fast,
                hosts: vec![],
                groups: vec![Group::Access],
                rate: 0,
            },
        ];
        assert_eq!(s.peers, peers);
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
        let group = IssuerKey::generate().unwrap().id();
        let ids = [(); 6].map(|()| SecretKey::generate().unwrap().node_id());
        let [a, b, c1, c2, c3, c4] = ids;
        let all: String = text
            .lines()
            .map(|l| {
                l.strip_prefix("# ")
                    .filter(|l| l.contains(" = ") || l.starts_with('['))
                    .unwrap_or(l)
            })
            .map(|l| l.replace("pn1…", &group.to_string()))
            .map(|l| l + "\n")
            .collect();
        let all = ids.iter().fold(all, |all, id| all.replacen("pm1…", &id.to_string(), 1));
        let secret = TOKEN.repeat(2);
        let all = all.replace("secret = \"…\"", &format!("secret = '{secret}'"));
        let all = all.replacen('…', TOKEN, 1).replace('…', "another-secret-token");
        let expected = format!(
            "state_dir = 'x'
            [tls]
            certificate = 'cert.pem'
            key = 'key.pem'
            [access]
            tokens = ['{TOKEN}', {{ token = 'another-secret-token', rate_mbit = 4 }}]
            nodes = ['{a}', {{ id = '{b}', rate_mbit = 50 }}]
            [access.callback]
            url = 'https://auth.example.com/plymesh'
            secret = '{secret}'
            [[group]]
            issuer = '{group}'
            node_rate_mbit = 100
            [[peer]]
            name = 'hk'
            address = '{c1}@hk.example.com:443'
            groups = ['{group}']
            [mesh]
            controller = '{c2}@gz.example.com:443'
            [controller]
            relay = [
                {{ name = 'gz', address = '{c3}@gz.example.com:443' }},
                {{ name = 'hk', address = '{c4}@hk.example.com:443' }},
            ]
            link = [{{ between = ['gz', 'hk'] }}]"
        );
        let (all, expected) = (Config::parse(&all).unwrap(), Config::parse(&expected).unwrap());
        assert_eq!(all.settings, expected.settings);
        assert_eq!((all.tls, all.log), (expected.tls, expected.log));
        let [all, expected] =
            [all.callback, expected.callback].map(|c| c.map(|c| (c.url, c.timeout)));
        assert_eq!(all, expected);
    }

    #[test]
    fn reads_a_mesh() {
        let ids @ [a, b, c] = [(); 3].map(|()| SecretKey::generate().unwrap().node_id());
        let group = IssuerKey::generate().unwrap().id();
        let controller = format!(
            "state_dir = 'x'
            [controller]
            [[controller.relay]]
            name = 'gz'
            address = '{a}@gz.example.com:443,[::1]:9'
            transit_mbit = 8
            [[controller.relay]]
            name = 'hk'
            id = '{b}'
            [[controller.relay]]
            name = 'sg'
            address = '{c}@sg:1'
            [[controller.link]]
            between = ['hk', 'gz']
            rate_mbit = 16
            cost = 5
            [[controller.link]]
            between = ['gz', 'sg']"
        );
        let s = Config::parse(&controller).unwrap().settings;
        assert_eq!(s.mesh, None);
        let c = s.controller.clone().unwrap();
        let hosts = [vec!["gz.example.com:443", "[::1]:9"], vec![], vec!["sg:1"]];
        for (i, (name, rate)) in [("gz", 1_000_000), ("hk", 0), ("sg", 0)].iter().enumerate() {
            let r = &c.relays[i];
            assert_eq!((&r.name[..], r.node, r.transit_rate), (*name, ids[i], *rate));
            assert_eq!(r.hosts, hosts[i]);
        }
        let links = [
            MeshLink { between: (1, 0), rate: 2_000_000, cost: 5 },
            MeshLink { between: (0, 2), rate: 0, cost: 0 },
        ];
        assert_eq!(c.links, links);

        let mesh = |more: &str| {
            let text = format!("state_dir = 'x'\n[[group]]\nissuer = '{group}'\n[mesh]\n{more}");
            Config::parse(&text).unwrap().settings
        };
        let member = mesh(&format!("controller = '{a}@gz:1'\naccess = true"));
        let expected = MeshSettings {
            controller: Some((a, vec!["gz:1".into()])),
            groups: vec![Group::Issuer(group), Group::Access],
        };
        assert_eq!((member.mesh.as_ref(), &member.controller), (Some(&expected), &None));
        let own = mesh("");
        let expected = MeshSettings { controller: None, groups: vec![Group::Issuer(group)] };
        assert_eq!(own.mesh.as_ref(), Some(&expected));

        // Who is who only becomes clear with the ID of the relay.
        let both = |mesh: &Settings| Settings { controller: s.controller.clone(), ..mesh.clone() };
        let stranger = IssuerKey::generate().map(|_| SecretKey::generate().unwrap().node_id());
        let stranger = stranger.unwrap();
        // Copied, but only the name was changed.
        let (mut twice, mut similar) = (s.clone(), s.clone());
        twice.controller.as_mut().unwrap().relays[1].node = ids[0];
        let mut id = *ids[0].as_bytes();
        id[31] ^= 1;
        similar.controller.as_mut().unwrap().relays[1].node = NodeId::from_bytes(id);
        for (settings, id, problem) in [
            (&s, stranger, ""),
            (&member, b, ""),
            (&both(&own), a, ""),
            (&s, a, "which has no [mesh]"),
            (&member, a, "names this relay itself"),
            (&own, a, "needs a controller"),
            (&both(&member), b, "although this relay is one itself"),
            (&both(&own), stranger, "does not list this relay"),
            (&twice, stranger, "they have the same ID"),
            (&similar, stranger, "begin in the same way"),
        ] {
            let result = settings.check(&id).err().unwrap_or_default();
            assert!(
                result.contains(problem) && result.is_empty() == problem.is_empty(),
                "{result}"
            );
        }
    }

    #[test]
    fn mistakes_in_a_mesh_are_reported() {
        let relay = |name: &str, host: &str| {
            let id = SecretKey::generate().unwrap().node_id();
            match host {
                "" => format!("{{ name = '{name}', id = '{id}' }}"),
                _ => format!("{{ name = '{name}', address = '{id}@{host}' }}"),
            }
        };
        let (a, b, c) = (relay("a", "a:1"), relay("b", ""), relay("c", ""));
        let relays = |all: &[&String]| {
            let all: Vec<_> = all.iter().map(|r| r.as_str()).collect();
            format!("[controller]\nrelay = [{}]\n", all.join(", "))
        };
        let links = |all: &str| relays(&[&a, &b, &c]) + "link = [" + all + "]";
        let many: Vec<_> = (0..=MAX_RELAYS).map(|i| relay(&format!("r{i}"), "")).collect();
        let long = relay("d", &format!("{}:1", "d".repeat(MAX_HOSTS)));
        for (text, expected) in [
            (relays(&[&a]), "2 to 64 relays are needed"),
            (relays(&many.iter().collect::<Vec<_>>()), "2 to 64 relays are needed"),
            (relays(&[&a, &a]), "relay \"a\": there is another one"),
            (relays(&[&a, &relay("a", "")]), "relay \"a\": there is another one"),
            (relays(&[&a, &relay("b c", "")]), "relay \"b c\": the name needs"),
            (relays(&[&a, &relay("b", "b")]), "\"b\" is not a host name with a port"),
            (relays(&[&a, &long]), "is longer than 512 bytes"),
            (links("{ between = ['a', 'x'] }"), "between \"a\" and \"x\": there is no relay \"x\""),
            (links("{ between = ['a', 'a'] }"), "these are the same"),
            (links("{ between = ['b', 'c'] }"), "one of them needs an address"),
            (links("{ between = ['a', 'b'] }, { between = ['b', 'a'] }"), "listed twice"),
            (links("{ between = ['a', 'b'], cost = 1001 }"), "at most 1000"),
            (
                "[mesh]\ncontroller = 'pm1x@a:1'".into(),
                "mesh.controller: \"pm1x\" is not a node ID",
            ),
        ] {
            let e = Config::parse(&format!("state_dir = 'x'\n{text}")).unwrap_err().to_string();
            assert!(e.contains(expected), "{text}: {e}");
        }
    }

    #[test]
    fn reads_a_callback() {
        let read = |more: &str| {
            Config::parse(&format!(
                "state_dir = 'x'\n[access]\nrate_mbit = 1\n[access.callback]\n{more}"
            ))
        };
        let secret = "0123456789abcdef0123456789abcdef";
        let usual = read(&format!("url = 'https://a.example'\nsecret = '{secret}'")).unwrap();
        let limits = GroupLimits { nodes: 256, rate: 0, node_rate: None };
        let expected = CallbackSettings { grace: 24 * 3600, max_groups: 100, limits };
        assert_eq!(usual.settings.callback, Some(expected));
        let callback = usual.callback.unwrap();
        assert_eq!(callback.timeout, Duration::from_secs(3));
        assert!(!format!("{callback:?}").contains(secret));

        let all = read(&format!(
            "url = 'http://localhost:9/x'
            secret = '{secret}'
            timeout_ms = 5000
            grace_hours = 0
            max_groups = 1
            max_nodes = 2
            rate_mbit = 8"
        ));
        let all = all.unwrap();
        let limits = GroupLimits { nodes: 2, rate: 1_000_000, node_rate: None };
        let expected = CallbackSettings { grace: 0, max_groups: 1, limits };
        assert_eq!(all.settings.callback, Some(expected));
        assert_eq!(all.callback.unwrap().url, Url::parse("http://localhost:9/x").unwrap());

        for (url, secret, more, problem) in [
            ("http://a.example", secret, "", "url: only a service on the same computer"),
            ("https://a.example", "0123456789", "", "secret must be text"),
            ("https://a.example", secret, "timeout_ms = 9000", "timeout_ms can be 100 to 5000"),
            ("https://a.example", secret, "grace_hours = 9999", "grace_hours can be at most 720"),
        ] {
            let text = format!("url = '{url}'\nsecret = '{secret}'\n{more}");
            let error = read(&text).unwrap_err().to_string();
            assert!(error.starts_with("access.callback: "), "{error}");
            assert!(error.contains(problem) && !error.contains(secret), "{error}");
        }
        let error = read("url = 'https://a.example'\nsecret = 1234567890").unwrap_err();
        assert!(!error.to_string().contains("1234567890"), "{error}");
    }

    #[test]
    fn mistakes_are_reported() {
        let id = IssuerKey::generate().unwrap().id();
        let peer = |name: &str, more: &str| {
            let (id, key) = (id.to_string(), SecretKey::generate().unwrap().node_id());
            let more = more.replace("NETWORK", &id).replace("KEY", &key.to_string());
            format!(
                "state_dir = 'x'\n[[group]]\nissuer = '{id}'\n[[peer]]\nname = '{name}'\n{more}"
            )
        };
        let twice = peer("hk", "id = 'KEY'\naccess = true\n[[peer]]\nname = 'gz'\nid = 'KEY'");
        for (text, expected) in [
            (peer("h k", "id = 'KEY'\naccess = true"), "peer 1 (\"h k\"): the name needs"),
            (peer("hk", "access = true"), "either address or id"),
            (peer("hk", "id = 'KEY'\naddress = 'KEY@a:1'"), "either address or id"),
            (peer("hk", "id = 'pm1x'\naccess = true"), "\"pm1x\" is not a node ID"),
            (peer("hk", "address = 'KEY'"), "needs an `@`"),
            (peer("hk", "address = 'KEY@a'"), "\"a\" is not a host name with a port"),
            (peer("hk", "address = 'KEY@a:1,:2'"), "\":2\" is not a host name"),
            (peer("hk", "id = 'KEY'"), "nothing would be shared"),
            (peer("hk", "id = 'KEY'\ngroups = ['pn1x']"), "\"pn1x\" is not the ID of an issuer"),
            (twice + "\naccess = true", "peer 2 (\"gz\"): there is another one"),
        ] {
            let e = Config::parse(&text).unwrap_err().to_string();
            assert!(e.contains(expected), "{text}: {e}");
        }
        let other = IssuerKey::generate().unwrap().id();
        let unknown = peer("hk", &format!("id = 'KEY'\ngroups = ['{other}']"));
        let e = Config::parse(&unknown).unwrap_err().to_string();
        assert!(e.contains("needs a [[group]] of its own"), "{e}");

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
                &format!("state_dir = 'x'\n[[group]]\nissuer = '{id}'\n[[group]]\nissuer = '{id}'"),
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

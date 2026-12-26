//! The configuration, which the user writes. Nothing in it is needed for nodes in the same
//! network.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use std::{fs, io};

use plymesh::{Access, Builder, Endpoint, NodeId, Policy, Proxy, RelayAddr};
use plymesh_netstack::{Filter, Ports};
use serde::Deserialize;
use serde::de::Error;

use crate::state::write;

pub const CONFIG_FILE: &str = "config.toml";
const POLICY_FILE: &str = "policy.toml";
/// The same as without a file.
const EXAMPLE: &str = include_str!("../../../deploy/plymesh-client.toml");

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    relay: Vec<Relay>,
    network: Vec<Network>,
    pub accelerate: Acceleration,
    /// All data goes through relays, so that others do not learn the address of this node.
    relay_only: bool,
    /// For UDP. Otherwise, it is the one of the last time, as long as nobody else has it.
    pub port: Option<u16>,
    /// Where to accept direct connections over TCP.
    listen_tcp: Vec<SocketAddr>,
    /// For reaching relays. `env` takes it from the environment.
    proxy: Option<String>,
    pub log: String,
    /// In a network with this many others, there are only connections that are used, and to who
    /// manages it. Otherwise each computer would have to keep contact with hundreds.
    #[serde(skip)]
    pub many: usize,
    /// Those that are not used end after this time.
    #[serde(skip)]
    pub idle: Duration,
}

impl Default for Config {
    fn default() -> Self {
        let (relay, listen_tcp) = (Vec::new(), Vec::new());
        Self {
            relay,
            network: Vec::new(),
            accelerate: Acceleration::default(),
            relay_only: false,
            port: None,
            listen_tcp,
            proxy: None,
            log: "info".into(),
            many: 32,
            idle: Duration::from_secs(600),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Relay {
    address: String,
    /// For the policy.
    name: Option<String>,
    token: Option<String>,
    credential: Option<String>,
    /// The file with a certificate, relative to the directory.
    certificate: Option<String>,
    /// The relay lets the members of this network in.
    network: Option<String>,
}

/// Settings for a network that this computer is in.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    name: String,
    /// What other members can connect to through the virtual interface. If it is not there, this
    /// is everything.
    #[serde(default, deserialize_with = "ports")]
    allow: Option<Vec<Ports>>,
}

fn ports<'a, D: serde::Deserializer<'a>>(d: D) -> Result<Option<Vec<Ports>>, D::Error> {
    let all = Vec::<String>::deserialize(d)?;
    all.iter().map(|p| p.parse().map_err(D::Error::custom)).collect::<Result<_, _>>().map(Some)
}

/// For networks that this computer is in, by name. Nothing if everything is allowed.
pub type Filters = HashMap<String, Option<Arc<Filter>>>;

/// Which TCP connections of programs on this computer become streams. These are faster if
/// packets get lost or there are several paths, but do not survive the connection between the
/// two computers. The other side can always do it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "BTreeMap<String, bool>")]
pub struct Acceleration {
    default: bool,
    /// Those with fewer ports come first.
    rules: Vec<(Range, bool)>,
}

/// The first and the last port.
type Range = (u16, u16);

/// The usual ports of protocols. Nobody looks into the connections.
const PROTOCOLS: [(&str, &[Range]); 12] = [
    ("http", &[(80, 80), (8000, 8000), (8080, 8080)]),
    ("https", &[(443, 443), (8443, 8443)]),
    ("mongodb", &[(27017, 27017)]),
    ("mysql", &[(3306, 3306)]),
    ("nfs", &[(2049, 2049)]),
    ("postgres", &[(5432, 5432)]),
    ("rdp", &[(3389, 3389)]),
    ("redis", &[(6379, 6379)]),
    ("smb", &[(445, 445), (139, 139)]),
    ("sqlserver", &[(1433, 1433)]),
    ("ssh", &[(22, 22)]),
    ("vnc", &[(5900, 5999)]),
];
/// They stay open for long, and it is a nuisance if they end.
const LASTING: [&str; 2] = ["ssh", "rdp"];

impl Default for Acceleration {
    fn default() -> Self {
        Self::try_from(BTreeMap::new()).expect("there are no mistakes")
    }
}

impl TryFrom<BTreeMap<String, bool>> for Acceleration {
    type Error = String;

    fn try_from(all: BTreeMap<String, bool>) -> Result<Self, String> {
        let (mut ports, mut named) = (Vec::new(), Vec::new());
        for (name, is_on) in &all {
            let port = |s: &str| s.parse::<u16>().ok().filter(|p| *p > 0);
            let (first, last) = name.split_once('-').unwrap_or((name, name));
            if let (Some(first), Some(last)) = (port(first), port(last))
                && first <= last
            {
                ports.push(((first, last), *is_on));
            } else if let Some((_, ranges)) = PROTOCOLS.iter().find(|(n, _)| n == name) {
                named.extend(ranges.iter().map(|r| (*r, *is_on)));
            } else if name != "default" {
                let known = PROTOCOLS.map(|(n, _)| n).join(", ");
                return Err(format!(
                    "{name:?} is neither \"default\", nor ports like \"8000-8100\", nor one of {known}"
                ));
            }
        }
        for (name, ranges) in PROTOCOLS {
            if LASTING.contains(&name) && !all.contains_key(name) {
                named.extend(ranges.iter().map(|r| (*r, false)));
            }
        }
        // Ports win over names if there are equally many.
        ports.extend(named);
        ports.sort_by_key(|((first, last), _)| last - first);
        Ok(Self { default: all.get("default").copied().unwrap_or(true), rules: ports })
    }
}

impl Acceleration {
    /// Whether to do it for connections to this port.
    pub fn includes(&self, port: u16) -> bool {
        let rule = self.rules.iter().find(|((first, last), _)| (*first..=*last).contains(&port));
        rule.map_or(self.default, |(_, is_on)| *is_on)
    }
}

/// A relay from the configuration.
pub struct ConfiguredRelay {
    pub addr: RelayAddr,
    /// Empty if only a network gives access.
    pub access: Vec<Access>,
    /// Members of a network of this computer can use the relay with it, too.
    pub token: Option<String>,
    pub network: Option<String>,
}

fn invalid(path: &Path, e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))
}

/// Nothing if there is no such file.
fn read(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

impl Config {
    /// If there is no file, the user gets one with explanations. It does not matter if that
    /// fails.
    pub fn prepare(directory: &Path) {
        let path = directory.join(CONFIG_FILE);
        if let Ok(false) = path.try_exists() {
            let _ = write(&path, EXAMPLE.as_bytes());
        }
    }

    pub fn load(directory: &Path) -> io::Result<Self> {
        let path = directory.join(CONFIG_FILE);
        let Some(text) = read(&path)? else { return Ok(Self::default()) };
        // The message must not show the line, which may contain a token.
        toml::from_str(&text).map_err(|e: toml::de::Error| {
            let before = e.span().map_or("", |s| text.get(..s.start).unwrap_or_default());
            invalid(&path, format!("line {}: {}", before.lines().count().max(1), e.message()))
        })
    }

    pub fn has_relays(&self) -> bool {
        !self.relay.is_empty()
    }

    pub fn relays(&self, directory: &Path) -> io::Result<Vec<ConfiguredRelay>> {
        let path = directory.join(CONFIG_FILE);
        let read = |r: &Relay| {
            let addr: RelayAddr = r.address.parse().map_err(|e| invalid(&path, e))?;
            let mut access = Vec::new();
            access.extend(r.token.clone().map(Access::Token));
            access.extend(r.credential.clone().map(Access::Credential));
            if let Some(file) = &r.certificate {
                let file = directory.join(file);
                access.push(Access::Certificate(fs::read(&file).map_err(|e| invalid(&file, e))?));
            }
            if access.is_empty() && r.network.is_none() {
                access.push(Access::Listed);
            }
            let (token, network) = (r.token.clone(), r.network.clone());
            Ok(ConfiguredRelay { addr, access, token, network })
        };
        self.relay.iter().map(read).collect()
    }

    pub fn filters(&self, directory: &Path) -> io::Result<Filters> {
        let mut all = Filters::new();
        for n in &self.network {
            let filter = n.allow.as_ref().map(|open| Arc::new(Filter::new(open.clone())));
            if all.insert(n.name.clone(), filter).is_some() {
                let text = format!("the network {:?} is there twice", n.name);
                return Err(invalid(&directory.join(CONFIG_FILE), text));
            }
        }
        Ok(all)
    }

    pub fn builder(&self, directory: &Path) -> io::Result<Builder> {
        let path = directory.join(CONFIG_FILE);
        let mut builder = Endpoint::builder();
        let relays = self.relays(directory)?;
        let named = self.relay.iter().zip(&relays);
        let names: Vec<(&str, NodeId)> =
            named.filter_map(|(r, c)| Some((r.name.as_deref()?, c.addr.node))).collect();
        for ConfiguredRelay { addr, access, .. } in &relays {
            builder = access.iter().fold(builder, |b, a| b.relay(addr.clone(), a.clone()));
        }
        builder = self.listen_tcp.iter().fold(builder, |b, addr| b.listen_tcp(*addr));
        if self.relay_only {
            builder = builder.relay_only();
        }
        let proxy = match self.proxy.as_deref() {
            None => None,
            Some("env") => Proxy::from_env().map_err(|e| invalid(&path, e))?,
            Some(url) => Some(url.parse::<Proxy>().map_err(|e| invalid(&path, e))?),
        };
        builder = builder.proxy(proxy);
        let path = directory.join(POLICY_FILE);
        if let Some(text) = read(&path)? {
            let policy = Policy::from_toml(&text, &names).map_err(|e| invalid(&path, e))?;
            builder = builder.policy(policy);
        }
        Ok(builder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_is_valid() {
        let config: Config = toml::from_str(EXAMPLE).unwrap();
        assert!(!config.has_relays() && config.network.is_empty());
        assert_eq!(config.accelerate, Acceleration::default());
        // With everything that is only a comment.
        let is_setting = |l: &&str| l.strip_prefix("# ").is_some_and(|l| l.contains(" = "));
        let all: Vec<_> = EXAMPLE
            .lines()
            .filter(|l| is_setting(l) || l.starts_with("# [[") || !l.starts_with('#'))
            .map(|l| l.trim_start_matches("# "))
            .collect();
        let config: Config = toml::from_str(&all.join("\n")).unwrap();
        assert!(config.has_relays() && !config.listen_tcp.is_empty() && config.proxy.is_some());
        assert!(config.filters(Path::new("")).unwrap()["home"].is_some());
        assert!(!config.accelerate.includes(5005));
    }

    #[test]
    fn networks_have_settings() {
        let networks = |text: &str| {
            let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
            config.filters(Path::new("")).map_err(|e| e.to_string())
        };
        let all = networks(
            "[[network]]\nname = 'a'\nallow = ['tcp:22', 'udp:9-10']\n[[network]]\nname = 'b'",
        );
        let all = all.unwrap();
        let open = |n: &Option<Arc<Filter>>| n.as_ref().map(|f| f.open().len());
        assert_eq!(open(&all["a"]), Some(2));
        // Without a list, everything is allowed.
        assert_eq!(open(&all["b"]), None);
        assert_eq!(open(&networks("[[network]]\nname = 'a'\nallow = []").unwrap()["a"]), Some(0));
        let e = networks("[[network]]\nname = 'a'\nallow = ['ssh']").unwrap_err();
        assert!(e.contains("tcp:22"), "{e}");
        let one = "[[network]]\nname = 'a'\nallow = []\n";
        assert!(networks(&one.repeat(2)).unwrap_err().contains("twice"));
        // A mistake must not leave everything open.
        assert!(networks("[[network]]\nname = 'a'\nalow = []").is_err());
        assert!(networks("[[network]]\nallow = []").is_err());
    }

    #[test]
    fn protocols_are_accelerated_if_the_user_wants_it() {
        let read = |text: &str| {
            let config = toml::from_str::<Config>(&format!("[accelerate]\n{text}"));
            config.map(|c| c.accelerate).map_err(|e| e.message().to_owned())
        };
        let on = |text: &str| {
            let a = read(text).unwrap();
            let ports = [22, 80, 443, 445, 3389, 5901, 9000];
            ports.into_iter().filter(|p| a.includes(*p)).collect::<Vec<_>>()
        };
        assert_eq!(on(""), [80, 443, 445, 5901, 9000]);
        assert_eq!(on("ssh = true\nvnc = false"), [22, 80, 443, 445, 9000]);
        assert!(on("default = false").is_empty());
        assert_eq!(on("default = false\nsmb = true\n9000 = true"), [445, 9000]);
        // Whatever is more specific matters.
        assert_eq!(on("1-10000 = false\nhttp = true\n443 = true"), [80, 443]);
        assert_eq!(on("ssh = false\n22 = true\n5900-5999 = false\n5901 = true"), {
            [22, 80, 443, 445, 5901, 9000]
        });
        for bad in ["shh = true", "0 = true", "9-8 = true", "70000 = true", "http = 'yes'"] {
            assert!(read(bad).is_err(), "{bad}");
        }
        assert!(read("shh = true").unwrap_err().contains("ssh"));
    }

    #[test]
    fn users_get_a_file() {
        let dir = std::env::temp_dir().join(format!("plymesh-client-new-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Config::prepare(&dir);
        assert_eq!(Config::load(&dir).unwrap().accelerate, Acceleration::default());
        // What is there stays.
        // Some editors put a mark at the beginning.
        fs::write(dir.join(CONFIG_FILE), "\u{feff}port = 7").unwrap();
        Config::prepare(&dir);
        assert_eq!(Config::load(&dir).unwrap().port, Some(7));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mistakes_do_not_show_secrets() {
        let dir = std::env::temp_dir().join(format!("plymesh-client-cfg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(CONFIG_FILE), "\n[[relay]]\naddress = 'x'\ntoken = 'hunter2' x")
            .unwrap();
        let e = Config::load(&dir).err().unwrap().to_string();
        assert!(!e.contains("hunter2") && e.contains("line 4"), "{e}");
        fs::remove_dir_all(&dir).unwrap();
    }
}

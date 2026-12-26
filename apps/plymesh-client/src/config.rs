//! The configuration, which the user writes. Nothing in it is needed for nodes in the same
//! network.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use std::{fs, io};

use plymesh::{Access, Builder, Endpoint, NodeId, Policy, Proxy, RelayAddr};
use serde::Deserialize;

pub const CONFIG_FILE: &str = "config.toml";
const POLICY_FILE: &str = "policy.toml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    relay: Vec<Relay>,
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
        let text = include_str!("../../../deploy/plymesh-client.toml");
        assert!(!toml::from_str::<Config>(text).unwrap().has_relays());
        // With everything that is only a comment.
        let is_setting = |l: &&str| l.strip_prefix("# ").is_some_and(|l| l.contains(" = "));
        let all: Vec<_> = text
            .lines()
            .filter(|l| is_setting(l) || l.starts_with("# [["))
            .map(|l| l.trim_start_matches("# "))
            .collect();
        let config: Config = toml::from_str(&all.join("\n")).unwrap();
        assert!(config.has_relays() && !config.listen_tcp.is_empty() && config.proxy.is_some());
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

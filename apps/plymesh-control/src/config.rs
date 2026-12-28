//! The configuration, which the user writes. Networks, keys and relays are not there, but in the
//! files of the program, which commands change.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::{fs, io};

use plymesh::{Builder, Endpoint, Proxy};
use plymesh_callback::{DEFAULT_TIMEOUT_MS, Settings};
use plymesh_network::{Subnet, is_name};
use plymesh_system::files::{read, write};
use serde::de::Error;
use serde::{Deserialize, Deserializer};
use toml::Value;

pub const CONFIG_FILE: &str = "config.toml";
const WEB_PORT: u16 = 41080;
/// The same as without a file.
const EXAMPLE: &str = include_str!("../../../deploy/plymesh-control.toml");

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// For UDP. Otherwise, it is the one of the last time, as long as nobody else has it.
    pub port: Option<u16>,
    /// Where to accept direct connections over TCP.
    listen_tcp: Vec<SocketAddr>,
    /// Members only come through relays, and do not learn the address of this computer.
    pub relay_only: bool,
    /// For reaching relays. `env` takes it from the environment.
    proxy: Option<String>,
    pub log: String,
    pub web: WebSettings,
    auth: Vec<Auth>,
}

/// The web page, see [`crate::web`].
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WebSettings {
    pub listen: Vec<SocketAddr>,
    /// Other programs that say where a request comes from.
    #[serde(deserialize_with = "read_proxies")]
    pub proxies: Vec<Subnet>,
}

impl Default for WebSettings {
    fn default() -> Self {
        Self { listen: vec![(Ipv4Addr::LOCALHOST, WEB_PORT).into()], proxies: Vec::new() }
    }
}

/// Addresses, or ranges of them.
fn read_proxies<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<Subnet>, D::Error> {
    let read = |text: String| {
        let one = |ip: IpAddr| Subnet::new(ip, if ip.is_ipv4() { 32 } else { 128 }).ok();
        let subnet = text.parse().ok().or_else(|| one(text.parse().ok()?));
        let error = || format!("{text:?} is not an address, and not a range like 172.16.0.0/12");
        subnet.ok_or_else(|| D::Error::custom(error()))
    };
    Vec::<String>::deserialize(from)?.into_iter().map(read).collect()
}

/// A service that decides who can join.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    name: String,
    url: String,
    /// Text, but the error for something else would contain the value.
    secret: Value,
    timeout_ms: Option<u64>,
}

impl Default for Config {
    fn default() -> Self {
        let (port, listen_tcp, proxy) = (None, Vec::new(), None);
        let (log, auth) = ("info".into(), Vec::new());
        let web = WebSettings::default();
        Self { port, listen_tcp, relay_only: false, proxy, log, web, auth }
    }
}

fn invalid(path: &Path, e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))
}

impl Config {
    /// If there is no file, the user gets one with explanations. It does not matter if that
    /// fails.
    pub fn prepare(directory: &Path) {
        let path = directory.join(CONFIG_FILE);
        if let Ok(false) = fs::exists(&path) {
            let _ = write(&path, EXAMPLE.as_bytes());
        }
    }

    pub fn load(directory: &Path) -> io::Result<Self> {
        let path = directory.join(CONFIG_FILE);
        let Some(text) = read(&path)? else { return Ok(Self::default()) };
        // The message must not show the line, which may contain a password.
        toml::from_str(&text).map_err(|e: toml::de::Error| {
            let before = e.span().map_or("", |s| text.get(..s.start).unwrap_or_default());
            invalid(&path, format!("line {}: {}", before.lines().count().max(1), e.message()))
        })
    }

    /// The services that decide who can join, by name.
    pub fn services(&self, directory: &Path) -> io::Result<BTreeMap<String, Settings>> {
        let mut all = BTreeMap::new();
        for a in &self.auth {
            let settings = match is_name(&a.name) {
                false => Err("a name has up to 63 lowercase letters, digits and \"-\"".into()),
                true => {
                    let timeout = a.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
                    Settings::new(&a.url, a.secret.as_str(), timeout)
                }
            };
            let settings = settings.and_then(|new| match all.insert(a.name.clone(), new) {
                None => Ok(()),
                Some(_) => Err("there is another one".into()),
            });
            let path = directory.join(CONFIG_FILE);
            settings.map_err(|e| invalid(&path, format!("[[auth]] {:?}: {e}", a.name)))?;
        }
        Ok(all)
    }

    pub fn builder(&self, directory: &Path) -> io::Result<Builder> {
        let path = directory.join(CONFIG_FILE);
        let mut builder = Endpoint::builder();
        builder = self.listen_tcp.iter().fold(builder, |b, addr| b.listen_tcp(*addr));
        if self.relay_only {
            builder = builder.relay_only();
        }
        let proxy = match self.proxy.as_deref() {
            None => None,
            Some("env") => Proxy::from_env().map_err(|e| invalid(&path, e))?,
            Some(url) => Some(url.parse::<Proxy>().map_err(|e| invalid(&path, e))?),
        };
        Ok(builder.proxy(proxy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_is_valid() {
        let config: Config = toml::from_str(EXAMPLE).unwrap();
        assert!(config.port.is_none() && !config.relay_only && config.log == "info");
        // With everything that is only a comment.
        let is_setting = |l: &&str| {
            l.strip_prefix("# ").is_some_and(|l| l.contains(" = ") || l.starts_with('['))
        };
        let all: Vec<_> =
            EXAMPLE.lines().filter(is_setting).map(|l| l.trim_start_matches("# ")).collect();
        let config: Config = toml::from_str(&all.join("\n")).unwrap();
        assert!(config.port.is_some() && !config.listen_tcp.is_empty() && config.proxy.is_some());
        assert!(config.services(Path::new("x")).unwrap().contains_key("login"));
        assert!(config.web.listen.len() == 2 && config.web.proxies.len() == 2);
        assert!(toml::from_str::<Config>("prot = 5").is_err());
    }

    #[test]
    fn the_web_page_is_only_here_by_default() {
        let read = |text: &str| toml::from_str::<Config>(text).map(|c| c.web);
        for text in ["", "[web]", "[web]\nproxies = ['127.0.0.1']"] {
            assert_eq!(read(text).unwrap().listen, ["127.0.0.1:41080".parse().unwrap()]);
        }
        assert!(read("[web]\nlisten = []").unwrap().listen.is_empty());
        let web = read("[web]\nproxies = ['::1', '172.16.0.0/12']").unwrap();
        assert_eq!(web.proxies, ["::1/128", "172.16.0.0/12"].map(|s| s.parse().unwrap()));
        for bad in ["proxies = ['nginx']", "proxies = ['172.16.0.1/12']", "listen = [':5']"] {
            assert!(read(&format!("[web]\n{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn mistakes_in_services_are_reported() {
        const SECRET: &str = "0123456789abcdef0123456789abcdef";
        let service = |name: &str, url: &str, secret: &str| {
            format!("[[auth]]\nname = '{name}'\nurl = '{url}'\nsecret = {secret}\n")
        };
        let (good, secret) = ("https://a.example", format!("'{SECRET}'"));
        let one = service("a", good, &secret);
        for (text, expected) in [
            (one.repeat(2), "there is another one"),
            (service("A b", good, &secret), "a name has"),
            (service("a", "http://a.example", &secret), "url: only a service on the same"),
            (service("a", good, "'0123456789'"), "secret must be text"),
            (service("a", good, "1234567890"), "secret must be text"),
            (one + "timeout_ms = 1", "timeout_ms can be"),
        ] {
            let config: Config = toml::from_str(&text).unwrap();
            let error = config.services(Path::new("x")).unwrap_err().to_string();
            assert!(error.contains(expected) && !error.contains("123456"), "{error}");
        }
    }
}

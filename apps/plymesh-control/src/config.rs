//! The configuration, which the user writes. Networks, keys and relays are not there, but in the
//! files of the program, which commands change.

use std::net::SocketAddr;
use std::path::Path;
use std::{fs, io};

use plymesh::{Builder, Endpoint, Proxy};
use plymesh_system::files::{read, write};
use serde::Deserialize;

pub const CONFIG_FILE: &str = "config.toml";
/// The same as without a file.
const EXAMPLE: &str = include_str!("../../../deploy/plymesh-control.toml");

#[derive(Debug, Deserialize)]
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
}

impl Default for Config {
    fn default() -> Self {
        let (port, listen_tcp, proxy) = (None, Vec::new(), None);
        Self { port, listen_tcp, relay_only: false, proxy, log: "info".into() }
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
        let is_setting = |l: &&str| l.strip_prefix("# ").is_some_and(|l| l.contains(" = "));
        let all: Vec<_> =
            EXAMPLE.lines().filter(is_setting).map(|l| l.trim_start_matches("# ")).collect();
        let config: Config = toml::from_str(&all.join("\n")).unwrap();
        assert!(config.port.is_some() && !config.listen_tcp.is_empty() && config.proxy.is_some());
        assert!(toml::from_str::<Config>("prot = 5").is_err());
    }
}

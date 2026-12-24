//! Reaches relays through an HTTP proxy.

use std::net::SocketAddr;
use std::str::FromStr;
use std::{env, fmt, io};

use plymesh_proto::proxy::{check, request};
use plymesh_proto::websocket::head_len;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};

use crate::addr::InvalidAddr;
use crate::driver::connect_tcp;

const DEFAULT_PORT: u16 = 80;

/// An HTTP proxy, for networks where nothing else leads outside.
///
/// The text form is `http://<host>:<port>`, or `http://<user>:<password>@<host>:<port>`
/// if the proxy asks for a password. Special characters in the user name and password are
/// written as `%` and two hexadecimal digits. The proxy must allow `CONNECT`.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    /// With a port.
    host: String,
    /// The user name and the password, separated by a colon.
    credentials: Option<String>,
}

impl Proxy {
    /// The proxy from the environment variable `https_proxy` or `HTTPS_PROXY`, if any.
    /// `NO_PROXY` has no effect.
    pub fn from_env() -> Result<Option<Self>, InvalidAddr> {
        let mut values = ["https_proxy", "HTTPS_PROXY"].into_iter().filter_map(env::var_os);
        let Some(value) = values.find(|v| !v.is_empty()) else { return Ok(None) };
        value.to_str().ok_or(InvalidAddr("not a proxy"))?.parse().map(Some)
    }

    /// Asks for a connection to `host`, which has a port. IP addresses to start from are
    /// given in `local`.
    pub(crate) async fn connect(&self, host: &str, local: &[SocketAddr]) -> io::Result<TcpStream> {
        let mut stream = self.reach(local).await?;
        stream.set_nodelay(true)?;
        let request = request(host, self.credentials.as_deref()).map_err(io::Error::other)?;
        stream.write_all(&request).await?;
        let mut received = Vec::new();
        loop {
            if let Some(len) = head_len(&received).map_err(io::Error::other)? {
                check(&received[..len]).map_err(io::Error::other)?;
                // The relay does not speak first.
                return match received.len() == len {
                    true => Ok(stream),
                    false => Err(io::ErrorKind::InvalidData.into()),
                };
            }
            if stream.read_buf(&mut received).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    async fn reach(&self, local: &[SocketAddr]) -> io::Result<TcpStream> {
        let mut error = io::Error::from(io::ErrorKind::NotFound);
        for addr in lookup_host(&self.host).await? {
            // A proxy on this computer cannot be reached from other addresses.
            let local = local.iter().find(|l| l.is_ipv4() == addr.is_ipv4());
            let local = local.filter(|_| !addr.ip().is_loopback()).copied();
            match connect_tcp(addr, local).await {
                Ok(stream) => return Ok(stream),
                Err(e) => error = e,
            }
        }
        Err(error)
    }
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Proxy(")?;
        if self.credentials.is_some() {
            f.write_str("..@")?;
        }
        write!(f, "{})", self.host)
    }
}

impl FromStr for Proxy {
    type Err = InvalidAddr;

    fn from_str(s: &str) -> Result<Self, InvalidAddr> {
        let rest = match s.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
            Some(_) => return Err(InvalidAddr("only http:// proxies are supported")),
            None => s,
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (credentials, host) = match rest.rsplit_once('@') {
            Some((c, host)) => (Some(credentials(c)?), host),
            None => (None, rest),
        };
        // Colons inside of brackets belong to an IPv6 address.
        let (name, port) = match host.rsplit_once(':') {
            Some((name, port)) if !port.ends_with(']') => (name, port.parse().ok()),
            _ => (host, Some(DEFAULT_PORT)),
        };
        let is_ipv6 = name.starts_with('[') && name.ends_with(']');
        let unusual = |b: u8| !(b.is_ascii_alphanumeric() || b"-._".contains(&b) || b >= 0x80);
        let is_name = !name.is_empty() && !name.bytes().any(unusual);
        match port {
            Some(port) if is_name || is_ipv6 => {
                Ok(Self { host: format!("{name}:{port}"), credentials })
            }
            _ => Err(InvalidAddr("a proxy needs a host name and a port")),
        }
    }
}

fn credentials(text: &str) -> Result<String, InvalidAddr> {
    let (user, password) = text.split_once(':').unwrap_or((text, ""));
    let invalid = InvalidAddr("not a user name and password");
    let decode = |s| decode(s).filter(|s| !s.contains(|c: char| c.is_control())).ok_or(invalid);
    let (user, password) = (decode(user)?, decode(password)?);
    // The proxy could not tell where it ends.
    if user.contains(':') { Err(invalid) } else { Ok(format!("{user}:{password}")) }
}

/// Replaces `%` and two digits by the byte they stand for.
fn decode(text: &str) -> Option<String> {
    let mut parts = text.split('%');
    let mut out = parts.next()?.as_bytes().to_vec();
    for part in parts {
        let (digits, rest) = part.split_at_checked(2)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        out.push(u8::from_str_radix(digits, 16).ok()?);
        out.extend_from_slice(rest.as_bytes());
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn text_is_understood() {
        let parse = |s: &str| s.parse::<Proxy>().map(|p| (p.host, p.credentials));
        let host = |s: &str| Ok((s.to_owned(), None));
        assert_eq!(parse("http://proxy.example.com:3128"), host("proxy.example.com:3128"));
        assert_eq!(parse("HTTP://proxy.example.com/"), host("proxy.example.com:80"));
        assert_eq!(parse("127.0.0.1:7890"), host("127.0.0.1:7890"));
        assert_eq!(parse("http://[::1]:8080"), host("[::1]:8080"));
        assert_eq!(parse("http://[::1]"), host("[::1]:80"));
        let with = |c: &str| Ok(("a:1".to_owned(), Some(c.to_owned())));
        assert_eq!(parse("http://user:secret@a:1"), with("user:secret"));
        assert_eq!(parse("http://user@a:1"), with("user:"));
        assert_eq!(parse("http://corp%5Cuser:p%40s%3as%25@a:1"), with("corp\\user:p@s:s%"));
        assert_eq!(parse("http://a@b:c:d@a:1"), with("a@b:c:d"));
    }

    #[test]
    fn mistakes_are_noticed() {
        for bad in [
            "",
            "http://",
            "http://:80",
            "https://a:1",
            "socks5://a:1",
            "http://a:x",
            "http://a:70000",
            "http://a:1/path",
            "http://a b:1",
            "http://::1:80",
            "http://u%2:p@a:1",
            "http://u%+1:p@a:1",
            "http://u%ff:p@a:1",
            "http://u%0a:p@a:1",
            "http://u%3Ax:p@a:1",
        ] {
            assert!(bad.parse::<Proxy>().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_password_is_not_shown() {
        let p: Proxy = "http://user:secret@a:1".parse().unwrap();
        assert_eq!(format!("{p:?}"), "Proxy(..@a:1)");
        assert_eq!(format!("{:?}", "a:1".parse::<Proxy>().unwrap()), "Proxy(a:1)");
    }

    /// The answer arrives in pieces, and what follows belongs to the relay.
    #[tokio::test]
    async fn the_answer_decides() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy: Proxy = listener.local_addr().unwrap().to_string().parse().unwrap();
        let answers = ["200 OK\r\nVia: x\r\n\r\n", "403 No\r\n\r\n", "200 OK\r\n\r\nx", "200 OK"];
        for (i, answer) in answers.iter().enumerate() {
            let serve = async {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while head_len(&request).unwrap().is_none() {
                    s.read_buf(&mut request).await.unwrap();
                }
                assert!(request.starts_with(b"CONNECT relay.test:443 HTTP/1.1\r\n"));
                s.write_all(b"HTTP/1.1 ").await.unwrap();
                tokio::task::yield_now().await;
                s.write_all(answer.as_bytes()).await.unwrap();
                if i == 0 {
                    let mut byte = [0];
                    s.read_exact(&mut byte).await.unwrap();
                    s.write_all(&byte).await.unwrap();
                }
            };
            // The address to start from does not matter on the same computer.
            let local = ["192.0.2.1:0".parse().unwrap()];
            let use_it = async {
                let Ok(mut s) = proxy.connect("relay.test:443", &local).await else { return false };
                s.write_all(b"x").await.unwrap();
                s.read_u8().await.unwrap() == b'x'
            };
            assert_eq!(tokio::join!(serve, use_it).1, i == 0, "{answer}");
        }
    }
}

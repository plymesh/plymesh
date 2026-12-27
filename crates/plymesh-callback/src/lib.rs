//! Asks a service of the operator, who writes it in any language, whether somebody is allowed to
//! do something. Used by the programs that let others in, not meant for developers.
//!
//! Each question is a signed HTTP request over a connection of its own. What it says is up to
//! the program.

use std::io;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_lc_rs::hmac;
use plymesh_proto::websocket::head_len;
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

const MAX_RESPONSE: usize = 64 * 1024;
/// Between trying several addresses.
const NEXT_ADDRESS: Duration = Duration::from_millis(250);
/// In milliseconds. Those who wait for the answer give up after 10 seconds.
const TIMEOUTS: RangeInclusive<u64> = 100..=5000;
pub const DEFAULT_TIMEOUT_MS: u64 = 3000;
const MIN_SECRET: usize = 32;

/// How to reach a service.
#[derive(Debug, Clone)]
pub struct Settings {
    pub url: Url,
    /// What signs the requests.
    secret: hmac::Key,
    pub timeout: Duration,
}

impl Settings {
    /// From what the operator wrote. The secret is nothing if it was not text. Errors do not
    /// contain it.
    pub fn new(url: &str, secret: Option<&str>, timeout_ms: u64) -> Result<Self, String> {
        let url = Url::parse(url).map_err(|e| format!("url: {e}"))?;
        let Some(secret) = secret.filter(|s| s.len() >= MIN_SECRET) else {
            return Err(format!("secret must be text with at least {MIN_SECRET} bytes"));
        };
        let secret = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        if !TIMEOUTS.contains(&timeout_ms) {
            let (min, max) = (TIMEOUTS.start(), TIMEOUTS.end());
            return Err(format!("timeout_ms can be {min} to {max}"));
        }
        Ok(Self { url, secret, timeout: Duration::from_millis(timeout_ms) })
    }
}

/// A service that can be asked.
pub struct Service {
    settings: Settings,
    program: &'static str,
    tls: Option<TlsConnector>,
    /// How the last question went, if there was one.
    last: Mutex<Option<Result<(), String>>>,
}

impl Service {
    /// The service hears the name of the program.
    pub fn new(settings: Settings, program: &'static str) -> io::Result<Self> {
        let tls = settings.url.is_encrypted.then(client_config).transpose()?;
        let tls = tls.map(|c| TlsConnector::from(Arc::new(c)));
        Ok(Self { settings, program, tls, last: Mutex::default() })
    }

    /// Returns the status and the body.
    async fn send(&self, body: &[u8], now: u64) -> io::Result<(u16, Vec<u8>)> {
        let Settings { url, secret, .. } = &self.settings;
        let mut signed = hmac::Context::with_key(secret);
        signed.update(now.to_string().as_bytes());
        signed.update(body);
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Plymesh-Timestamp: {now}\r\nPlymesh-Signature: {}\r\nConnection: close\r\n\r\n",
            url.path,
            url.host(),
            self.program,
            body.len(),
            hex(signed.sign().as_ref()),
        );
        let request = [head.as_bytes(), body].concat();
        let stream = connect(&url.name, url.port).await?;
        match &self.tls {
            None => exchange(stream, &request).await,
            Some(tls) => {
                let name = ServerName::try_from(url.name.clone()).map_err(io::Error::other)?;
                exchange(tls.connect(name, stream).await?, &request).await
            }
        }
    }

    /// `now` is the time in seconds since 1970. `read` gets the answer, and fails if that has
    /// not the right form. Any failure means that the service does not work at the moment, so it
    /// must not be taken for a refusal.
    pub async fn ask<T>(
        &self,
        body: &[u8],
        now: u64,
        read: impl FnOnce(&[u8]) -> Result<T, String>,
    ) -> Result<T, String> {
        let result = match timeout(self.settings.timeout, self.send(body, now)).await {
            Ok(Ok((200..=299, body))) => read(&body),
            Ok(Ok((status, _))) => Err(format!("status {status}")),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("it took too long".into()),
        };
        let new = result.as_ref().map(|_| ()).map_err(Clone::clone);
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner).replace(new);
        let was_available = !matches!(last, Some(Err(_)));
        // Each failure is reported once.
        let service = self.settings.url.host();
        match &result {
            Ok(_) if !was_available => info!(service, "the service for access answers again"),
            Err(error) if was_available => {
                warn!(service, error, "the service for access does not work");
            }
            Err(error) => debug!(service, error, "the service for access does not work"),
            Ok(_) => {}
        }
        result
    }

    /// How the last question went, if there was one.
    pub fn last(&self) -> Option<Result<(), String>> {
        self.last.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// Where the service is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    is_encrypted: bool,
    /// Without brackets around an IPv6 address.
    name: String,
    port: u16,
    /// Starts with a slash.
    path: String,
}

impl Url {
    pub fn parse(text: &str) -> Result<Self, String> {
        if !text.bytes().all(|b| b.is_ascii_graphic()) || text.contains(['#', '\\']) {
            return Err("it has characters that are not allowed".into());
        }
        let (scheme, rest) = text.split_once("://").ok_or("it must start with https://")?;
        let is_encrypted = match scheme {
            "https" => true,
            "http" => false,
            _ => return Err("it must start with https://".into()),
        };
        let (host, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        if host.contains('@') {
            return Err("it must not contain a user name".into());
        }
        let (name, port) = match host.strip_prefix('[') {
            Some(v6) => {
                let (name, port) = v6.split_once(']').ok_or("the address needs a ]")?;
                name.parse::<std::net::Ipv6Addr>().map_err(|_| "the address is wrong")?;
                (name, port.strip_prefix(':').or(port.is_empty().then_some("")))
            }
            None => match host.split_once(':') {
                Some((name, port)) => (name, Some(port)),
                None => (host, Some("")),
            },
        };
        let port = match port.ok_or("the port is wrong")? {
            "" => {
                if is_encrypted {
                    443
                } else {
                    80
                }
            }
            port => port.parse().map_err(|_| "the port is wrong")?,
        };
        ServerName::try_from(name).map_err(|_| "the host name is wrong")?;
        let ip = name.parse::<std::net::IpAddr>();
        if !is_encrypted && !(name == "localhost" || ip.is_ok_and(|ip| ip.is_loopback())) {
            return Err("only a service on the same computer can do without https".into());
        }
        let slash = if path.starts_with('/') { "" } else { "/" };
        Ok(Self { is_encrypted, name: name.into(), port, path: format!("{slash}{path}") })
    }

    /// For the header.
    fn host(&self) -> String {
        let name =
            if self.name.contains(':') { format!("[{}]", self.name) } else { self.name.clone() };
        match (self.is_encrypted, self.port) {
            (true, 443) | (false, 80) => name,
            (_, port) => format!("{name}:{port}"),
        }
    }
}

/// Does not wait long for addresses that do not work. On Windows, that takes two seconds even
/// on the same computer.
async fn connect(name: &str, port: u16) -> io::Result<TcpStream> {
    let mut addrs = lookup_host((name, port)).await?;
    let mut attempts = JoinSet::new();
    let mut result = Err(io::Error::new(io::ErrorKind::NotFound, "the name has no address"));
    loop {
        let next = addrs.next();
        let is_last = next.is_none();
        if let Some(addr) = next {
            attempts.spawn(TcpStream::connect(addr));
        }
        tokio::select! {
            Some(joined) = attempts.join_next() => {
                result = joined.map_err(io::Error::other).flatten();
                if result.is_ok() {
                    return result;
                }
            }
            () = sleep(NEXT_ADDRESS), if !is_last => {}
            else => return result,
        }
    }
}

/// Trusts whom the system trusts.
fn client_config() -> io::Result<ClientConfig> {
    let found = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(found.certs);
    if added == 0 {
        let reason = found.errors.first().map(|e| format!(": {e}")).unwrap_or_default();
        return Err(io::Error::other(format!("the system has no trusted certificates{reason}")));
    }
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(io::Error::other)?;
    let mut config = config.with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    request: &[u8],
) -> io::Result<(u16, Vec<u8>)> {
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut received = Vec::new();
    loop {
        let is_complete = read_some(&mut stream, &mut received).await?;
        if let Some(response) = parse_response(&received, is_complete).map_err(io::Error::other)? {
            return Ok(response);
        }
        if is_complete {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

/// Returns whether nothing more will come.
async fn read_some(stream: &mut (impl AsyncRead + Unpin), to: &mut Vec<u8>) -> io::Result<bool> {
    if to.len() > MAX_RESPONSE {
        return Err(io::Error::other("the answer is too long"));
    }
    Ok(stream.read_buf(to).await? == 0)
}

/// Returns the status and the body, or nothing if there has to be more.
fn parse_response(received: &[u8], is_complete: bool) -> Result<Option<(u16, Vec<u8>)>, String> {
    let Some(len) = head_len(received).map_err(|e| e.to_string())? else { return Ok(None) };
    let (head, body) = received.split_at(len);
    let head = str::from_utf8(head).map_err(|_| "not HTTP")?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let is_http = first.next().is_some_and(|v| v.starts_with("HTTP/1."));
    let status = first.next().filter(|s| s.len() == 3).and_then(|s| s.parse::<u16>().ok());
    let status = status.filter(|_| is_http).ok_or("not HTTP")?;
    if status < 200 {
        // Something before the answer itself.
        return parse_response(body, is_complete);
    }
    let (mut length, mut is_chunked) = (None, false);
    for line in lines.filter(|l| !l.is_empty()) {
        let (name, value) = line.split_once(':').ok_or("not HTTP")?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.parse::<usize>().map_err(|_| "a wrong length")?;
            if length.replace(value).is_some_and(|other| other != value) {
                return Err("a wrong length".into());
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err("an unknown transfer encoding".into());
            }
            is_chunked = true;
        }
    }
    let body = match length {
        _ if status == 204 => Some(Vec::new()),
        _ if is_chunked => join_chunks(body)?,
        Some(len) => body.get(..len).map(<[u8]>::to_vec),
        None => is_complete.then(|| body.to_vec()),
    };
    Ok(body.map(|b| (status, b)))
}

fn join_chunks(mut rest: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut body = Vec::new();
    loop {
        let Some(end) = rest.windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
        let line = str::from_utf8(&rest[..end]).map_err(|_| "a wrong chunk")?;
        let len = line.split(';').next().unwrap_or_default().trim();
        let len = usize::from_str_radix(len, 16).map_err(|_| "a wrong chunk")?;
        if len == 0 {
            return Ok(Some(body));
        }
        if len > MAX_RESPONSE {
            return Err("the answer is too long".into());
        }
        rest = &rest[end + 2..];
        let (Some(chunk), Some(after)) = (rest.get(..len), rest.get(len..len + 2)) else {
            return Ok(None);
        };
        if after != b"\r\n" {
            return Err("a wrong chunk".into());
        }
        body.extend_from_slice(chunk);
        rest = &rest[len + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_urls() {
        let url = Url::parse("https://auth.example.com/plymesh?x=1").unwrap();
        assert_eq!((url.port, &*url.path, url.is_encrypted), (443, "/plymesh?x=1", true));
        assert_eq!(url.host(), "auth.example.com");
        let url = Url::parse("http://[::1]:8080").unwrap();
        assert_eq!((&*url.name, &*url.path, url.host()), ("::1", "/", "[::1]:8080".into()));
        for good in ["http://localhost/", "http://127.0.0.1:9", "https://10.0.0.1/a"] {
            Url::parse(good).unwrap();
        }
        for bad in [
            "auth.example.com",
            "ftp://a/",
            "http://auth.example.com/",
            "http://localhost.example.com/",
            "http://10.0.0.1/",
            "https:///a",
            "https://a:b@c/",
            "https://a:x/",
            "https://[::1/",
            "https://[::1]x/",
            "https://a/ b",
            "https://a/\r\nX: y",
            "https://a/#b",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_responses() {
        let read = |text: &str| parse_response(text.as_bytes(), false);
        let whole = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
        assert_eq!(read(whole), Ok(Some((200, b"{}".to_vec()))));
        for end in 0..whole.len() {
            assert_eq!(read(&whole[..end]), Ok(None));
        }
        let first = format!("HTTP/1.1 100 Continue\r\n\r\n{whole}");
        assert_eq!(read(&first), Ok(Some((200, b"{}".to_vec()))));

        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                       3;x=y\r\nabc\r\nA\r\n0123456789\r\n0\r\n";
        assert_eq!(read(chunked), Ok(Some((200, b"abc0123456789".to_vec()))));
        for end in 0..chunked.len() {
            assert_eq!(read(&chunked[..end]), Ok(None));
        }
        let until_end = "HTTP/1.0 200 OK\r\n\r\n{}";
        assert_eq!(read(until_end), Ok(None));
        assert_eq!(parse_response(until_end.as_bytes(), true), Ok(Some((200, b"{}".to_vec()))));
        assert_eq!(read("HTTP/1.1 204 No Content\r\n\r\n"), Ok(Some((204, Vec::new()))));
        for bad in [
            "SSH-2.0\r\n\r\n",
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabcd",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn settings_are_checked() {
        let secret = "0123456789abcdef0123456789abcdef";
        let good = Settings::new("https://a.example", Some(secret), 5000).unwrap();
        assert_eq!(good.timeout, Duration::from_secs(5));
        assert!(!format!("{good:?}").contains(secret));
        for (url, secret, timeout, problem) in [
            ("http://a.example", Some(secret), 100, "url: only a service on the same computer"),
            ("https://a.example", Some("0123456789"), 100, "secret must be text"),
            ("https://a.example", None, 100, "secret must be text"),
            ("https://a.example", Some(secret), 9000, "timeout_ms can be 100 to 5000"),
        ] {
            let error = Settings::new(url, secret, timeout).unwrap_err();
            assert!(error.contains(problem) && !error.contains("0123456789"), "{error}");
        }
    }
}

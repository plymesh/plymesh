//! Takes the questions of the [`Core`](crate::core::Core) to the service of the operator.
//!
//! Each one is a signed request over a connection of its own. They are rare, because the core
//! remembers the answers.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aws_lc_rs::hmac;
use plymesh_proto::identity::NodeId;
use plymesh_proto::websocket::head_len;
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::config::Callback;
use crate::core::{
    AccessEvent, Answer, Question, Stay, Unavailable, UnixTime, VALID, is_group_name,
};

const MAX_RESPONSE: usize = 64 * 1024;
/// Notices about nodes that left. More are dropped if the service is too slow for them.
const LEAVING_AT_ONCE: usize = 16;
const LEAVING_WAITING: usize = 1000;
/// Between trying several addresses.
const NEXT_ADDRESS: Duration = Duration::from_millis(250);
/// If the service does not say how long its answer is valid.
const DEFAULT_VALID: u64 = 600;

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

#[derive(Serialize)]
struct Request<'a> {
    version: u32,
    event: &'a str,
    relay: String,
    node: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    since: Option<UnixTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sent_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct Response {
    allow: bool,
    group: Option<String>,
    rate_kbit: Option<u64>,
    valid_seconds: Option<u64>,
    reason: Option<String>,
}

impl<'a> Request<'a> {
    fn add(&mut self, stay: &'a Stay) {
        self.group = Some(&stay.group);
        self.since = Some(stay.since);
        self.sent_bytes = Some(stay.sent);
    }
}

fn write_request(relay: &NodeId, question: &Question) -> Vec<u8> {
    let mut r = Request {
        version: 1,
        event: "",
        relay: relay.to_string(),
        node: question.node.to_string(),
        credential: None,
        address: None,
        group: None,
        since: None,
        sent_bytes: None,
    };
    match &question.event {
        AccessEvent::Join { credential, address } => {
            r.event = "join";
            r.credential = Some(credential);
            r.address = address.map(|a| a.to_string());
        }
        AccessEvent::Renew(stay) => {
            r.event = "renew";
            r.add(stay);
        }
        AccessEvent::Leave(stay) => {
            r.event = "leave";
            r.add(stay);
        }
    }
    serde_json::to_vec(&r).expect("text and numbers can be written")
}

fn read_answer(body: &[u8]) -> Result<Answer, String> {
    // The error does not quote the text.
    let r: Response = serde_json::from_slice(body).map_err(|e| format!("bad answer: {e}"))?;
    if !r.allow {
        return Ok(Answer::Refuse { expired: r.reason.as_deref() == Some("expired") });
    }
    // Whoever forgets it must not let all customers reach each other.
    let Some(group) = r.group else {
        return Err("bad answer: `group` is missing".into());
    };
    if !is_group_name(&group) {
        return Err("bad answer: the name of the group is not allowed".into());
    }
    let valid = r.valid_seconds.unwrap_or(DEFAULT_VALID);
    if !VALID.contains(&valid) {
        debug!(valid, "the service wants an answer to be valid for an unusual time");
    }
    let rate = r.rate_kbit.map(|kbit| kbit.saturating_mul(1000 / 8));
    Ok(Answer::Allow { group, rate, valid })
}

struct Client {
    url: Url,
    timeout: Duration,
    secret: hmac::Key,
    tls: Option<TlsConnector>,
    relay: NodeId,
    /// Whether the last question was answered, so that failures are reported once.
    is_available: AtomicBool,
}

impl Client {
    /// Returns the status and the body.
    async fn send(&self, body: &[u8], now: UnixTime) -> io::Result<(u16, Vec<u8>)> {
        let mut signed = hmac::Context::with_key(&self.secret);
        signed.update(now.to_string().as_bytes());
        signed.update(body);
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: plymesh-relay\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Plymesh-Timestamp: {now}\r\nPlymesh-Signature: {}\r\nConnection: close\r\n\r\n",
            self.url.path,
            self.url.host(),
            body.len(),
            hex(signed.sign().as_ref()),
        );
        let request = [head.as_bytes(), body].concat();
        let stream = connect(&self.url.name, self.url.port).await?;
        match &self.tls {
            None => exchange(stream, &request).await,
            Some(tls) => {
                let name = ServerName::try_from(self.url.name.clone()).map_err(io::Error::other)?;
                exchange(tls.connect(name, stream).await?, &request).await
            }
        }
    }

    async fn ask(&self, question: &Question, now: UnixTime) -> Result<Answer, Unavailable> {
        let body = write_request(&self.relay, question);
        let is_notice = matches!(question.event, AccessEvent::Leave { .. });
        let result = match timeout(self.timeout, self.send(&body, now)).await {
            Ok(Ok((200..=299, _))) if is_notice => Ok(Answer::Refuse { expired: false }),
            Ok(Ok((200, body))) => read_answer(&body),
            Ok(Ok((status, _))) => Err(format!("status {status}")),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("it took too long".into()),
        };
        let was_available = self.is_available.swap(result.is_ok(), Ordering::Relaxed);
        match &result {
            Ok(_) if !was_available => info!("the service for access answers again"),
            Err(error) if was_available => warn!(error, "the service for access does not work"),
            Err(error) => debug!(error, "the service for access does not work"),
            Ok(_) => {}
        }
        result.map_err(|_| Unavailable)
    }
}

/// Sends questions, whose answers come out of a channel.
pub struct Asker {
    client: Arc<Client>,
    answers: mpsc::Sender<(u64, Result<Answer, Unavailable>)>,
    leaving: (Arc<Semaphore>, Arc<Semaphore>),
}

pub type Answers = mpsc::Receiver<(u64, Result<Answer, Unavailable>)>;

impl Asker {
    pub fn new(settings: &Callback, relay: NodeId) -> io::Result<(Self, Answers)> {
        let tls = settings.url.is_encrypted.then(client_config).transpose()?;
        let client = Client {
            url: settings.url.clone(),
            timeout: settings.timeout,
            secret: settings.secret.clone(),
            tls: tls.map(|c| TlsConnector::from(Arc::new(c))),
            relay,
            is_available: AtomicBool::new(true),
        };
        let (answers, receiver) = mpsc::channel(128);
        let [waiting, running] =
            [LEAVING_WAITING, LEAVING_AT_ONCE].map(|n| Arc::new(Semaphore::new(n)));
        Ok((Self { client: Arc::new(client), answers, leaving: (waiting, running) }, receiver))
    }

    pub fn ask(&self, question: Question, now: UnixTime) {
        let client = self.client.clone();
        if !matches!(question.event, AccessEvent::Leave { .. }) {
            // The core limits how many there are.
            let answers = self.answers.clone();
            tokio::spawn(async move {
                let answer = client.ask(&question, now).await;
                let _ = answers.send((question.id, answer)).await;
            });
            return;
        }
        let Ok(waiting) = self.leaving.0.clone().try_acquire_owned() else {
            debug!(node = %question.node, "too many notices for the service");
            return;
        };
        let running = self.leaving.1.clone();
        tokio::spawn(async move {
            let _running = running.acquire_owned().await;
            let _ = client.ask(&question, crate::server::unix_time()).await;
            drop(waiting);
        });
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
    use plymesh_proto::identity::SecretKey;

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
    fn reads_answers() {
        let read = |text: &str| read_answer(text.as_bytes());
        let allow = |rate, valid| Ok(Answer::Allow { group: "a".into(), rate, valid });
        let all = r#"{"allow":true,"group":"a","rate_kbit":500,"valid_seconds":60,"more":[]}"#;
        assert_eq!(read(all), allow(Some(62_500), 60));
        assert_eq!(read(r#"{"allow":true,"group":"a"}"#), allow(None, DEFAULT_VALID));
        assert_eq!(read(r#"{"allow":false}"#), Ok(Answer::Refuse { expired: false }));
        let expired = r#"{"allow":false,"reason":"expired"}"#;
        assert_eq!(read(expired), Ok(Answer::Refuse { expired: true }));
        for bad in [
            "",
            "{}",
            r#"{"allow":1}"#,
            r#"{"allow":true}"#,
            r#"{"allow":true,"group":null}"#,
            r#"{"allow":true,"group":""}"#,
            r#"{"allow":true,"group":"a\tb"}"#,
            r#"{"allow":true,"group":"a","rate_kbit":-1}"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn writes_requests() {
        let [relay, node] = [(); 2].map(|()| SecretKey::generate().unwrap().node_id());
        let write = |event| {
            String::from_utf8(write_request(&relay, &Question { id: 1, node, event })).unwrap()
        };
        let start =
            |event| format!(r#"{{"version":1,"event":"{event}","relay":"{relay}","node":"{node}""#);
        let address = Some("[::1]:5".parse().unwrap());
        assert_eq!(
            write(AccessEvent::Join { credential: "a\"b".into(), address }),
            start("join") + r#","credential":"a\"b","address":"[::1]:5"}"#
        );
        assert_eq!(
            write(AccessEvent::Renew(Stay { group: "g".into(), since: 5, sent: 0 })),
            start("renew") + r#","group":"g","since":5,"sent_bytes":0}"#
        );
        let leave = AccessEvent::Leave(Stay { group: "g".into(), since: 5, sent: 7 });
        assert_eq!(write(leave), start("leave") + r#","group":"g","since":5,"sent_bytes":7}"#);
    }
}

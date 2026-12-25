//! A relay that asks a service who may use it, with nodes that use the library.

mod common;
#[path = "common/server.rs"]
mod server;

use std::collections::HashMap;
use std::fs;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use plymesh::{Access, ConnectError, Connection, Endpoint, Refusal, RelayAddr};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::PrivateKeyDer;
use server::{Relay, TempDir, config, free_port, pem, program_path};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

const PROTOCOL: &[u8] = b"test/1";
const LIMIT: Duration = Duration::from_secs(30);
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const PATH: &str = "/plymesh?tenant=1";

#[derive(Default)]
struct State {
    /// For each credential.
    answers: HashMap<String, String>,
    /// For renewals.
    renewal: String,
    /// The bodies of all requests.
    requests: Vec<String>,
    is_down: bool,
}

/// What an operator would write.
struct Service {
    state: Arc<Mutex<State>>,
    port: u16,
}

/// The value of a field, which is enough for the simple JSON here.
fn field<'a>(json: &'a str, name: &str) -> Option<&'a str> {
    let rest = json.split_once(&format!("\"{name}\":"))?.1;
    match rest.strip_prefix('"') {
        Some(text) => text.split('"').next(),
        None => rest.split([',', '}']).next(),
    }
}

impl Service {
    async fn start(tls: Option<TlsAcceptor>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (state, tls) = (shared.clone(), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        None => answer(stream, &state).await,
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                answer(stream, &state).await;
                            }
                        }
                    }
                });
            }
        });
        Self { state, port }
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }

    fn allow(&self, credential: &str, group: &str, valid: u32) {
        let answer = format!(r#"{{"allow":true,"group":"{group}","valid_seconds":{valid}}}"#);
        self.with(|s| s.answers.insert(credential.into(), answer));
    }

    fn count(&self, event: &str) -> usize {
        self.with(|s| s.requests.iter().filter(|r| field(r, "event") == Some(event)).count())
    }

    /// The configuration of a relay that asks this service.
    fn config(&self, scheme: &str) -> String {
        format!(
            "[access.callback]\nurl = '{scheme}://localhost:{}{PATH}'\nsecret = '{SECRET}'\n\
             timeout_ms = 2000",
            self.port
        )
    }
}

async fn answer(mut stream: impl AsyncRead + AsyncWrite + Unpin, state: &Mutex<State>) {
    let mut request = Vec::new();
    let (head, body) = loop {
        if stream.read_buf(&mut request).await.unwrap_or(0) == 0 {
            return;
        }
        let text = str::from_utf8(&request).unwrap();
        let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
        let len = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap();
        if body.len() == len.parse::<usize>().unwrap() {
            break (head, body);
        }
    };
    let header = |name: &str| head.lines().find_map(|l| l.strip_prefix(name)).unwrap();
    assert_eq!(head.lines().next().unwrap(), format!("POST {PATH} HTTP/1.1"));
    let time = header("Plymesh-Timestamp: ");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    assert!(now.abs_diff(time.parse().unwrap()) < 10);
    let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes());
    let hex = header("Plymesh-Signature: ");
    let tag: Vec<_> =
        (0..32).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    hmac::verify(&key, [time, body].concat().as_bytes(), &tag).expect("a wrong signature");

    let answer = {
        let mut state = state.lock().unwrap();
        state.requests.push(body.to_owned());
        match field(body, "event") {
            _ if state.is_down => None,
            Some("join") => state.answers.get(field(body, "credential").unwrap()).cloned(),
            Some("renew") => Some(state.renewal.clone()),
            _ => Some(String::new()),
        }
    };
    let answer = match answer {
        // In two pieces, as many servers do.
        Some(a) => format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n0\r\n\r\n",
            a.len()
        ),
        None => "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".into(),
    };
    let _ = stream.write_all(answer.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn node(relay: &RelayAddr, credential: &str) -> Endpoint {
    let access = Access::Credential(credential.into());
    let builder = Endpoint::builder().protocol(PROTOCOL).relay(relay.clone(), access);
    builder.relay_only().start().unwrap()
}

fn addr_of(relay: &Relay) -> RelayAddr {
    RelayAddr::new(relay.id, relay.addr.to_string())
}

async fn connect(from: &Endpoint, to: &Endpoint) -> [Connection; 2] {
    let there = timeout(LIMIT, from.connect(to.node_id(), PROTOCOL)).await.unwrap().unwrap();
    [there, to.accept().await.unwrap()]
}

async fn exchange([there, back]: &[Connection; 2]) {
    let (mut send, _) = there.open_bi().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    send.finish().unwrap();
    let (_, mut receive) = timeout(LIMIT, back.accept_bi()).await.unwrap().unwrap();
    let mut data = Vec::new();
    timeout(LIMIT, receive.read_to_end(&mut data)).await.unwrap().unwrap();
    assert_eq!(data, b"hello");
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < LIMIT, "{what}");
        sleep(Duration::from_millis(20)).await;
    }
}

async fn stop(mut relay: Relay) {
    tokio::task::spawn_blocking(move || relay.stop()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_decides_who_meets_whom() {
    let service = Service::start(None).await;
    service.allow("a", "red", 600);
    service.allow("b", "red", 600);
    service.allow("c", "blue", 600);
    let expired = r#"{"allow":false,"reason":"expired"}"#;
    service.with(|s| s.answers.insert("old".into(), expired.into()));
    let dir = TempDir::new();
    let relay =
        Relay::start(&dir, &(service.config("http") + "\n[metrics]\nlisten = '127.0.0.1:0'"));
    let addr = addr_of(&relay);
    let [a, b, c] = ["a", "b", "c"].map(|name| node(&addr, name));
    let together = connect(&a, &b).await;
    exchange(&together).await;
    timeout(LIMIT, c.online()).await.unwrap().unwrap();
    let hidden = a.connect(c.node_id(), PROTOCOL);
    assert!(timeout(Duration::from_secs(2), hidden).await.is_err());

    // This one logs in again when told to.
    let old = node(&addr, "old");
    let refused = ConnectError::RelayRefused(Refusal::CredentialExpired);
    assert_eq!(timeout(LIMIT, old.online()).await.unwrap(), Err(refused));
    let wanted = timeout(LIMIT, old.credential_expired()).await.unwrap().unwrap();
    assert_eq!(wanted, addr);
    let asked = service.count("join");
    sleep(Duration::from_secs(1)).await;
    assert_eq!(service.count("join"), asked);
    old.set_access(&wanted.node, vec![Access::Credential("b".into())]).unwrap();
    timeout(LIMIT, old.online()).await.unwrap().unwrap();
    exchange(&connect(&old, &b).await).await;

    // New credentials do not interrupt anything.
    a.set_access(&addr.node, vec![Access::Credential("b".into())]).unwrap();
    until("the new credential is used", || service.count("join") > asked + 1).await;
    exchange(&together).await;
    assert!(a.set_access(&a.node_id(), vec![Access::Listed]).is_err());
    assert!(a.set_access(&addr.node, vec![Access::Credential("x".repeat(9000))]).is_err());

    let two = ["a", "b"].map(|c| Access::Credential(c.into())).to_vec();
    assert!(a.set_access(&addr.node, two).is_err());

    let page = metrics(relay.metrics.unwrap()).await;
    assert!(page.contains("plymesh_relay_nodes{group=\"callback/red\"} 3"), "{page}");

    let node = b.node_id().to_string();
    b.close().await;
    until("the service hears about it", || service.count("leave") > 0).await;
    let left = service.with(|s| s.requests.last().unwrap().clone());
    assert_eq!((field(&left, "node"), field(&left, "group")), (Some(&*node), Some("red")));
    assert!(field(&left, "sent_bytes").unwrap().parse::<u64>().unwrap() > 1000, "{left}");
}

async fn metrics(addr: std::net::SocketAddr) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").await.unwrap();
    let mut page = String::new();
    stream.read_to_string(&mut page).await.unwrap();
    page
}

#[tokio::test(flavor = "multi_thread")]
async fn neither_the_service_nor_the_relay_has_to_run_all_the_time() {
    let service = Service::start(None).await;
    // Renewed after 7 seconds.
    service.allow("a", "red", 10);
    service.with(|s| s.renewal = r#"{"allow":true,"group":"red","valid_seconds":600}"#.into());
    let dir = TempDir::new();
    let relay = Relay::start_at(&dir, free_port(), &service.config("http"));
    let addr = addr_of(&relay);
    let [a, b] = [(); 2].map(|()| node(&addr, "a"));
    let both = connect(&a, &b).await;
    until("the approvals are renewed", || service.count("renew") == 2).await;
    exchange(&both).await;

    service.with(|s| s.is_down = true);
    stop(relay).await;
    let relay = Relay::start_at(&dir, addr.hosts[0].parse().unwrap(), &service.config("http"));
    timeout(LIMIT, exchange(&both)).await.unwrap();
    // The credential is good, but nobody can tell.
    let c = node(&addr, "a");
    let refused = ConnectError::RelayRefused(Refusal::Busy);
    assert_eq!(timeout(LIMIT, c.online()).await.unwrap(), Err(refused));
    service.with(|s| s.is_down = false);
    c.set_access(&addr.node, vec![Access::Credential("a".into())]).unwrap();
    until("the relay asks again", || c.addr().relays.len() == 1).await;
    exchange(&connect(&c, &a).await).await;
    drop(relay);
}

/// The program trusts the authorities of the system, or those in a file.
#[tokio::test(flavor = "multi_thread")]
async fn services_need_a_trusted_certificate() {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let own = pem("CERTIFICATE", made.cert.der());
    let key = PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
    let tls = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.into()], key)
        .unwrap();
    let service = Service::start(Some(TlsAcceptor::from(Arc::new(tls)))).await;
    service.with(|s| s.answers.insert("a".into(), r#"{"allow":true,"group":"red"}"#.into()));
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let other = pem("CERTIFICATE", other.cert.der());
    for (trusted, works) in [(own, true), (other, false)] {
        let dir = TempDir::new();
        let listen = free_port();
        let config = config(&dir.0, listen, &service.config("https"));
        fs::write(dir.0.join("roots.pem"), trusted).unwrap();
        let addr = RelayAddr::new(Relay::id_in(&dir), listen.to_string());
        let mut program = Command::new(program_path());
        program.args(["run", &config]).env("SSL_CERT_FILE", dir.0.join("roots.pem"));
        let mut child = program.env_remove("SSL_CERT_DIR").stderr(Stdio::null()).spawn().unwrap();
        let n = node(&addr, "a");
        let result = timeout(LIMIT, n.online()).await;
        child.kill().unwrap();
        child.wait().unwrap();
        let result = result.unwrap();
        assert_eq!(result.is_ok(), works, "{result:?}");
    }
}

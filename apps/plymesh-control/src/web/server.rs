//! What browsers get.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use plymesh_network::Subnet;
use plymesh_system::lock;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{sleep, timeout};
use tracing::{debug, info, warn};

use super::Web;
use crate::commands::{self, Command, Reply};
use crate::control::Control;
use crate::events::{By, Source};
use crate::message::{Code, Message, wrong};
use crate::page;

/// Browsers open several.
const MAX_CONNECTIONS: usize = 64;
/// For the start of a request, also of the next one of the same browser, and for its content.
const PATIENCE: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 64 << 10;
/// An address may not be there yet, for example that of another program's interface.
const TRY_AGAIN: Duration = Duration::from_secs(10);

/// Only from here, and nobody else can show the page as a part of theirs.
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                      connect-src 'self'; base-uri 'none'; form-action 'none'; \
                      frame-ancestors 'none'";
const FORWARDED: HeaderName = HeaderName::from_static("x-forwarded-for");

/// Listens as long as there is a password.
pub async fn serve(control: Arc<Control>) {
    let mut is_wanted = control.web.is_wanted.subscribe();
    loop {
        if is_wanted.wait_for(|w| *w).await.is_err() {
            return;
        }
        let connections = Arc::new(Connections::default());
        let _end = End(connections.clone());
        let mut listeners = JoinSet::new();
        for i in 0..control.web.settings.listen.len() {
            listeners.spawn(listen(control.clone(), connections.clone(), i));
        }
        let _ = is_wanted.wait_for(|w| !*w).await;
        listeners.shutdown().await;
        for i in 0..control.web.settings.listen.len() {
            control.web.set_place(i, Ok(None));
        }
    }
}

impl Web {
    /// The address, if it listens there.
    fn set_place(&self, i: usize, new: io::Result<Option<SocketAddr>>) {
        self.places.send_modify(|all| {
            all[i].is_listening = matches!(new, Ok(Some(_)));
            all[i].error = new.as_ref().err().map(ToString::to_string);
            if let Ok(Some(address)) = new {
                all[i].address = address;
            }
        });
    }
}

fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(address), Type::STREAM, Some(Protocol::TCP))?;
    if address.is_ipv6() {
        // The same port for IPv4 may be there, too.
        socket.set_only_v6(true)?;
    }
    // On Windows, this would mean something else.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

async fn listen(control: Arc<Control>, connections: Arc<Connections>, i: usize) {
    let address = control.web.settings.listen[i];
    let mut is_first = true;
    let listener = loop {
        let result = bind(address).and_then(|l| Ok((l.local_addr()?, l)));
        match result {
            Ok((address, listener)) => {
                info!(%address, "the web page is there");
                control.web.set_place(i, Ok(Some(address)));
                break listener;
            }
            Err(error) => {
                if std::mem::take(&mut is_first) {
                    warn!(%address, %error, "there is no web page at this address");
                }
                control.web.set_place(i, Err(error));
            }
        }
        sleep(TRY_AGAIN).await;
    };
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => connections.add(&control, stream, peer.ip().to_canonical()),
            Err(error) => {
                debug!(%error, "cannot accept a connection of a browser");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[derive(Default)]
struct Connections {
    all: Mutex<VecDeque<Browser>>,
    next: AtomicU64,
}

struct Browser {
    number: u64,
    /// It has shown that somebody is logged in.
    is_known: bool,
    task: AbortHandle,
}

/// Ends all connections when it is dropped.
struct End(Arc<Connections>);

impl Drop for End {
    fn drop(&mut self) {
        lock(&self.0.all).drain(..).for_each(|b| b.task.abort());
    }
}

impl Connections {
    fn add(self: &Arc<Self>, control: &Arc<Control>, stream: TcpStream, peer: IpAddr) {
        let mut all = lock(&self.all);
        if all.len() >= MAX_CONNECTIONS {
            // Whoever is logged in stays.
            let oldest = all.iter().position(|b| !b.is_known).and_then(|i| all.remove(i));
            let Some(oldest) = oldest else { return };
            oldest.task.abort();
        }
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        let (this, control) = (self.clone(), control.clone());
        let task = tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            let service = service_fn(|request| {
                let (this, control) = (this.clone(), control.clone());
                async move {
                    let know = || this.know(number);
                    Ok::<_, Infallible>(answer(&control, peer, know, request).await)
                }
            });
            let mut builder = http1::Builder::new();
            builder.timer(TokioTimer::new()).header_read_timeout(PATIENCE).max_buf_size(MAX_BODY);
            if let Err(error) = builder.serve_connection(TokioIo::new(stream), service).await {
                debug!(%peer, %error, "the connection of a browser has failed");
            }
            lock(&this.all).retain(|b| b.number != number);
        });
        all.push_back(Browser { number, is_known: false, task: task.abort_handle() });
    }

    fn know(&self, number: u64) {
        let mut all = lock(&self.all);
        all.iter_mut().filter(|b| b.number == number).for_each(|b| b.is_known = true);
    }
}

/// Where a request comes from. Only the user knows which other programs can be believed.
fn origin(peer: IpAddr, headers: &HeaderMap, proxies: &[Subnet]) -> IpAddr {
    let is_proxy = |ip: IpAddr| proxies.iter().any(|p| p.contains(ip));
    let mut from = peer;
    let lines = headers.get_all(FORWARDED).iter().rev();
    // The last one is what the nearest proxy has seen.
    let mut steps = lines.flat_map(|l| l.to_str().unwrap_or("?").rsplit(','));
    while is_proxy(from)
        && let Some(step) = steps.next()
    {
        let step = step.trim();
        let ip = step.parse().or_else(|_| step.parse::<SocketAddr>().map(|a| a.ip()));
        let Ok(ip) = ip else { break };
        from = ip.to_canonical();
    }
    from
}

type Answer = Response<Full<Bytes>>;

fn respond(status: StatusCode, kind: &'static str, body: impl Into<Bytes>) -> Answer {
    let mut answer = Response::new(Full::new(body.into()));
    *answer.status_mut() = status;
    let headers = answer.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, kind),
        (header::CONTENT_SECURITY_POLICY, POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
        (HeaderName::from_static("cross-origin-resource-policy"), "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    answer
}

fn json(status: StatusCode, body: &impl Serialize) -> Answer {
    let body = serde_json::to_vec(body).expect("text and numbers can be written");
    respond(status, "application/json", body)
}

/// Why nothing was done.
#[derive(Serialize)]
struct Problem {
    error: Message,
}

fn problem(status: StatusCode, code: Code, text: &str) -> Answer {
    json(status, &Problem { error: Message::new(code, &[], text) })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    password: String,
    /// The browser stays logged in for longer.
    #[serde(default)]
    remember: bool,
}

#[derive(Serialize)]
struct LoggedIn {
    token: String,
}

async fn answer(
    control: &Arc<Control>,
    peer: IpAddr,
    know: impl Fn(),
    request: Request<Incoming>,
) -> Answer {
    let (head, body) = request.into_parts();
    let (path, web) = (head.uri.path(), &control.web);
    if let Some((kind, content)) = page::find(path) {
        return match head.method {
            Method::GET | Method::HEAD => respond(StatusCode::OK, kind, content),
            _ => problem(StatusCode::METHOD_NOT_ALLOWED, Code::BadRequest, "use GET"),
        };
    }
    if !matches!(path, "/api/login" | "/api/logout" | "/api/command") {
        return problem(StatusCode::NOT_FOUND, Code::BadRequest, "there is nothing here");
    }
    if head.method != Method::POST {
        return problem(StatusCode::METHOD_NOT_ALLOWED, Code::BadRequest, "use POST");
    }
    let token = head.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    let token = token.and_then(|t| t.strip_prefix("Bearer ")).unwrap_or_default();
    if path != "/api/login" {
        if !web.is_logged_in(token) {
            let text = "nobody is logged in, or not any more";
            return problem(StatusCode::UNAUTHORIZED, Code::NotLoggedIn, text);
        }
        know();
    }
    // Other pages could only send this if the browser asks here first, which nobody answers.
    let kind = head.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let kind = kind.and_then(|k| k.split(';').next()).unwrap_or_default().trim();
    if !kind.eq_ignore_ascii_case("application/json") {
        let status = StatusCode::UNSUPPORTED_MEDIA_TYPE;
        return problem(status, Code::BadRequest, "only application/json is possible");
    }
    let body = match timeout(PATIENCE, Limited::new(body, MAX_BODY).collect()).await {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(_)) => {
            return problem(StatusCode::PAYLOAD_TOO_LARGE, Code::BadRequest, "this is too much");
        }
        Err(_) => {
            return problem(StatusCode::REQUEST_TIMEOUT, Code::BadRequest, "this is too slow");
        }
    };
    let bad = || problem(StatusCode::BAD_REQUEST, Code::BadRequest, "this is no valid request");
    let from = origin(peer, &head.headers, &web.settings.proxies);
    match path {
        "/api/login" => {
            let Ok(Login { password, remember }) = serde_json::from_slice(&body) else {
                return bad();
            };
            match web.log_in(from, password, remember).await {
                Ok(token) => json(StatusCode::OK, &LoggedIn { token }),
                Err(e) => {
                    let error = Message::of(&e);
                    let status = match error.code {
                        Code::WrongPassword | Code::NoPassword => StatusCode::UNAUTHORIZED,
                        Code::TooManyAttempts => StatusCode::TOO_MANY_REQUESTS,
                        _ => StatusCode::INTERNAL_SERVER_ERROR,
                    };
                    json(status, &Problem { error })
                }
            }
        }
        "/api/logout" => {
            let error = web.log_out(from, token).err().map(|e| Message::of(&e));
            json(StatusCode::OK, &Reply { error, ..Reply::default() })
        }
        _ => {
            let Ok(command) = serde_json::from_slice(&body) else { return bad() };
            let reply = execute(control, from, command).await;
            let failed = |e: io::Error| Reply { error: Some(Message::of(&e)), ..Reply::default() };
            json(StatusCode::OK, &reply.unwrap_or_else(failed))
        }
    }
}

async fn execute(control: &Arc<Control>, from: IpAddr, mut command: Command) -> io::Result<Reply> {
    match &mut command {
        // The user would lose this page.
        Command::WebOff => {
            let text = "this is only possible with \"plymesh-control web off\"";
            return Err(wrong(Code::NotHere, &[], text));
        }
        // Somebody else may use the browser for a moment, and must not get more than that.
        Command::SetPassword { current, .. } => {
            let current = current.take().unwrap_or_default();
            control.web.check(from, current).await?;
        }
        _ => {}
    }
    let (control, by) = (control.clone(), By::new(Source::Web, from));
    // It must not stop in the middle when the browser goes away.
    let task = tokio::spawn(async move { commands::execute(&control, command, by).await });
    task.await.map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_proxies_are_believed() {
        let origin = |peer: &str, lines: &[&str], proxies: &[&str]| {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append(FORWARDED, line.parse().unwrap());
            }
            let proxies: Vec<_> = proxies.iter().map(|p| p.parse().unwrap()).collect();
            super::origin(peer.parse().unwrap(), &headers, &proxies).to_string()
        };
        let local = &["127.0.0.1/32", "10.0.0.0/8", "::1/128"][..];
        for (peer, lines, proxies, expected) in [
            ("127.0.0.1", &["192.0.2.1"][..], &[][..], "127.0.0.1"),
            ("192.0.2.9", &["192.0.2.1"], local, "192.0.2.9"),
            ("127.0.0.1", &[], local, "127.0.0.1"),
            ("127.0.0.1", &["192.0.2.1"], local, "192.0.2.1"),
            // Whoever comes to the proxy can write something, too.
            ("127.0.0.1", &["192.0.2.7, 192.0.2.1"], local, "192.0.2.1"),
            ("127.0.0.1", &["192.0.2.7", "192.0.2.1,10.1.1.1"], local, "192.0.2.1"),
            ("127.0.0.1", &["10.0.0.5"], local, "10.0.0.5"),
            ("127.0.0.1", &["192.0.2.7, nonsense"], local, "127.0.0.1"),
            ("::1", &["2001:db8::1"], local, "2001:db8::1"),
            ("127.0.0.1", &["[2001:db8::1]:5"], local, "2001:db8::1"),
            ("127.0.0.1", &["::ffff:192.0.2.1"], local, "192.0.2.1"),
        ] {
            assert_eq!(origin(peer, lines, proxies), expected, "{peer} {lines:?}");
        }
    }
}

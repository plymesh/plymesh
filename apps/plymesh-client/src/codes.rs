//! Codes, with which a computer can use what a command of this one offers, without being added.
//!
//! A code is for one command, and ends with it. Whoever has the code shows this once for each
//! connection, and can then reach the command, but nothing else on this computer.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use plymesh::proto::code::{Code, Proof, Secret};
use plymesh::{ConnectError, Connection, Endpoint, NodeAddr, NodeId, Refusal, Unusable};
use plymesh_client_commands::{Code as About, Message, message};
use plymesh_local::Code as Reason;
use plymesh_system::files::wrong;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tracing::{debug, info};

use crate::lock;
use crate::peers::{Door, Incoming, Link, Peers};
use crate::wire::{Header, PROTOCOL, read_answer, write_answer};

/// Streams for this show that the other side has a code. They are for the client itself.
pub const CODES: &str = "plymesh/codes";
const SHOW: &str = "show";
/// Computers that use a code at the same time.
const MAX_GUESTS: usize = 32;
/// For the answer of the other side, and for those of relays.
const ANSWER: Duration = Duration::from_secs(15);
/// For reaching the other computer.
const REACH: Duration = Duration::from_secs(30);
/// The same if it takes no guests. It may just have started again.
const RETURN: Duration = Duration::from_secs(10);
/// For telling guests that it is over, before relays send them away.
const GOODBYE: Duration = Duration::from_secs(1);

fn failed(e: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::other(e)
}

pub fn read(text: &str) -> io::Result<Code> {
    Code::decode(text).map_err(|e| {
        message::wrong(About::BadCode, &[], format!("this is not a complete code: {e}"))
    })
}

/// Where the node is that a code leads to.
pub fn address(code: &Code) -> io::Result<NodeAddr> {
    NodeAddr::try_from(code).map_err(failed)
}

/// Why nobody can come through a relay.
fn blame((relay, reason): &Unusable) -> String {
    let name = relay.hosts.join(",");
    match reason {
        Some(Refusal::NotAllowed) => format!(
            "relay {name} does not let others come to this computer. Its operator decides who can \
             use it and have guests, see docs/app/relay.md"
        ),
        Some(reason) => format!("relay {name}: {reason}"),
        None => format!("relay {name} does not answer"),
    }
}

/// A code that leads to this node, and what the user should know. Guests have to be allowed
/// already.
async fn write(endpoint: &Endpoint, secret: Secret) -> io::Result<(String, Vec<String>)> {
    let relays = endpoint.relays().into_iter().map(|(addr, _)| addr);
    let (code, unusable) = endpoint.make_code(secret, relays, ANSWER).await.map_err(failed)?;
    let mut notes: Vec<_> = unusable.iter().map(blame).collect();
    if code.relays.is_empty() {
        if !notes.is_empty() {
            return Err(io::Error::other(notes.join("\n")));
        }
        if code.direct.is_empty() {
            return Err(wrong("a relay is necessary, see docs/app/client.md"));
        }
        notes.push(
            "there is no relay, so only computers in the same local network can use the code"
                .into(),
        );
    }
    Ok((code.encode().map_err(failed)?.to_string(), notes))
}

/// What a relay says if the node has no guests, or is not there.
fn is_absent(reason: &Refusal) -> bool {
    matches!(reason, Refusal::NotAllowed | Refusal::NotRegistered)
}

/// Connects to a node that a code leads to.
pub async fn dial(endpoint: &Endpoint, addr: &NodeAddr, protocol: &[u8]) -> io::Result<Connection> {
    let start = Instant::now();
    let mut last = None;
    loop {
        let attempt = endpoint.connect(addr.clone(), protocol);
        match timeout_at(start + REACH, attempt).await {
            Ok(Ok(connection)) => return Ok(connection),
            Ok(Err(e)) => last = Some(e),
            Err(_) => break,
        }
        let is_absent = matches!(&last, Some(ConnectError::RelayRefused(r)) if is_absent(r));
        if start.elapsed() > if is_absent { RETURN } else { REACH } {
            break;
        }
        sleep(Duration::from_secs(1)).await;
    }
    let hosts: Vec<_> = addr.relays.iter().map(|r| r.hosts.join(",")).collect();
    let hosts = hosts.join(" and ");
    let is_silent = matches!(last, Some(ConnectError::RelayUnreachable));
    let reason = match last {
        Some(ConnectError::RelayUnreachable) => format!(
            "no relay can be used, {hosts} does not answer. A firewall may block its port for \
             UDP and TCP"
        ),
        Some(ConnectError::RelayRefused(r)) if is_absent(&r) => {
            "it has to be on, and the code may have ended".into()
        }
        None => "it does not answer".into(),
        Some(ConnectError::RelayRefused(reason)) => format!("relay {hosts}: {reason}"),
        Some(e) => format!("{e}. It has to be on, and the code may have ended"),
    };
    let text = format!("cannot reach the other computer: {reason}");
    let message = match is_silent {
        true => Message::new(About::RelaysSilent, &[("relays", &hosts)], text),
        false => Message::new(About::Unreachable, &[("reason", &reason)], text),
    };
    Err(message.error(io::ErrorKind::TimedOut))
}

/// The same for something that another command offers. The other computer may be known already.
async fn reach(peers: &Peers, endpoint: &Endpoint, addr: &NodeAddr) -> io::Result<Link> {
    if let Some(link) = peers.reach(&addr.node, Duration::from_secs(3)).await {
        return Ok(link);
    }
    Ok(peers.introduce(dial(endpoint, addr, PROTOCOL).await?))
}

/// A code that others can use now.
struct Open {
    proof: Proof,
    /// Only the first computer can use it.
    is_once: bool,
    guests: HashMap<NodeId, Link>,
}

pub struct Codes {
    endpoint: Endpoint,
    peers: Arc<Peers>,
    open: Mutex<HashMap<u64, Open>>,
    next: AtomicU64,
    /// Nodes that this one is a guest of. Several commands may use the same connection.
    hosts: Mutex<HashMap<NodeId, Weak<Host>>>,
}

/// The code ends with this.
pub struct OpenCode {
    codes: Arc<Codes>,
    number: u64,
}

impl OpenCode {
    pub fn admits(&self, node: &NodeId) -> bool {
        lock(&self.codes.open).get(&self.number).is_some_and(|o| o.guests.contains_key(node))
    }
}

impl Drop for OpenCode {
    fn drop(&mut self) {
        let ended = lock(&self.codes.open).remove(&self.number);
        for link in ended.iter().flat_map(|o| o.guests.values()) {
            link.dismiss(self.number);
        }
        let codes = self.codes.clone();
        let close = async move {
            sleep(GOODBYE).await;
            let open = lock(&codes.open);
            codes.peers.open(Door::Codes, !open.is_empty());
        };
        // Otherwise the whole client ends.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(close);
        }
    }
}

impl Codes {
    pub fn new(endpoint: Endpoint, peers: Arc<Peers>) -> Self {
        let (open, next, hosts) = (Mutex::default(), AtomicU64::new(0), Mutex::default());
        Self { endpoint, peers, open, next, hosts }
    }

    /// Returns the text of the new code, and what the user should know, too.
    pub async fn open(
        self: &Arc<Self>,
        is_once: bool,
    ) -> io::Result<(OpenCode, String, Vec<String>)> {
        let secret = Secret::generate().map_err(failed)?;
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        {
            let mut open = lock(&self.open);
            let new = Open { proof: secret.proof(), is_once, guests: HashMap::new() };
            open.insert(number, new);
            self.peers.open(Door::Codes, true);
        }
        let code = OpenCode { codes: self.clone(), number };
        let (text, notes) = write(&self.endpoint, secret).await?;
        Ok((code, text, notes))
    }

    /// Whether the other side of this connection has a code. From then on, it is a guest.
    fn admit(&self, link: &Link, proof: &Proof) -> bool {
        let mut open = lock(&self.open);
        let Some((number, o)) = open.iter_mut().find(|(_, o)| o.proof.is(proof)) else {
            return false;
        };
        let node = link.connection.peer();
        if !o.guests.contains_key(&node) {
            if !o.is_once && o.guests.len() >= MAX_GUESTS {
                o.guests.retain(|_, link| !link.is_closed());
            }
            if o.guests.len() >= if o.is_once { 1 } else { MAX_GUESTS } {
                return false;
            }
            info!(%node, "a computer uses a code");
        }
        link.welcome(*number);
        o.guests.insert(node, link.clone());
        true
    }

    /// Takes a stream on which another node shows a code.
    pub async fn serve(self: Arc<Self>, incoming: Incoming) {
        let Incoming { link, mut send, mut recv, .. } = incoming;
        let mut proof = [0; 32];
        let is_read = timeout(ANSWER, recv.read_exact(&mut proof)).await.is_ok_and(|r| r.is_ok());
        let is_right = is_read && self.admit(&link, &Proof(proof));
        let answer = if is_right { Ok(None) } else { Err(Reason::Denied) };
        if let Err(error) = write_answer(&mut send, answer).await {
            debug!(%error, "cannot answer somebody with a code");
        }
        let _ = send.finish();
    }

    /// For using a code of another computer.
    pub fn visit(&self, text: &str) -> io::Result<Visit> {
        let code = read(text)?;
        if code.node == self.endpoint.node_id() {
            return Err(wrong("this code is from this computer, use it on another one"));
        }
        let addr = address(&code)?;
        let mut hosts = lock(&self.hosts);
        hosts.retain(|_, h| h.strong_count() > 0);
        let known = hosts.get(&code.node).and_then(Weak::upgrade);
        let host = known.unwrap_or_else(|| {
            let (endpoint, peers) = (self.endpoint.clone(), self.peers.clone());
            let new = Arc::new(Host { endpoint, peers, link: tokio::sync::Mutex::default() });
            hosts.insert(code.node, Arc::downgrade(&new));
            new
        });
        Ok(Visit { host, addr, proof: code.secret.proof(), shown: Mutex::default() })
    }
}

/// A node that this one is a guest of. The connection ends with this.
struct Host {
    endpoint: Endpoint,
    peers: Arc<Peers>,
    link: tokio::sync::Mutex<Option<Link>>,
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(link) = self.link.get_mut() {
            self.peers.forget_stranger(link);
        }
    }
}

/// A code of another computer that a command of this one uses.
pub struct Visit {
    host: Arc<Host>,
    addr: NodeAddr,
    proof: Proof,
    /// The connection on which this was done.
    shown: Mutex<Option<u64>>,
}

impl Visit {
    /// A connection on which the other side knows about the code.
    pub async fn reach(&self) -> io::Result<Link> {
        // One after the other, also for other codes of the same computer.
        let mut current = self.host.link.lock().await;
        let link = match current.take().filter(|l| !l.is_closed()) {
            Some(link) => link,
            None => reach(&self.host.peers, &self.host.endpoint, &self.addr).await?,
        };
        *current = Some(link.clone());
        if *lock(&self.shown) != Some(link.number) {
            let result = timeout(ANSWER, self.show(&link)).await;
            result.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))?;
            *lock(&self.shown) = Some(link.number);
        }
        Ok(link)
    }

    async fn show(&self, link: &Link) -> io::Result<()> {
        let (mut send, mut recv) = link.connection.open_bi().await.map_err(failed)?;
        let header = Header { app: CODES.into(), name: SHOW.into(), channel: None };
        header.write(&mut send).await?;
        send.write_all(&self.proof.0).await?;
        if read_answer(&mut recv).await?.is_ok() {
            return Ok(());
        }
        let text = "the code has ended, or another computer has used it already";
        Err(io::Error::new(io::ErrorKind::PermissionDenied, text))
    }
}

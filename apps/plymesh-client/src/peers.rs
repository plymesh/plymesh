//! Keeps a connection to every node that the user has added, as far as they can be reached.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use plymesh::{Connection, Endpoint, NodeAddr, NodeId, RecvStream, SendStream};
use plymesh_local::Peer;
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::{sleep, timeout};
use tracing::{debug, info};

use crate::state::State;
use crate::wire::PROTOCOL;
use crate::{lock, wire};

/// Between attempts to reach a node. It connects by itself when it starts.
const RETRY: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(60)];
/// Datagrams that wait for an application. More are dropped.
const MAX_WAITING: usize = 256;
/// For reaching a relay.
const ONLINE: Duration = Duration::from_secs(5);
/// For a header.
const PATIENCE: Duration = Duration::from_secs(10);

/// A connection to another client.
#[derive(Clone)]
pub struct Link {
    pub connection: Connection,
    channels: Arc<Channels>,
}

/// Where the datagrams of a connection go. Each starts with the number of its channel.
#[derive(Default)]
struct Channels {
    open: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
    next: AtomicU32,
}

/// The receiving end of a channel.
pub struct Channel {
    pub number: u32,
    pub datagrams: mpsc::Receiver<Vec<u8>>,
    channels: Arc<Channels>,
}

impl Drop for Channel {
    fn drop(&mut self) {
        lock(&self.channels.open).remove(&self.number);
    }
}

impl Link {
    fn new(connection: Connection) -> Self {
        Self { connection, channels: Arc::default() }
    }

    pub fn channel(&self) -> Channel {
        let number = self.channels.next.fetch_add(1, Ordering::Relaxed);
        let (sender, datagrams) = mpsc::channel(MAX_WAITING);
        lock(&self.channels.open).insert(number, sender);
        Channel { number, datagrams, channels: self.channels.clone() }
    }
}

/// A stream that another node has opened.
pub struct Incoming {
    pub header: wire::Header,
    pub link: Link,
    pub send: SendStream,
    pub recv: RecvStream,
}

/// The task for one node.
struct Kept {
    name: String,
    link: watch::Receiver<Option<Link>>,
    arrived: mpsc::Sender<Connection>,
    /// Someone waits for the connection.
    wake: Arc<Notify>,
    task: AbortHandle,
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(link) = &*self.link.borrow() {
            link.connection.close(0);
        }
    }
}

pub struct Peers {
    endpoint: Endpoint,
    /// Others are refused before they learn anything.
    known: Arc<RwLock<HashSet<NodeId>>>,
    kept: Mutex<HashMap<NodeId, Kept>>,
    changes: broadcast::Sender<Peer>,
    incoming: mpsc::Sender<Incoming>,
}

/// For [`Builder::filter`](plymesh::Builder::filter).
pub type Known = Arc<RwLock<HashSet<NodeId>>>;

pub fn is_known(known: &Known, node: &NodeId) -> bool {
    known.read().unwrap_or_else(std::sync::PoisonError::into_inner).contains(node)
}

impl Peers {
    pub fn new(
        endpoint: Endpoint,
        known: Known,
        incoming: mpsc::Sender<Incoming>,
        state: &State,
    ) -> Self {
        let (changes, _) = broadcast::channel(1024);
        let this = Self { endpoint, known, kept: Mutex::default(), changes, incoming };
        state.peers().into_iter().for_each(|p| this.add(&p.name, p.address()));
        this
    }

    /// Hands over connections that other nodes start. Ends with the endpoint.
    pub async fn accept(&self) {
        while let Some(connection) = self.endpoint.accept().await {
            if let Some(k) = lock(&self.kept).get(&connection.peer()) {
                // If it is full, there is a newer one already.
                let _ = k.arrived.try_send(connection);
            }
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Peer> {
        self.changes.subscribe()
    }

    pub fn list(&self) -> Vec<Peer> {
        let kept = lock(&self.kept);
        let all = kept.iter().map(|(node, k)| {
            let online = k.link.borrow().is_some();
            Peer { node: node.to_string(), name: k.name.clone(), online, removed: false }
        });
        let mut all: Vec<_> = all.collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    /// How others can reach this node at the moment.
    pub fn address(&self) -> NodeAddr {
        self.endpoint.addr()
    }

    /// Waits for a relay, but not for long.
    pub async fn online(&self) {
        let _ = timeout(ONLINE, self.endpoint.online()).await;
    }

    /// The current connection to a node.
    pub fn link(&self, node: &NodeId) -> Option<Link> {
        lock(&self.kept).get(node)?.link.borrow().clone()
    }

    /// Adds a node, or changes its address.
    pub fn add(&self, name: &str, address: NodeAddr) {
        let node = address.node;
        let (sender, link) = watch::channel(None);
        let (arrived, connections) = mpsc::channel(4);
        let wake = Arc::new(Notify::new());
        let keeper = Keeper {
            endpoint: self.endpoint.clone(),
            name: name.to_owned(),
            address,
            link: sender,
            arrived: connections,
            wake: wake.clone(),
            changes: self.changes.clone(),
            incoming: self.incoming.clone(),
        };
        self.known.write().unwrap_or_else(std::sync::PoisonError::into_inner).insert(node);
        let task = tokio::spawn(keeper.run()).abort_handle();
        let kept = Kept { name: name.to_owned(), link, arrived, wake, task };
        lock(&self.kept).insert(node, kept);
        let _ = self.changes.send(Peer {
            node: node.to_string(),
            name: name.to_owned(),
            online: false,
            removed: false,
        });
    }

    /// Ends the connection, too.
    pub fn remove(&self, node: &NodeId) {
        self.known.write().unwrap_or_else(std::sync::PoisonError::into_inner).remove(node);
        let Some(k) = lock(&self.kept).remove(node) else { return };
        let (node, name) = (node.to_string(), k.name.clone());
        let _ = self.changes.send(Peer { node, name, online: false, removed: true });
    }

    /// Waits until there is a connection, but not for long. Returns nothing if there is none.
    pub async fn reach(&self, node: &NodeId, patience: Duration) -> Option<Link> {
        let (mut link, wake) = {
            let kept = lock(&self.kept);
            let k = kept.get(node)?;
            (k.link.clone(), k.wake.clone())
        };
        wake.notify_one();
        let found = timeout(patience, link.wait_for(Option::is_some)).await.ok()?.ok()?;
        found.clone()
    }
}

struct Keeper {
    endpoint: Endpoint,
    name: String,
    address: NodeAddr,
    link: watch::Sender<Option<Link>>,
    arrived: mpsc::Receiver<Connection>,
    wake: Arc<Notify>,
    changes: broadcast::Sender<Peer>,
    incoming: mpsc::Sender<Incoming>,
}

impl Keeper {
    async fn run(mut self) {
        let mut delay = RETRY[0];
        let mut next = None;
        loop {
            let connection = match next.take() {
                Some(c) => c,
                None => tokio::select! {
                    Some(c) = self.arrived.recv() => c,
                    r = self.endpoint.connect(self.address.clone(), PROTOCOL) => match r {
                        Ok(c) => c,
                        Err(error) => {
                            debug!(name = self.name, %error, "cannot reach the node");
                            tokio::select! {
                                () = sleep(delay) => {}
                                () = self.wake.notified() => {}
                                Some(c) = self.arrived.recv() => next = Some(c),
                            }
                            delay = (2 * delay).min(RETRY[1]);
                            continue;
                        }
                    },
                },
            };
            delay = RETRY[0];
            let link = Link::new(connection);
            info!(name = self.name, route = ?link.connection.route(), "connected");
            self.link.send_replace(Some(link.clone()));
            self.report(true);
            next = self.serve(&link).await;
            self.link.send_replace(None);
            // Otherwise the node has started again, and is there.
            if next.is_none() {
                info!(name = self.name, "disconnected");
                self.report(false);
            }
        }
    }

    fn report(&self, online: bool) {
        let (node, name) = (self.address.node.to_string(), self.name.clone());
        let _ = self.changes.send(Peer { node, name, online, removed: false });
    }

    /// Until the connection ends, or there is a new one, which is returned.
    async fn serve(&mut self, link: &Link) -> Option<Connection> {
        loop {
            tokio::select! {
                Some(c) = self.arrived.recv() => return Some(c),
                stream = link.connection.accept_bi() => {
                    let (send, mut recv) = stream.ok()?;
                    let (link, incoming) = (link.clone(), self.incoming.clone());
                    tokio::spawn(async move {
                        // If this fails, dropping the stream tells the other side.
                        if let Ok(Ok(header)) = timeout(PATIENCE, wire::Header::read(&mut recv)).await {
                            let _ = incoming.send(Incoming { header, link, send, recv }).await;
                        }
                    });
                }
                datagram = link.connection.read_datagram() => {
                    let datagram = datagram.ok()?;
                    let Some((number, data)) = datagram.split_first_chunk() else { continue };
                    let open = lock(&link.channels.open);
                    if let Some(sender) = open.get(&u32::from_be_bytes(*number)) {
                        let _ = sender.try_send(data.to_vec());
                    }
                }
            }
        }
    }
}

/// Sends a datagram to a channel of the other side. Does nothing if it is too large.
pub fn send_datagram(link: &Link, channel: u32, data: &[u8]) -> io::Result<()> {
    let all = [&channel.to_be_bytes(), data].concat();
    match link.connection.send_datagram(&all) {
        Ok(()) | Err(plymesh::DatagramError::TooLarge) => Ok(()),
        Err(e) => Err(io::Error::new(io::ErrorKind::ConnectionAborted, e)),
    }
}

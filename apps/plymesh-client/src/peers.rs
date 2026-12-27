//! Keeps a connection to every node that the user has added and to all members of networks, as far
//! as they can be reached.

use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::{Context, Waker};
use std::time::Duration;

use plymesh::{Connection, Endpoint, NodeAddr, NodeId, RecvStream, SendStream};
use plymesh_local::Peer;
use plymesh_netstack::{Packer, Unpacker, is_packed};
use plymesh_network::NetworkId;
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tracing::{debug, info};

use crate::codes::CODES;
use crate::networks::{MEMBERS, Seen};
use crate::state::State;
use crate::tunnel::Switch;
use crate::wire::PROTOCOL;
use crate::{lock, wire};

/// Between attempts to reach a node. It connects by itself when it starts.
const RETRY: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(60)];
/// Datagrams that wait for an application. More are dropped.
const MAX_WAITING: usize = 256;
/// Datagrams with packets that wait until the other side has shown that it is a member.
const MAX_EARLY: usize = 64;
/// For reaching a relay.
const ONLINE: Duration = Duration::from_secs(5);
/// For a header.
const PATIENCE: Duration = Duration::from_secs(10);
/// For showing that the other side is a member of a network.
const TRUST: Duration = Duration::from_secs(15);
/// The same for a node that is not known at all, and for how many at the same time.
const STRANGER: Duration = Duration::from_secs(5);
const MAX_STRANGERS: usize = 64;
/// The other side may only not be ready yet.
const ONLY_PACKETS: Duration = Duration::from_secs(60);

/// A connection to another client.
#[derive(Clone)]
pub struct Link {
    /// Different for each.
    pub number: u64,
    pub connection: Connection,
    channels: Arc<Channels>,
    /// The user has added the node.
    pub is_manual: bool,
    /// Codes that the other side has shown and that have not ended.
    codes: Arc<Mutex<HashSet<u64>>>,
    trusted: Arc<watch::Sender<bool>>,
    /// What the other side has shown for each network.
    pub seen: Arc<Mutex<HashMap<NetworkId, Seen>>>,
    /// Whenever that changes.
    pub news: Arc<watch::Sender<()>>,
    /// In which the other side is a member.
    networks: Arc<watch::Sender<Arc<HashSet<NetworkId>>>>,
    /// Puts packets of all networks into datagrams.
    pub packer: Arc<Mutex<Packer>>,
    /// Until then, the other side does not take TCP connections as streams.
    packets_until: Arc<Mutex<Option<Instant>>>,
    usage: Arc<Usage>,
}

/// When applications have used a connection.
struct Usage {
    streams: AtomicUsize,
    last: Mutex<Instant>,
}

/// The connection is in use as long as this exists.
pub struct InUse(Arc<Usage>);

impl Drop for InUse {
    fn drop(&mut self) {
        *lock(&self.0.last) = Instant::now();
        self.0.streams.fetch_sub(1, Ordering::Relaxed);
    }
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
    fn new(connection: Connection, is_manual: bool) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            number: NEXT.fetch_add(1, Ordering::Relaxed),
            connection,
            channels: Arc::default(),
            is_manual,
            codes: Arc::default(),
            trusted: Arc::new(watch::Sender::new(is_manual)),
            seen: Arc::default(),
            news: Arc::new(watch::Sender::new(())),
            networks: Arc::default(),
            packer: Arc::default(),
            packets_until: Arc::default(),
            usage: Arc::new(Usage { streams: AtomicUsize::new(0), last: Instant::now().into() }),
        }
    }

    /// For a stream of an application, or something else that must be completed.
    pub fn hold(&self) -> InUse {
        self.usage.streams.fetch_add(1, Ordering::Relaxed);
        InUse(self.usage.clone())
    }

    /// TCP connections do not work as streams at the moment.
    pub fn prefer_packets(&self) {
        *lock(&self.packets_until) = Some(Instant::now() + ONLY_PACKETS);
    }

    pub fn prefers_packets(&self) -> bool {
        lock(&self.packets_until).is_some_and(|until| Instant::now() < until)
    }

    fn is_held(&self) -> bool {
        self.usage.streams.load(Ordering::Relaxed) > 0
    }

    /// Something was sent or has arrived.
    pub fn touch(&self) {
        *lock(&self.usage.last) = Instant::now();
    }

    /// Sends IP packets, each with a number for its flow. If the connection has just ended, they
    /// are lost.
    pub fn send<'a>(&self, packets: impl Iterator<Item = (u64, &'a [u8])>) {
        let mut out = Vec::new();
        let mut packer = lock(&self.packer);
        packets.for_each(|(flow, p)| packer.push(flow, p, |f, d| out.push((f, d))));
        packer.flush(|f, d| out.push((f, d)));
        drop(packer);
        self.touch();
        let _ = self.connection.send_datagrams(out);
    }

    /// Nobody needs the connection since then.
    fn unused_since(&self) -> Instant {
        if self.is_held() { Instant::now() } else { *lock(&self.usage.last) }
    }

    pub fn is_trusted(&self) -> bool {
        *self.trusted.borrow()
    }

    /// From now on, applications can use the connection.
    pub fn trust(&self) {
        self.trusted.send_replace(true);
    }

    /// The other side has shown a code.
    pub fn welcome(&self, code: u64) {
        lock(&self.codes).insert(code);
        self.trust();
    }

    /// The code has ended. If there is no other reason for it, the connection ends, too.
    pub fn dismiss(&self, code: u64) {
        lock(&self.codes).remove(&code);
        self.news.send_replace(());
    }

    pub fn is_guest(&self) -> bool {
        !lock(&self.codes).is_empty()
    }

    pub fn is_closed(&self) -> bool {
        pin!(self.connection.closed()).poll(&mut Context::from_waker(Waker::noop())).is_ready()
    }

    async fn trusted(&self) {
        let _ = self.trusted.subscribe().wait_for(|t| *t).await;
    }

    /// In which networks the other side has shown to be a member.
    pub fn networks(&self) -> Arc<HashSet<NetworkId>> {
        self.networks.borrow().clone()
    }

    pub fn set_networks(&self, networks: HashSet<NetworkId>) {
        self.networks.send_if_modified(|old| {
            let is_new = **old != networks;
            if is_new {
                *old = Arc::new(networks);
            }
            is_new
        });
    }

    /// Waits until the other side is a member.
    pub async fn belongs_to(&self, network: &NetworkId) {
        let _ = self.networks.subscribe().wait_for(|all| all.contains(network)).await;
    }

    pub fn see(&self, network: NetworkId, change: impl FnOnce(&mut Seen)) {
        change(lock(&self.seen).entry(network).or_default());
        self.news.send_replace(());
    }

    /// Passes on a datagram that belongs to a channel.
    fn receive(&self, datagram: &[u8]) {
        let Some((number, data)) = datagram.split_first_chunk() else { return };
        let open = lock(&self.channels.open);
        if let Some(sender) = open.get(&u32::from_be_bytes(*number)) {
            let _ = sender.try_send(data.to_vec());
        }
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

/// A member of a network, which the user has not added.
#[derive(Clone, PartialEq, Eq)]
pub struct Wanted {
    pub name: String,
    pub address: NodeAddr,
    /// There are many, so there is only a connection as long as it is used.
    pub on_demand: bool,
}

/// The task for one node.
struct Kept {
    about: Arc<Mutex<Wanted>>,
    is_manual: bool,
    link: watch::Receiver<Option<Link>>,
    arrived: mpsc::Sender<Link>,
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

/// A connection to a node that is not known yet. It may become a member of a network.
struct Stranger {
    link: Link,
    /// Listens to it, if it was the other side that has started.
    task: Option<AbortHandle>,
    since: Instant,
}

impl Drop for Stranger {
    fn drop(&mut self) {
        self.task.iter().for_each(AbortHandle::abort);
    }
}

/// Why nodes that are not known may connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Door {
    /// They may show that they are members of a network.
    Members,
    /// They may have a code of a command.
    Codes,
}

/// Whose connections are accepted. Others are refused before they learn anything.
#[derive(Default)]
pub struct Known {
    nodes: HashSet<NodeId>,
    /// Others can connect, too.
    strangers: bool,
}

pub fn is_known(known: &RwLock<Known>, node: &NodeId) -> bool {
    let known = known.read().unwrap_or_else(PoisonError::into_inner);
    known.strangers || known.nodes.contains(node)
}

pub struct Peers {
    endpoint: Endpoint,
    known: Arc<RwLock<Known>>,
    /// Those that are open.
    doors: Mutex<HashSet<Door>>,
    kept: Mutex<HashMap<NodeId, Kept>>,
    /// Only locked alone or after `kept`.
    strangers: Arc<Mutex<HashMap<NodeId, Stranger>>>,
    changes: broadcast::Sender<Peer>,
    incoming: mpsc::Sender<Incoming>,
    connected: mpsc::UnboundedSender<Link>,
    switch: Arc<Switch>,
    /// Then connections on demand end.
    idle: Duration,
}

impl Peers {
    /// `connected` gets every new connection.
    pub fn new(
        endpoint: Endpoint,
        known: Arc<RwLock<Known>>,
        incoming: mpsc::Sender<Incoming>,
        connected: mpsc::UnboundedSender<Link>,
        switch: Arc<Switch>,
        state: &State,
        idle: Duration,
    ) -> Self {
        let (changes, _) = broadcast::channel(1024);
        let this = Self {
            endpoint,
            known,
            doors: Mutex::default(),
            kept: Mutex::default(),
            strangers: Arc::default(),
            changes,
            incoming,
            connected,
            switch,
            idle,
        };
        state.peers().into_iter().for_each(|p| this.add(&p.name, p.address()));
        this
    }

    fn known(&self) -> std::sync::RwLockWriteGuard<'_, Known> {
        self.known.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hands over connections that other nodes start. Ends with the endpoint.
    pub async fn accept(&self) {
        while let Some(connection) = self.endpoint.accept().await {
            let node = connection.peer();
            let kept = lock(&self.kept);
            if let Some(k) = kept.get(&node) {
                let link = Link::new(connection, k.is_manual);
                let _ = self.connected.send(link.clone());
                // If it is full, there is a newer one already.
                let _ = k.arrived.try_send(link);
                continue;
            }
            let mut strangers = lock(&self.strangers);
            strangers.retain(|_, s| s.task.as_ref().is_none_or(|t| !t.is_finished()));
            // Those with a code are not strangers any more.
            if strangers.values().filter(|s| !s.link.is_guest()).count() >= MAX_STRANGERS {
                // Whoever has a code says so at once. The others must not keep it out.
                let is_theirs = |s: &Stranger| s.task.is_some() && !s.link.is_guest();
                let theirs = strangers.iter().filter(|(_, s)| is_theirs(s));
                let Some(oldest) = theirs.min_by_key(|(_, s)| s.since).map(|(n, _)| *n) else {
                    continue;
                };
                debug!(node = %oldest, "too many nodes that are not known");
                if let Some(s) = strangers.remove(&oldest) {
                    s.link.connection.close(0);
                }
            }
            let link = Link::new(connection, false);
            let _ = self.connected.send(link.clone());
            let task = tokio::spawn(meet(link.clone(), self.incoming.clone())).abort_handle();
            strangers.insert(node, Stranger { link, task: Some(task), since: Instant::now() });
        }
    }

    /// Whether nodes that are not known can connect for this reason.
    pub fn open(&self, door: Door, is_open: bool) {
        let mut doors = lock(&self.doors);
        if is_open {
            doors.insert(door);
        } else {
            doors.remove(&door);
        }
        // Not longer, because the endpoint asks with a lock of its own.
        self.known().strangers = !doors.is_empty();
        // Members have access to the relays themselves.
        self.endpoint.allow_guests(doors.contains(&Door::Codes));
    }

    /// For a connection that this node has started with a node that is not known.
    pub fn introduce(&self, connection: Connection) -> Link {
        let node = connection.peer();
        let link = Link::new(connection, false);
        let _ = self.connected.send(link.clone());
        let kept = lock(&self.kept);
        if !kept.contains_key(&node) {
            let stranger = Stranger { link: link.clone(), task: None, since: Instant::now() };
            lock(&self.strangers).insert(node, stranger);
        }
        link
    }

    /// Ends such a connection, if the node has not become known.
    pub fn forget_stranger(&self, link: &Link) {
        let mut strangers = lock(&self.strangers);
        let node = link.connection.peer();
        if strangers.get(&node).is_some_and(|s| s.link.number == link.number) {
            strangers.remove(&node);
            link.connection.close(0);
        }
    }

    /// All members of networks. Returns those that are neither that any more nor added by the
    /// user.
    pub fn set_members(&self, mut members: HashMap<NodeId, Wanted>) -> Vec<NodeId> {
        let mut kept = lock(&self.kept);
        let is_gone = |(node, k): (&NodeId, &Kept)| {
            (!k.is_manual && !members.contains_key(node)).then_some(*node)
        };
        let gone: Vec<_> = kept.iter().filter_map(is_gone).collect();
        for node in &gone {
            self.end(&mut kept, node);
        }
        for (node, k) in kept.iter() {
            let Some(new) = members.remove(node) else { continue };
            let mut about = lock(&k.about);
            if k.is_manual || *about == new {
                continue;
            }
            let is_renamed = about.name != new.name;
            let is_needed = !new.on_demand || !about.on_demand || is_awaited(&k.wake);
            *about = new;
            if is_renamed {
                let (name, online) = (about.name.clone(), k.link.borrow().is_some());
                let node = node.to_string();
                let _ = self.changes.send(Peer { node, name, online, removed: false });
            }
            if is_needed {
                k.wake.notify_one();
            }
        }
        for new in members.into_values() {
            self.keep(&mut kept, new, false);
        }
        gone
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Peer> {
        self.changes.subscribe()
    }

    pub fn list(&self) -> Vec<Peer> {
        let kept = lock(&self.kept);
        let all = kept.iter().map(|(node, k)| {
            let online = k.link.borrow().is_some();
            let name = lock(&k.about).name.clone();
            Peer { node: node.to_string(), name, online, removed: false }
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

    /// Whether there is only a connection when something needs it.
    pub fn is_on_demand(&self, node: &NodeId) -> bool {
        lock(&self.kept).get(node).is_some_and(|k| !k.is_manual && lock(&k.about).on_demand)
    }

    /// The current connection to a node.
    pub fn link(&self, node: &NodeId) -> Option<Link> {
        lock(&self.kept).get(node)?.link.borrow().clone()
    }

    /// Adds a node, or changes its address.
    pub fn add(&self, name: &str, address: NodeAddr) {
        let name = name.to_owned();
        let about = Wanted { name, address, on_demand: false };
        self.keep(&mut lock(&self.kept), about, true);
    }

    fn keep(&self, kept: &mut HashMap<NodeId, Kept>, about: Wanted, is_manual: bool) {
        let (node, name) = (about.address.node, about.name.clone());
        let about = Arc::new(Mutex::new(about));
        let (sender, link) = watch::channel(None);
        let (arrived, connections) = mpsc::channel(4);
        let wake = Arc::new(Notify::new());
        // It has just shown that it is a member.
        let stranger = lock(&self.strangers).remove(&node).map(|s| s.link.clone());
        if is_manual && let Some(link) = &stranger {
            link.connection.close(0);
        }
        let keeper = Keeper {
            endpoint: self.endpoint.clone(),
            node,
            about: about.clone(),
            is_manual,
            is_online: false,
            link: sender,
            arrived: connections,
            wake: wake.clone(),
            changes: self.changes.clone(),
            incoming: self.incoming.clone(),
            connected: self.connected.clone(),
            switch: self.switch.clone(),
            idle: self.idle,
        };
        self.known().nodes.insert(node);
        let first = stranger.filter(|_| !is_manual);
        let task = tokio::spawn(keeper.run(first)).abort_handle();
        kept.insert(node, Kept { about, is_manual, link, arrived, wake, task });
        let node = node.to_string();
        let _ = self.changes.send(Peer { node, name, online: false, removed: false });
    }

    /// Ends the connection, too.
    pub fn remove(&self, node: &NodeId) {
        self.end(&mut lock(&self.kept), node);
    }

    fn end(&self, kept: &mut HashMap<NodeId, Kept>, node: &NodeId) {
        self.known().nodes.remove(node);
        let Some(k) = kept.remove(node) else { return };
        let (node, name) = (node.to_string(), lock(&k.about).name.clone());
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

/// Reads what a stream is for. If that fails, dropping the stream tells the other side.
async fn receive(
    link: Link,
    incoming: mpsc::Sender<Incoming>,
    send: SendStream,
    mut recv: RecvStream,
) {
    let Ok(Ok(header)) = timeout(PATIENCE, wire::Header::read(&mut recv)).await else { return };
    // The certificate or the code may still be on its way.
    let is_open = [MEMBERS, CODES].contains(&header.app.as_str());
    if !is_open && timeout(TRUST, link.trusted()).await.is_err() {
        return;
    }
    let _ = incoming.send(Incoming { header, link, send, recv }).await;
}

/// A node that is not known can only show that it is a member of a network, or has a code. Then it
/// stays as long as the code is valid. This ends when it has become known, because then there is somebody else for it.
async fn meet(link: Link, incoming: mpsc::Sender<Incoming>) {
    let listen = async {
        while let Ok((send, recv)) = link.connection.accept_bi().await {
            tokio::spawn(receive(link.clone(), incoming.clone(), send, recv));
        }
    };
    let time = async {
        sleep(STRANGER).await;
        // Now it only has to complete what it has begun.
        if link.is_held() || link.seen.lock().is_ok_and(|s| !s.is_empty()) {
            sleep(TRUST).await;
        }
        if link.is_trusted() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        () = listen => {}
        () = time => {}
    }
    link.connection.close(0);
}

/// Whether somebody waits in [`Peers::reach`], who has the third one.
fn is_awaited(wake: &Arc<Notify>) -> bool {
    Arc::strong_count(wake) > 2
}

/// Closes the connection when it is dropped.
struct Closing<'a>(&'a Connection);

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        self.0.close(0);
    }
}

struct Keeper {
    endpoint: Endpoint,
    node: NodeId,
    about: Arc<Mutex<Wanted>>,
    is_manual: bool,
    /// What applications have heard.
    is_online: bool,
    link: watch::Sender<Option<Link>>,
    arrived: mpsc::Receiver<Link>,
    wake: Arc<Notify>,
    changes: broadcast::Sender<Peer>,
    incoming: mpsc::Sender<Incoming>,
    connected: mpsc::UnboundedSender<Link>,
    switch: Arc<Switch>,
    idle: Duration,
}

impl Keeper {
    fn is_on_demand(&self) -> bool {
        !self.is_manual && lock(&self.about).on_demand
    }

    /// Until somebody needs the connection, or the other side connects.
    async fn wait(&mut self) -> Option<Link> {
        tokio::select! {
            () = self.wake.notified() => None,
            Some(link) = self.arrived.recv() => Some(link),
        }
    }

    fn name(&self) -> String {
        lock(&self.about).name.clone()
    }

    async fn run(mut self, mut next: Option<Link>) {
        let mut delay = RETRY[0];
        loop {
            if next.is_none() && self.is_on_demand() && !is_awaited(&self.wake) {
                next = self.wait().await;
            }
            let address = lock(&self.about).address.clone();
            let link = match next.take() {
                Some(link) => link,
                None => tokio::select! {
                    Some(link) = self.arrived.recv() => link,
                    r = self.endpoint.connect(address, PROTOCOL) => match r {
                        Ok(connection) => {
                            let link = Link::new(connection, self.is_manual);
                            let _ = self.connected.send(link.clone());
                            link
                        }
                        Err(error) => {
                            debug!(name = self.name(), %error, "cannot reach the node");
                            if !self.is_on_demand() || is_awaited(&self.wake) {
                                next = self.pause(&mut delay).await;
                            }
                            continue;
                        }
                    },
                },
            };
            let was_trusted;
            // Others may still have the link.
            let end = Closing(&link.connection);
            (next, was_trusted) = self.serve(&link).await;
            drop(end);
            self.link.send_replace(None);
            if was_trusted {
                delay = RETRY[0];
            }
            // Otherwise the node has started again, and is there.
            if next.is_none() {
                self.report_offline();
                if !was_trusted && !self.is_on_demand() {
                    next = self.pause(&mut delay).await;
                }
            }
        }
    }

    /// Waits before the next attempt, or until the node connects.
    async fn pause(&mut self, delay: &mut Duration) -> Option<Link> {
        let next = tokio::select! {
            () = sleep(*delay) => None,
            () = self.wake.notified() => None,
            Some(link) = self.arrived.recv() => Some(link),
        };
        *delay = (2 * *delay).min(RETRY[1]);
        next
    }

    fn report(&mut self, online: bool) {
        self.is_online = online;
        let (node, name) = (self.node.to_string(), self.name());
        let _ = self.changes.send(Peer { node, name, online, removed: false });
    }

    fn report_offline(&mut self) {
        if self.is_online {
            info!(name = self.name(), "disconnected");
            self.report(false);
        }
    }

    /// Applications can use the connection.
    fn publish(&mut self, link: &Link) {
        info!(name = self.name(), route = ?link.connection.route(), "connected");
        self.link.send_replace(Some(link.clone()));
        self.report(true);
    }

    /// Until the connection ends, or there is a new one, which is returned. The other result is
    /// whether applications could use this one.
    async fn serve(&mut self, link: &Link) -> (Option<Link>, bool) {
        let mut is_public = link.is_trusted();
        if is_public {
            self.publish(link);
        }
        let end = Instant::now() + TRUST;
        let (mut unpacker, mut packed) = (Unpacker::default(), Vec::new());
        let mut networks = link.networks.subscribe();
        loop {
            // The first packets can arrive before the proof that the other side is a member.
            match link.networks().is_empty() {
                true => packed.truncate(MAX_EARLY),
                false if !packed.is_empty() => {
                    self.switch.deliver(link, &mut unpacker, &packed).await;
                    packed.clear();
                }
                false => {}
            }
            let unused = link.unused_since() + self.idle;
            tokio::select! {
                Some(new) = self.arrived.recv() => return (Some(new), is_public),
                // The connection is there. But it may be looked at in another way from now on.
                () = self.wake.notified() => {}
                () = sleep_until(unused), if self.is_on_demand() => {
                    if Instant::now() >= link.unused_since() + self.idle {
                        debug!(name = self.name(), "nobody uses the connection");
                        return (None, is_public);
                    }
                }
                () = link.trusted(), if !is_public => {
                    is_public = true;
                    self.publish(link);
                }
                () = sleep_until(end), if !is_public => {
                    debug!(name = self.name(), "the node does not show that it is a member");
                    link.connection.close(0);
                    return (None, false);
                }
                Ok(()) = networks.changed() => {}
                stream = link.connection.accept_bi() => {
                    let Ok((send, recv)) = stream else { return (None, is_public) };
                    tokio::spawn(receive(link.clone(), self.incoming.clone(), send, recv));
                }
                datagrams = link.connection.read_datagrams() => {
                    let Ok(datagrams) = datagrams else { return (None, is_public) };
                    link.touch();
                    for d in datagrams {
                        if is_packed(&d) {
                            packed.push(d);
                        } else {
                            link.receive(&d);
                        }
                    }
                }
            }
        }
    }
}

/// Sends a datagram to a channel of the other side. Does nothing if it is too large.
pub fn send_datagram(link: &Link, channel: u32, data: &[u8]) -> io::Result<()> {
    link.touch();
    let all = [&channel.to_be_bytes(), data].concat();
    // Channels must not wait for each other.
    match link.connection.send_datagrams([(channel.into(), all)]) {
        Ok(()) | Err(plymesh::DatagramError::TooLarge) => Ok(()),
        Err(e) => Err(io::Error::new(io::ErrorKind::ConnectionAborted, e)),
    }
}

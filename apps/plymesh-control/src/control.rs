//! The running program: members come to it, and hear from it what is new in their networks.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use plymesh::proto::code::{Proof, Secret};
use plymesh::{
    Access, Connection, Endpoint, NodeId, RecvStream, Refusal, RelayAddr, RelayState, SecretKey,
    SendStream, Unusable,
};
use plymesh_network::messages::{self as msg, Join, Rejection};
use plymesh_network::{Member, NetworkId, NetworkRelay, Subnet, range};
use plymesh_system::commands::{Listener, Local, Published};
use plymesh_system::files::{Lock, create_private, error, random, read, write, wrong};
use plymesh_system::lock;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tracing::{debug, info, warn};

use crate::commands;
use crate::config::Config;
use crate::network::{Admitted, Decision, KeyKind, NETWORK_FILE, Network, Standing};

pub const PROGRAM: &str = "plymesh-control";
const KEY_FILE: &str = "key";
const ADDRESSES_FILE: &str = "addresses.json";
const DIRECTORY: &str = "networks";

/// How often to look for what time has changed.
const CHECK: Duration = Duration::from_secs(60);
/// Members have to know where to find this program when it starts again.
const CHECK_ADDRESSES: Duration = Duration::from_secs(3);
/// Connections that have not shown a key or a certificate. The oldest make room for others.
const MAX_STRANGERS: usize = 64;
/// How long a connection may be there without a use.
const IDLE: Duration = Duration::from_secs(10);
/// For the first message of a stream.
const PATIENCE: Duration = Duration::from_secs(10);
/// A relay that was removed is still in use for that long, so that members who come through it
/// hear about it.
const FAREWELL: Duration = Duration::from_secs(30);
/// For the answers of relays.
const ANSWER: Duration = Duration::from_secs(10);
/// For telling members that this program stops.
const GOODBYE: Duration = Duration::from_secs(3);

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Networks that this computer is connected to. A new one must not have the same addresses.
fn local_networks() -> Vec<(IpAddr, u8)> {
    let all = if_addrs::get_if_addrs().unwrap_or_default().into_iter();
    let ipv4 = all.filter_map(|i| match i.addr {
        if_addrs::IfAddr::V4(a) => Some((a.ip.into(), a.prefixlen)),
        if_addrs::IfAddr::V6(_) => None,
    });
    ipv4.collect()
}

/// What a relay knows.
#[derive(Clone, PartialEq, Eq)]
struct RelayUse {
    addr: RelayAddr,
    access: Vec<Access>,
    revocations: Vec<Vec<u8>>,
}

/// A member that is connected.
struct Online {
    /// Different for each.
    number: u64,
    connection: Connection,
    addresses: Vec<SocketAddr>,
}

/// A connection.
struct Visitor {
    number: u64,
    connection: Connection,
}

/// What a member was told.
#[derive(Default)]
struct Told {
    lists: msg::Updates,
    addresses: HashMap<NodeId, Vec<SocketAddr>>,
}

/// What a member has told.
struct Heard {
    /// Its newest certificate.
    member: Member,
    has: Option<[u64; 2]>,
}

pub struct Control {
    directory: PathBuf,
    own: NodeId,
    endpoint: Endpoint,
    /// By name.
    all: Mutex<Vec<Network>>,
    applied: Mutex<BTreeMap<NodeId, RelayUse>>,
    /// Relays that no network has any more, and until when to use them.
    leaving: Mutex<HashMap<NodeId, Instant>>,
    online: Mutex<HashMap<(NetworkId, NodeId), Online>>,
    strangers: Mutex<VecDeque<Arc<Visitor>>>,
    next: AtomicU64,
    /// Whenever somebody may have to hear about something.
    changed: watch::Sender<()>,
}

/// The program as long as it runs. Dropping it is like a crash.
pub struct Running {
    control: Arc<Control>,
    lock: Lock,
    published: Published,
    tasks: JoinSet<()>,
}

/// The key of this program, which is generated the first time.
fn key(directory: &Path) -> io::Result<SecretKey> {
    let path = directory.join(KEY_FILE);
    if let Some(text) = read(&path)? {
        let key = SecretKey::from_secret_str(text.trim());
        return key.map_err(|e| error(&path, &wrong(e.to_string())));
    }
    let key = SecretKey::generate().map_err(io::Error::other)?;
    write(&path, key.to_secret_string().as_bytes())?;
    Ok(key)
}

/// Uses the same ports as the last time if possible, because members may only know these.
fn start_endpoint(directory: &Path, config: &Config) -> io::Result<Endpoint> {
    let start = |local: &[SocketAddr]| {
        // Whoever has a key may come. See [`MAX_STRANGERS`].
        let builder = config.builder(directory)?.key(key(directory)?).protocol(msg::CONTROL);
        local.iter().fold(builder.guests(), |b, addr| b.bind(*addr)).start()
    };
    if let Some(port) = config.port {
        let both = [(Ipv4Addr::UNSPECIFIED, port).into(), (Ipv6Addr::UNSPECIFIED, port).into()];
        // The system may not have IPv6.
        return start(&both)
            .or_else(|_| start(&both[..1]))
            .map_err(|e| io::Error::new(e.kind(), format!("cannot use the UDP port {port}: {e}")));
    }
    let path = directory.join(ADDRESSES_FILE);
    let last: Vec<SocketAddr> =
        read(&path)?.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
    let endpoint = match start(&last) {
        Err(error) if !last.is_empty() => {
            info!(%error, "using another port than the last time");
            start(&[])?
        }
        result => result?,
    };
    if endpoint.local_addrs() != last {
        write(&path, &serde_json::to_vec(endpoint.local_addrs())?)?;
    }
    Ok(endpoint)
}

fn load(directory: &Path, own: NodeId) -> io::Result<Vec<Network>> {
    let mut all = Vec::new();
    let entries = match std::fs::read_dir(directory) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(all),
        other => other.map_err(|e| error(directory, &e))?,
    };
    for entry in entries {
        let path = entry?.path();
        match Network::load(&path, own, now()) {
            Ok(network) => all.push(network),
            // It was not created completely, and nobody has used it.
            Err(e) if !path.join(NETWORK_FILE).exists() => {
                debug!(path = %path.display(), error = %e, "ignoring a directory");
            }
            Err(e) => return Err(error(&path, &e)),
        }
    }
    all.sort_by(|a, b| a.name().cmp(b.name()));
    Ok(all)
}

impl Running {
    /// Starts the program with its files in `directory`, which is created if necessary.
    pub async fn start(directory: &Path, config: &Config, local: Local) -> io::Result<Self> {
        create_private(directory)?;
        let lock = Lock::new(directory, PROGRAM)?;
        let endpoint = start_endpoint(directory, config)?;
        let own = endpoint.node_id();
        info!(node = %own, "started");
        let control = Arc::new(Control {
            directory: directory.join(DIRECTORY),
            own,
            all: Mutex::new(load(&directory.join(DIRECTORY), own)?),
            endpoint,
            applied: Mutex::default(),
            leaving: Mutex::default(),
            online: Mutex::default(),
            strangers: Mutex::default(),
            next: AtomicU64::new(0),
            changed: watch::Sender::new(()),
        });
        control.refresh();
        let listener = Listener::new(directory, &local).await?;
        let published = listener.publish()?;
        let mut tasks = JoinSet::new();
        tasks.spawn(control.clone().accept());
        tasks.spawn(control.clone().keep_current());
        tasks.spawn(commands::serve(control.clone(), listener));
        Ok(Self { control, lock, published, tasks })
    }

    pub fn has_networks(&self) -> bool {
        !lock(&self.control.all).is_empty()
    }

    pub async fn stop(mut self) {
        self.published.remove();
        self.tasks.shutdown().await;
        for network in &mut *lock(&self.control.all) {
            if let Err(error) = network.save_rest() {
                warn!(%error, "cannot save what members know");
            }
        }
        let _ = timeout(GOODBYE, self.control.endpoint.close()).await;
        self.lock.release();
    }
}

impl Control {
    // Following from what is known

    /// To be called after every change of a network.
    pub fn refresh(&self) {
        // One after the other.
        let mut applied = lock(&self.applied);
        let mut relays = self.relays();
        {
            let mut leaving = lock(&self.leaving);
            leaving.retain(|node, _| !relays.contains_key(node) && applied.contains_key(node));
            for (node, old) in &*applied {
                if !relays.contains_key(node) {
                    let until = leaving.entry(*node).or_insert_with(|| Instant::now() + FAREWELL);
                    if Instant::now() < *until {
                        relays.insert(*node, old.clone());
                    }
                }
            }
        }
        for old in applied.keys().filter(|n| !relays.contains_key(n)) {
            self.endpoint.remove_relay(old);
        }
        for (node, new) in &relays {
            let old = applied.get(node);
            let mut result = Ok(());
            if old.is_none_or(|o| (&o.addr, &o.access) != (&new.addr, &new.access)) {
                result = self.endpoint.set_relay(new.addr.clone(), new.access.clone());
            }
            if result.is_ok() && old.map_or(&[][..], |o| &o.revocations) != new.revocations {
                result = self.endpoint.set_revocations(node, new.revocations.clone());
            }
            if let Err(error) = result {
                warn!(relay = %new.addr, %error, "cannot use a relay");
            }
        }
        *applied = relays;
        drop(applied);
        self.changed.send_replace(());
    }

    /// All relays that this program uses, and why it may.
    fn relays(&self) -> BTreeMap<NodeId, RelayUse> {
        let mut relays: BTreeMap<NodeId, RelayUse> = BTreeMap::new();
        for network in &*lock(&self.all) {
            for relay in &network.roster.relays {
                let addr = address(relay);
                let new = || RelayUse { addr, access: Vec::new(), revocations: Vec::new() };
                let known = relays.entry(relay.node).or_insert_with(new);
                let access = network.access(relay);
                if let (Access::Permit(_), Some(list)) = (&access, network.revocation_list()) {
                    known.revocations.push(list.to_vec());
                }
                if !known.access.contains(&access) {
                    known.access.push(access);
                }
            }
        }
        relays
    }

    /// Looks for what time has changed.
    async fn keep_current(self: Arc<Self>) {
        loop {
            for network in &mut *lock(&self.all) {
                if let Err(error) = network.renew_own(now()).and_then(|()| network.save_rest()) {
                    warn!(network = network.name(), %error, "cannot keep a network current");
                }
            }
            self.refresh();
            let next = Instant::now() + CHECK;
            let mut addresses = self.addresses();
            while Instant::now() < next {
                sleep(CHECK_ADDRESSES).await;
                let current = self.addresses();
                if current != addresses {
                    addresses = current;
                    self.changed.send_replace(());
                }
            }
        }
    }

    /// Where members can reach this program without a relay.
    fn addresses(&self) -> Vec<SocketAddr> {
        self.endpoint.addr().direct.into_iter().take(msg::MAX_ADDRESSES).collect()
    }

    // Talking to members, and to those who want to be some

    async fn accept(self: Arc<Self>) {
        while let Some(connection) = self.endpoint.accept().await {
            let number = self.next.fetch_add(1, Ordering::Relaxed);
            let visitor = Arc::new(Visitor { number, connection });
            {
                let mut strangers = lock(&self.strangers);
                strangers.push_back(visitor.clone());
                if strangers.len() > MAX_STRANGERS
                    && let Some(oldest) = strangers.pop_front()
                {
                    debug!(node = %oldest.connection.peer(), "too many that nobody knows");
                    oldest.connection.close(0);
                }
            }
            tokio::spawn(self.clone().attend(visitor));
        }
    }

    /// It has shown that it is somebody.
    fn welcome(&self, visitor: &Visitor) {
        lock(&self.strangers).retain(|v| v.number != visitor.number);
    }

    /// Until the connection ends, or nobody uses it.
    async fn attend(self: Arc<Self>, visitor: Arc<Visitor>) {
        let mut streams = JoinSet::new();
        let mut end = Instant::now() + IDLE;
        loop {
            tokio::select! {
                stream = visitor.connection.accept_bi() => {
                    let Ok((send, recv)) = stream else { break };
                    streams.spawn(self.clone().talk(visitor.clone(), send, recv));
                }
                Some(_) = streams.join_next() => end = Instant::now() + IDLE,
                () = sleep_until(end), if streams.is_empty() => break,
            }
        }
        self.welcome(&visitor);
        visitor.connection.close(0);
    }

    async fn talk(
        self: Arc<Self>,
        visitor: Arc<Visitor>,
        mut send: SendStream,
        mut recv: RecvStream,
    ) {
        let first = timeout(PATIENCE, msg::read(&mut recv, false)).await;
        let Ok(Ok(Some((kind, body)))) = first else { return };
        let result = match kind {
            msg::JOIN => self.on_join(&visitor, &body, &mut send).await,
            msg::HELLO => self.on_hello(&visitor, &body, &mut send, &mut recv).await,
            msg::LEAVE => self.on_leave(&visitor, &body, &mut send).await,
            _ => Err(wrong("a stream starts with another message")),
        };
        if let Err(error) = result {
            debug!(node = %visitor.connection.peer(), %error, "a stream has failed");
        }
        let _ = send.finish();
    }

    /// Somebody wants to join, and may have to wait for that.
    async fn on_join(
        &self,
        visitor: &Visitor,
        body: &[u8],
        send: &mut SendStream,
    ) -> io::Result<()> {
        let node = visitor.connection.peer();
        let Join { proof, computer } = Join::decode(body).map_err(io::Error::other)?;
        let id = lock(&self.all).iter().find(|n| n.has_key(&proof)).map(|n| n.id);
        let mut changes = self.changed.subscribe();
        let mut is_first = true;
        loop {
            changes.borrow_and_update();
            match self.decide(id, node, &proof, &computer, is_first) {
                Decision::Allow(admitted) => {
                    self.welcome(visitor);
                    self.refresh();
                    return self.admit(admitted, send).await;
                }
                Decision::Wait(wait) => {
                    if is_first {
                        self.welcome(visitor);
                        msg::write(send, msg::WAIT, &wait.encode()).await?;
                    }
                    is_first = false;
                }
                Decision::Deny(reason) => {
                    debug!(%node, ?reason, "somebody cannot join");
                    return msg::write(send, msg::REJECTED, &reason.encode()).await;
                }
            }
            tokio::select! {
                _ = changes.changed() => {}
                // It may ask again later.
                _ = visitor.connection.closed() => return Ok(()),
            }
        }
    }

    fn decide(
        &self,
        id: Option<NetworkId>,
        node: NodeId,
        proof: &Proof,
        computer: &str,
        is_first: bool,
    ) -> Decision {
        let mut all = lock(&self.all);
        let Some(network) = all.iter_mut().find(|n| Some(n.id) == id) else {
            return Decision::Deny(Rejection::Key);
        };
        let decision = network.ask(node, proof, computer, is_first, now());
        let name = network.name();
        match &decision {
            Decision::Allow(_) => info!(%node, network = name, "a computer has joined"),
            Decision::Wait(_) if is_first => info!(%node, network = name, "a computer waits"),
            _ => {}
        }
        decision
    }

    async fn admit(&self, admitted: Admitted, send: &mut SendStream) -> io::Result<()> {
        let Admitted { papers, roster, revocations } = admitted;
        msg::write(send, msg::PAPERS, &msg::put_papers(&papers)).await?;
        msg::write(send, msg::ROSTER, &roster).await?;
        msg::write(send, msg::REVOCATIONS, &revocations).await?;
        let own = msg::put_addresses(&self.own, &self.addresses());
        msg::write(send, msg::ADDRESSES, &own).await?;
        msg::write(send, msg::DONE, &[]).await
    }

    /// Whether the certificate in such a message is from here.
    fn standing(&self, node: &NodeId, body: &[u8]) -> io::Result<(NetworkId, Option<Standing>)> {
        let (id, certificate) = msg::get_hello(body).map_err(io::Error::other)?;
        let all = lock(&self.all);
        let standing = all.iter().find(|n| n.id == id).map(|n| n.check(node, certificate));
        Ok((id, standing.transpose().map_err(io::Error::other)?))
    }

    /// The other side does not want to be a member any more.
    async fn on_leave(
        &self,
        visitor: &Visitor,
        body: &[u8],
        send: &mut SendStream,
    ) -> io::Result<()> {
        let node = visitor.connection.peer();
        let (id, standing) = self.standing(&node, body)?;
        if matches!(standing, Some(Standing::Member(_))) {
            let mut all = lock(&self.all);
            if let Some(network) = all.iter_mut().find(|n| n.id == id) {
                network.remove(&node, now())?;
                info!(%node, network = network.name(), "a member has left");
            }
        }
        msg::write(send, msg::DONE, &[]).await?;
        send.finish()?;
        // The next step ends the connection.
        let _ = timeout(GOODBYE, send.delivered()).await;
        self.refresh();
        Ok(())
    }

    /// A member is there. This lasts as long as it stays connected and a member.
    async fn on_hello(
        &self,
        visitor: &Visitor,
        body: &[u8],
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> io::Result<()> {
        let node = visitor.connection.peer();
        let member = match self.standing(&node, body)? {
            (id, Some(Standing::Member(member) | Standing::Unknown(member))) => (id, member),
            (id, _) => return self.explain(id, send).await,
        };
        self.welcome(visitor);
        let (id, member) = member;
        // The same connection may come with another stream before this one ends.
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        let place = Place { control: self, network: id, node, number };
        let connection = visitor.connection.clone();
        let online = Online { number, connection, addresses: Vec::new() };
        lock(&self.online).insert((id, node), online);
        let heard = Mutex::new(Heard { member, has: None });
        let news = watch::Sender::new(());
        let result = tokio::select! {
            result = self.inform(id, &heard, &news, send) => result,
            result = self.listen(id, &node, &heard, &news, recv) => return result,
        };
        drop(place);
        result?;
        self.explain(id, send).await
    }

    /// Tells somebody that it is no member.
    async fn explain(&self, id: NetworkId, send: &mut SendStream) -> io::Result<()> {
        let list = {
            let all = lock(&self.all);
            all.iter().find(|n| n.id == id).map(|n| n.signed_revocations.clone())
        };
        // Its other programs may only believe the signature.
        if let Some(list) = list.filter(|l| !l.is_empty()) {
            msg::write(send, msg::REVOCATIONS, &list).await?;
        }
        msg::write(send, msg::REJECTED, &Rejection::NotMember.encode()).await
    }

    /// Tells a member what it does not know, until it is none any more.
    async fn inform(
        &self,
        id: NetworkId,
        heard: &Mutex<Heard>,
        news: &watch::Sender<()>,
        send: &mut SendStream,
    ) -> io::Result<()> {
        let (mut changes, mut news) = (self.changed.subscribe(), news.subscribe());
        let mut told = Told::default();
        loop {
            changes.borrow_and_update();
            news.borrow_and_update();
            let Some(all) = self.news(id, &mut lock(heard), &mut told) else { return Ok(()) };
            for (kind, body) in all {
                msg::write(send, kind, &body).await?;
            }
            tokio::select! {
                _ = changes.changed() => {}
                _ = news.changed() => {}
            }
        }
    }

    /// Everything that is new for a member. Nothing if it is none.
    fn news(
        &self,
        id: NetworkId,
        heard: &mut Heard,
        told: &mut Told,
    ) -> Option<Vec<(u8, Vec<u8>)>> {
        let own = self.addresses();
        let mut all = lock(&self.all);
        let network = all.iter_mut().find(|n| n.id == id)?;
        let have = network.sequences();
        let is_in = network.accepts(&heard.member);
        let signed = [&network.signed_roster[..], &network.signed_revocations];
        let mut out = told.lists.next(have, heard.has.filter(|_| is_in), signed);
        if !is_in {
            // It may know more than this program, see [`Standing::Unknown`].
            let is_newer = |has: [u64; 2]| has[0] > have[0];
            let is_removed = network.is_removed(&heard.member);
            return (!is_removed && heard.has.is_none_or(is_newer)).then_some(out);
        }
        match network.renew(&heard.member, now()) {
            Ok(None) => {}
            Ok(Some((papers, member))) => {
                heard.member = member;
                out.push((msg::PAPERS, msg::put_papers(&papers)));
            }
            Err(error) => warn!(%error, "cannot renew a certificate"),
        }
        let mut put_addresses = |node: NodeId, addresses: &[SocketAddr]| {
            if told.addresses.get(&node).map_or(&[][..], Vec::as_slice) != addresses {
                told.addresses.insert(node, addresses.to_vec());
                out.push((msg::ADDRESSES, msg::put_addresses(&node, addresses)));
            }
        };
        put_addresses(self.own, &own);
        for ((n, node), o) in &*lock(&self.online) {
            if *n == id && *node != heard.member.node && network.roster.get(node).is_some() {
                put_addresses(*node, &o.addresses);
            }
        }
        Some(out)
    }

    async fn listen(
        &self,
        id: NetworkId,
        node: &NodeId,
        heard: &Mutex<Heard>,
        news: &watch::Sender<()>,
        recv: &mut RecvStream,
    ) -> io::Result<()> {
        while let Some((kind, body)) = msg::read(recv, true).await? {
            let is_new = {
                let mut all = lock(&self.all);
                let network = all.iter_mut().find(|n| n.id == id);
                let network = network.ok_or_else(|| wrong("the network is gone"))?;
                match kind {
                    msg::HAVE => {
                        let has = msg::get_sequences(&body).map_err(io::Error::other)?;
                        network.on_known(node, has[0]);
                        lock(heard).has = Some(has);
                        news.send_replace(());
                        false
                    }
                    msg::ROSTER => network.on_roster(&body, now())?,
                    msg::REVOCATIONS => network.on_revocations(&body, now())?,
                    msg::ROUTES => {
                        let all = msg::get_routes(&body).map_err(io::Error::other)?;
                        let is_new = network.on_routes(*node, all, now())?;
                        for (subnet, _) in network.requests().filter(|(_, n)| is_new && n == node) {
                            info!(%node, %subnet, "a member offers a subnet that is not approved");
                        }
                        is_new
                    }
                    msg::ADDRESSES => {
                        let (of, new) = msg::get_addresses(&body).map_err(io::Error::other)?;
                        let mut online = lock(&self.online);
                        let known = online.get_mut(&(id, *node)).filter(|_| of == *node);
                        known.is_some_and(|o| {
                            std::mem::replace(&mut o.addresses, new.clone()) != new
                        })
                    }
                    // Of a later version.
                    _ => false,
                }
            };
            if is_new {
                self.refresh();
            }
        }
        Ok(())
    }

    // What users can do. Commands are one way to it.

    fn with<T>(&self, name: &str, f: impl FnOnce(&mut Network) -> io::Result<T>) -> io::Result<T> {
        let mut all = lock(&self.all);
        let network = all.iter_mut().find(|n| n.name() == name || n.id.to_string() == name);
        f(network.ok_or_else(|| wrong(format!("there is no network {name:?}")))?)
    }

    /// The same if something changes.
    fn change<T>(
        &self,
        name: &str,
        f: impl FnOnce(&mut Network) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = self.with(name, f);
        self.refresh();
        result
    }

    /// Looks at all networks.
    pub fn look<T>(&self, f: impl FnMut(&Network) -> T) -> Vec<T> {
        lock(&self.all).iter().map(f).collect()
    }

    pub fn node(&self) -> NodeId {
        self.own
    }

    /// The connection to a member.
    pub fn connection(&self, network: NetworkId, node: NodeId) -> Option<Connection> {
        lock(&self.online).get(&(network, node)).map(|o| o.connection.clone())
    }

    /// Whether relays can be used, by their ID.
    pub fn relay_states(&self) -> HashMap<NodeId, RelayState> {
        self.endpoint.relays().into_iter().map(|(addr, state)| (addr.node, state)).collect()
    }

    pub fn create(&self, name: &str, range: Option<&str>) -> io::Result<NetworkId> {
        let mut all = lock(&self.all);
        if all.iter().any(|n| n.name() == name) {
            return Err(wrong(format!("there is a network {name:?} already")));
        }
        let range = match range {
            Some(range) => range::parse(range).map_err(wrong)?,
            None => {
                let known = all.iter().map(|n| (n.roster.range.addr(), n.roster.range.prefix()));
                let used: Vec<_> = known.chain(local_networks()).collect();
                let mut found = None;
                for _ in 0..1000 {
                    found = found.or(range::choose(random()?, &used));
                }
                let text = "all of 10.0.0.0/8 is in use, choose a range with --range";
                found.ok_or_else(|| wrong(text))?
            }
        };
        let new = Network::create(&self.directory, self.own, name, range, now())?;
        let id = new.id;
        all.push(new);
        all.sort_by(|a, b| a.name().cmp(b.name()));
        drop(all);
        self.refresh();
        Ok(id)
    }

    /// Without its key, nobody can change the network any more.
    pub fn delete(&self, name: &str, is_forced: bool) -> io::Result<()> {
        let id = self.with(name, |n| match n.roster.members.len() {
            count if count > 0 && !is_forced => Err(wrong(format!(
                "{name} has {count} members. They stay connected until their certificates end, \
                 but nobody can change the network any more. Use --force if you want that"
            ))),
            _ => Ok(n.id),
        })?;
        let network = {
            let mut all = lock(&self.all);
            let i = all.iter().position(|n| n.id == id);
            all.remove(i.ok_or_else(|| wrong("the network is gone"))?)
        };
        let result = network.delete();
        self.refresh();
        result
    }

    /// Returns what the user should know.
    pub async fn add_relay(
        &self,
        name: &str,
        text: &str,
        token: Option<String>,
    ) -> io::Result<Vec<String>> {
        let addr: RelayAddr = text.parse().map_err(|e| {
            wrong(format!("{e}. A relay is <ID>@<host>:<port>, see \"plymesh-relay id\""))
        })?;
        let RelayAddr { node, hosts, .. } = addr.clone();
        let relay = NetworkRelay { node, hosts, token };
        let id = self.change(name, |n| n.add_relay(relay.clone(), now()).map(|()| n.id))?;
        let answer = timeout(ANSWER, self.endpoint.guests_allowed(&node)).await;
        let problem = match answer {
            Ok(Ok(())) => None,
            Ok(Err(reason)) => Some(Some(reason)),
            Err(_) => Some(None),
        };
        Ok(problem.map(|reason| blame(&relay, reason, &id)).into_iter().collect())
    }

    pub fn remove_relay(&self, name: &str, text: &str, is_forced: bool) -> io::Result<()> {
        self.change(name, |n| {
            let node = n.find_relay(text)?.node;
            let stranded = n.stranded_without(&node);
            if !stranded.is_empty() && !is_forced {
                let names = stranded[..stranded.len().min(20)].join(", ");
                let text = match n.roster.relays.len() {
                    1 => format!(
                        "this is the only relay. Without it, members find each other only in the \
                         same local network. Add another one first, or use --force. This is about \
                         {names}"
                    ),
                    _ => format!(
                        "these computers do not know another relay yet, because they have not \
                         been connected since it was added: {names}. They could not come back. \
                         Wait for them, or use --force"
                    ),
                };
                return Err(wrong(text));
            }
            n.remove_relay(&node, now())
        })
    }

    /// Returns a code with the new key, its ID, and what the user should know.
    pub async fn create_key(
        &self,
        name: &str,
        kind: KeyKind,
    ) -> io::Result<(String, String, Vec<String>)> {
        let (id, relays, network) = self.with(name, |n| {
            let (id, secret) = n.create_key(kind, now())?;
            Ok(((id, secret), n.roster.relays.clone(), n.id))
        })?;
        let (id, secret) = id;
        let result = self.make_code(secret, &relays, &network).await;
        if result.is_err() {
            self.with(name, |n| n.remove_key(&id))?;
        }
        result.map(|(code, notes)| (code, id, notes))
    }

    async fn make_code(
        &self,
        secret: Secret,
        relays: &[NetworkRelay],
        network: &NetworkId,
    ) -> io::Result<(String, Vec<String>)> {
        let made = self.endpoint.make_code(secret, relays.iter().map(address), ANSWER).await;
        let (code, unusable) = made.map_err(io::Error::other)?;
        let blame = |(addr, reason): Unusable| {
            let relay = relays.iter().find(|r| r.node == addr.node)?;
            Some(blame(relay, reason, network))
        };
        let mut notes: Vec<_> = unusable.into_iter().filter_map(blame).collect();
        if code.relays.is_empty() {
            if !relays.is_empty() {
                return Err(io::Error::other(notes.join("\n")));
            }
            if code.direct.is_empty() {
                return Err(wrong("a relay is necessary, see \"relay add\""));
            }
            notes.push(
                "there is no relay, so computers can only join from the same local network, or if \
                 this one has a public address. See \"relay add\""
                    .into(),
            );
        }
        Ok((code.encode().map_err(io::Error::other)?.to_string(), notes))
    }

    pub fn remove_key(&self, name: &str, id: &str) -> io::Result<()> {
        self.change(name, |n| n.remove_key(id))
    }

    pub fn approve(&self, name: &str, computer: &str, is_approved: bool) -> io::Result<()> {
        self.change(name, |n| n.approve(computer, is_approved))
    }

    pub fn rename(&self, name: &str, member: &str, new: &str) -> io::Result<()> {
        self.change(name, |n| n.rename(&n.find(member)?, new, now()))
    }

    /// Returns the keys with which the computer could come back.
    pub async fn remove_member(&self, name: &str, member: &str) -> io::Result<Vec<String>> {
        let (id, node, keys) = self.with(name, |n| {
            let node = n.find(member)?;
            Ok((n.id, node, n.remove(&node, now())?))
        })?;
        // It should hear about it before relays cut it off, too.
        self.changed.send_replace(());
        let end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < end && self.connection(id, node).is_some() {
            sleep(Duration::from_millis(10)).await;
        }
        self.refresh();
        Ok(keys)
    }

    pub fn agree(&self, name: &str, member: &str, subnet: &str, is_agreed: bool) -> io::Result<()> {
        let subnet: Subnet = range::parse_subnet(subnet).map_err(wrong)?;
        self.change(name, |n| n.agree(&n.find(member)?, subnet, is_agreed, now()))
    }
}

/// A member is online as long as this exists.
struct Place<'a> {
    control: &'a Control,
    network: NetworkId,
    node: NodeId,
    number: u64,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut online = lock(&self.control.online);
        // It may have come back already.
        if online.get(&(self.network, self.node)).is_some_and(|o| o.number == self.number) {
            online.remove(&(self.network, self.node));
        }
    }
}

fn address(relay: &NetworkRelay) -> RelayAddr {
    let mut addr = RelayAddr::new(relay.node, "");
    addr.hosts.clone_from(&relay.hosts);
    addr
}

/// Why computers cannot join through a relay, and what to do about it.
fn blame(relay: &NetworkRelay, reason: Option<Refusal>, network: &NetworkId) -> String {
    let name = relay.hosts.join(",");
    match reason {
        None => format!(
            "relay {name} does not answer. Check whether it runs, and whether a firewall blocks \
             its port for UDP and TCP"
        ),
        Some(Refusal::NotAllowed) if relay.token.is_none() => format!(
            "relay {name} does not accept this network yet. Its configuration needs\n\n\
             [[group]]\nissuer = \"{network}\"\n"
        ),
        Some(Refusal::NotAllowed) => format!(
            "relay {name} does not accept the token, or does not let nodes with it have guests. \
             See docs/app/relay.md"
        ),
        Some(reason) => format!("relay {name}: {reason}"),
    }
}

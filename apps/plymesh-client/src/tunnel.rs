//! Carries IP packets between the virtual interfaces of this computer and other members.

use std::collections::{HashMap, HashSet};
use std::hash::RandomState;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use plymesh::proto::membership::{NetworkId, Subnet};
use plymesh::{Endpoint, NodeId};
use plymesh_local::Code;
use plymesh_netstack::dns::{self, Name};
use plymesh_netstack::{
    Filter, Packer, Packet, Segment, Unpacker, Unreachable, limit_segments, unreachable,
};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, timeout};
use tracing::{info, warn};

use crate::acceleration::{self, Connections, Ends, Sorted};
use crate::config::{Acceleration, Filters};
use crate::interface::{About, Interface, Interfaces, Reader, Writer, is_taken};
use crate::peers::{Incoming, Link, Peers};
use crate::{lock, names, wire};

/// How long packets wait for a connection.
const PATIENCE: Duration = Duration::from_secs(3);
/// How much of them, for each node. The newest are dropped.
const MAX_WAITING: usize = 64 * 1024;
/// A node that cannot be reached is not tried again for this long because of packets.
const AWAY: Duration = Duration::from_secs(5);
/// Between attempts to create an interface.
const RETRY: Duration = Duration::from_secs(30);

/// A network that this computer is in, as far as it matters here.
#[derive(Clone, PartialEq, Eq)]
pub struct Plan {
    pub id: NetworkId,
    pub name: String,
    pub range: Subnet,
    pub own: Vec<IpAddr>,
    pub others: Vec<(NodeId, Vec<IpAddr>)>,
    /// The names of all members, with this computer.
    pub names: Vec<(String, Vec<IpAddr>)>,
}

impl Plan {
    /// Nothing if this computer has no usable addresses.
    fn about(&self) -> Option<About> {
        let ipv4 =
            self.own.iter().find_map(|a| if let IpAddr::V4(a) = a { Some(*a) } else { None });
        let ipv6 =
            self.own.iter().find_map(|a| if let IpAddr::V6(a) = a { Some(*a) } else { None });
        let network = self.name.clone();
        Some(About {
            network,
            ipv4: (ipv4?, self.range.prefix()),
            ipv6: (ipv6?, IPV6_PREFIX),
            server: match self.range.addr() {
                IpAddr::V4(a) => first(a),
                IpAddr::V6(_) => return None,
            },
        })
    }

    /// Which addresses belong to the network.
    fn ranges(&self) -> Vec<(IpAddr, u8)> {
        let Some(about) = self.about() else { return Vec::new() };
        let ipv6 = u128::from(about.ipv6.0) >> 64 << 64;
        vec![(self.range.addr(), self.range.prefix()), (Ipv6Addr::from(ipv6).into(), IPV6_PREFIX)]
    }

    /// The first address, which no member has. Messages about packets come from there, and it
    /// knows names.
    fn gateway(&self, like: IpAddr) -> Option<IpAddr> {
        let gateway = |(ip, _): (IpAddr, u8)| match ip {
            IpAddr::V4(a) => IpAddr::V4(first(a)),
            IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) + 1)),
        };
        self.ranges().into_iter().map(gateway).find(|ip| ip.is_ipv4() == like.is_ipv4())
    }
}

const IPV6_PREFIX: u8 = 64;

/// The first address of a range that a computer could have.
fn first(range: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(range) + 1)
}

/// A network whose interface works.
struct Active {
    plan: Plan,
    by_address: HashMap<IpAddr, NodeId>,
    interface: Arc<Interface>,
    /// If others cannot connect to everything.
    filter: Option<Arc<Filter>>,
}

impl Active {
    fn new(plan: Plan, interface: Arc<Interface>, filter: Option<Arc<Filter>>) -> Self {
        let each = plan.others.iter().flat_map(|(node, all)| all.iter().map(|ip| (*ip, *node)));
        Self { by_address: each.collect(), plan, interface, filter }
    }
}

impl Active {
    /// Who has this name, such as `nas.home.internal`.
    fn find(&self, name: &str) -> Name {
        let zone = names::zone(&self.plan.name);
        let Some(start) = name.strip_suffix(&zone) else { return Name::Foreign };
        if start.is_empty() {
            return Name::Is(Vec::new());
        }
        let Some(member) = start.strip_suffix('.') else { return Name::Foreign };
        let found = self.plan.names.iter().find(|(n, _)| n == member);
        found.map_or(Name::Unknown, |(_, all)| Name::Is(all.clone()))
    }
}

/// Where arriving packets go.
#[derive(Default)]
pub struct Switch {
    active: RwLock<Arc<Vec<Active>>>,
    states: Mutex<HashMap<NetworkId, State>>,
    /// Packets that a node must not send.
    dropped: AtomicU64,
    connections: Arc<Connections>,
    /// Of networks that may not exist.
    filters: Filters,
    acceleration: Acceleration,
}

impl Switch {
    pub fn new(filters: Filters, acceleration: Acceleration) -> Self {
        Self { filters, acceleration, ..Self::default() }
    }

    /// The names of networks that have settings.
    pub fn configured(&self) -> Vec<String> {
        let mut all: Vec<_> = self.filters.keys().cloned().collect();
        all.sort();
        all
    }

    fn active(&self) -> Arc<Vec<Active>> {
        self.active.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Passes on the packets in datagrams of another node.
    pub async fn deliver(&self, link: &Link, unpacker: &mut Unpacker, datagrams: &[Vec<u8>]) {
        let active = self.active();
        if active.is_empty() {
            return;
        }
        let node = link.connection.peer();
        let networks = link.networks();
        let mut out: Vec<_> = active.iter().map(|a| a.interface.writer()).collect();
        let (mut dropped, mut refused) = (0, Vec::new());
        let now = std::time::Instant::now();
        for d in datagrams {
            unpacker.push(d, |bytes| {
                let place = Packet::parse(bytes).ok().and_then(|p| {
                    let is_right = |a: &Active| {
                        networks.contains(&a.plan.id)
                            && a.by_address.get(&p.source()) == Some(&node)
                            && a.plan.own.contains(&p.destination())
                    };
                    Some((active.iter().position(is_right)?, p))
                });
                let Some((i, p)) = place else {
                    dropped += 1;
                    return;
                };
                let ends = Segment::of(&p);
                let ends = ends.map(|s| Ends { here: s.destination, there: s.source });
                if ends.is_some_and(|e| self.connections.contains(&e)) {
                    // For the system, this would be another connection with the same ports.
                    return;
                }
                match &active[i].filter {
                    Some(filter) if !filter.lets_in(&p, now) => {
                        // So that the other side does not have to wait.
                        refused.extend(unreachable(&p, Unreachable::Prohibited, p.destination()));
                    }
                    _ => out[i].push(bytes),
                }
            });
            for out in out.iter_mut().filter(|out| out.is_full()) {
                out.write().await;
            }
        }
        for mut out in out {
            out.write().await;
        }
        if !refused.is_empty() {
            link.send(refused.iter().map(|p| (0, &p[..])));
        }
        if dropped > 0 && self.dropped.fetch_add(dropped, Ordering::Relaxed) == 0 {
            // Once is enough, because it could be often.
            info!(%node, "dropping packets that do not belong to the node or are not for this one");
        }
    }

    /// Connects a program of another member to one on this computer.
    pub async fn accept(self: Arc<Self>, mut stream: Incoming) {
        let node = stream.link.connection.peer();
        let result = async {
            let id = stream.header.name.parse().map_err(|_| Code::Denied)?;
            let request = acceleration::read_request(&mut stream.recv).await;
            let ends = request.map_err(|_| Code::Denied)?;
            timeout(PATIENCE, stream.link.belongs_to(&id)).await.map_err(|_| Code::Denied)?;
            let active = self.active();
            let a = active.iter().find(|a| a.plan.id == id).ok_or(Code::Unavailable)?;
            let is_right = a.by_address.get(&ends.there.ip()) == Some(&node)
                && a.plan.own.contains(&ends.here.ip());
            if !is_right {
                return Err(Code::Denied);
            }
            let filter = a.filter.as_ref();
            let is_open = filter.is_none_or(|f| f.accepts_tcp(ends.here.port()));
            Ok(is_open.then(|| (id, ends, a.interface.clone())))
        };
        match result.await {
            Ok(Some((id, ends, interface))) => {
                self.connections.accept(id, ends, &interface, stream);
            }
            Ok(None) => acceleration::prohibit(stream.send).await,
            Err(code) => {
                let _ = wire::write_answer(&mut stream.send, Err(code)).await;
                let _ = stream.send.finish();
            }
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// The ports that others can connect to, if these are not all.
    pub fn open(&self, network: &NetworkId) -> Option<Vec<String>> {
        let active = self.active();
        let filter = active.iter().find(|a| a.plan.id == *network)?.filter.as_ref()?;
        Some(filter.open().iter().map(ToString::to_string).collect())
    }

    /// What has become of the interface of a network, if there should be one.
    pub fn state(&self, network: &NetworkId) -> Option<State> {
        lock(&self.states).get(network).cloned()
    }
}

/// What has become of the interface of a network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Works {
        /// What the system calls it.
        name: String,
        /// Why the system does not know the names of members.
        names_error: Option<String>,
    },
    Fails(String),
}

/// An interface, whose packets are read as long as this is there.
struct Running {
    about: About,
    interface: Arc<Interface>,
    reader: Option<AbortHandle>,
}

impl Running {
    fn state(&self) -> State {
        let names_error = self.interface.names_error().map(str::to_owned);
        State::Works { name: self.interface.name.clone(), names_error }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.reader.iter().for_each(AbortHandle::abort);
    }
}

/// Packets for a node without a connection.
#[derive(Default)]
struct Waiting {
    packets: Vec<Vec<u8>>,
    bytes: usize,
}

pub struct Tunnel {
    interfaces: Interfaces,
    endpoint: Endpoint,
    peers: Arc<Peers>,
    switch: Arc<Switch>,
    waiting: Mutex<HashMap<(NetworkId, NodeId), Waiting>>,
    away: Mutex<HashMap<NodeId, Instant>>,
    hasher: RandomState,
}

impl Tunnel {
    pub fn new(
        interfaces: Interfaces,
        endpoint: Endpoint,
        peers: Arc<Peers>,
        switch: Arc<Switch>,
    ) -> Self {
        Self {
            interfaces,
            endpoint,
            peers,
            switch,
            waiting: Mutex::default(),
            away: Mutex::default(),
            hasher: RandomState::new(),
        }
    }

    /// Creates and removes interfaces so that they fit to the networks.
    pub async fn run(self: Arc<Self>, mut plans: watch::Receiver<Vec<Plan>>) {
        if self.interfaces.is_none() {
            return;
        }
        let mut running: HashMap<NetworkId, Running> = HashMap::new();
        let mut unknown: HashSet<_> = self.switch.filters.keys().collect();
        loop {
            let wanted = plans.borrow_and_update().clone();
            for name in unknown.extract_if(|name| !wanted.iter().any(|p| p.name == **name)) {
                // It may only be a wrong name, and then something is not protected.
                warn!(network = name, "there are settings for a network that does not exist");
            }
            // The ones that are gone or have changed first, because of their addresses.
            running.retain(|id, r| {
                let plan = wanted.iter().find(|p| p.id == *id);
                plan.and_then(Plan::about).as_ref() == Some(&r.about)
            });
            lock(&self.switch.states).retain(|id, _| wanted.iter().any(|p| p.id == *id));
            self.publish(&wanted, &running);
            let mut all_work = true;
            for plan in &wanted {
                if running.contains_key(&plan.id) {
                    continue;
                }
                let (state, new) = match self.create(plan).await {
                    Ok(r) => (r.state(), Some(r)),
                    Err(e) => (State::Fails(e.to_string()), None),
                };
                let old = lock(&self.switch.states).insert(plan.id, state.clone());
                if let State::Fails(error) = &state
                    && old.as_ref() != Some(&state)
                {
                    warn!(network = plan.name, error, "there is no virtual interface");
                }
                if let State::Works { names_error: Some(error), .. } = &state {
                    warn!(network = plan.name, error, "the system does not know the names");
                }
                all_work &= new.is_some();
                running.extend(new.map(|r| (plan.id, r)));
                self.publish(&wanted, &running);
                // Not before it is known where packets go.
                if let Some(r) = running.get_mut(&plan.id) {
                    let task = self.clone().read(plan.id, r.interface.clone());
                    r.reader = Some(tokio::spawn(task).abort_handle());
                }
            }
            tokio::select! {
                changed = plans.changed() => if changed.is_err() { return },
                () = sleep(RETRY), if !all_work => {}
            }
        }
    }

    fn publish(&self, plans: &[Plan], running: &HashMap<NetworkId, Running>) {
        let active = plans.iter().filter_map(|p| {
            let r = running.get(&p.id)?;
            let filter = self.switch.filters.get(&p.name).cloned().flatten();
            Some(Active::new(p.clone(), r.interface.clone(), filter))
        });
        let active: Vec<_> = active.collect();
        // Connections must not go through what they carry.
        self.endpoint.exclude_networks(active.iter().flat_map(|a| a.plan.ranges()).collect());
        let active = Arc::new(active);
        *self.switch.active.write().unwrap_or_else(PoisonError::into_inner) = active.clone();
        self.switch.connections.retain(|id, node, ends| {
            let is_right = |a: &Active| {
                a.plan.id == *id
                    && a.plan.own.contains(&ends.here.ip())
                    && a.by_address.get(&ends.there.ip()) == Some(node)
            };
            active.iter().any(is_right)
        });
    }

    async fn create(&self, plan: &Plan) -> io::Result<Running> {
        let about = plan.about().ok_or_else(|| io::Error::other("this computer has no address"))?;
        let gateway = plan.gateway(about.ipv4.0.into());
        if matches!(self.interfaces, Interfaces::System) && gateway.is_some_and(is_taken) {
            let (range, prefix) = (plan.range.addr(), plan.range.prefix());
            let text = format!("something else on this computer uses {range}/{prefix} already");
            return Err(io::Error::new(io::ErrorKind::AddrInUse, text));
        }
        let (interfaces, a) = (self.interfaces.clone(), about.clone());
        let created = tokio::task::spawn_blocking(move || interfaces.create(&a));
        let interface = Arc::new(created.await.map_err(io::Error::other)??);
        info!(network = plan.name, interface = interface.name, address = %about.ipv4.0, "connected");
        Ok(Running { about, interface, reader: None })
    }

    /// Sends what this computer has for others.
    async fn read(self: Arc<Self>, id: NetworkId, interface: Arc<Interface>) {
        let mut reader = Reader::new(&interface);
        loop {
            let packets = match reader.read(&interface).await {
                Ok(p) => p,
                Err(error) => {
                    warn!(interface = interface.name, %error, "cannot read packets");
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let active = self.switch.active();
            // It may be gone.
            let Some(a) = active.iter().find(|a| a.plan.id == id) else { continue };
            let now = std::time::Instant::now();
            let (mut batches, mut answers) = (Vec::<Batch>::new(), interface.writer());
            let mut sorted = Sorted::default();
            for bytes in packets {
                let Ok(p) = Packet::parse(bytes) else { continue };
                // The system also sends packets that look for others on a local network.
                if !a.plan.own.contains(&p.source()) || p.destination().is_multicast() {
                    continue;
                }
                if a.plan.own.contains(&p.destination()) {
                    // macOS leaves these to the interface.
                    answers.push(p.bytes());
                    continue;
                }
                let Some(node) = a.by_address.get(&p.destination()) else {
                    if a.plan.gateway(p.source()) == Some(p.destination())
                        && let Some(answer) = dns::answer(&p, |name| a.find(name))
                    {
                        answers.push(&answer);
                        continue;
                    }
                    self.refuse(&a.plan, &p, &mut answers);
                    continue;
                };
                if let Some(filter) = &a.filter {
                    filter.sent(&p, now);
                }
                let segment = Segment::of(&p);
                if let Some(s) = &segment
                    && self.switch.connections.sort(s, p.bytes(), &mut sorted)
                {
                    continue;
                }
                let i = batches.iter().position(|b| b.node == *node).unwrap_or_else(|| {
                    let link = self.peers.link(node).filter(|l| l.networks().contains(&id));
                    batches.push(Batch { node: *node, link, out: Vec::new() });
                    batches.len() - 1
                });
                let Batch { link, out, .. } = &mut batches[i];
                if link.as_ref().is_some_and(|l| self.accelerate(a, l, &p)) {
                    continue;
                }
                limit_segments(bytes, Packer::MAX_WHOLE);
                let Ok(p) = Packet::parse(bytes) else { continue };
                match link {
                    Some(link) => {
                        let flow = p.flow(&self.hasher);
                        lock(&link.packer).push(flow, p.bytes(), |f, d| out.push((f, d)));
                    }
                    None if self.is_away(node) => self.refuse(&a.plan, &p, &mut answers),
                    None => self.hold(&active, id, *node, p.bytes()),
                }
            }
            batches.into_iter().for_each(Batch::send);
            sorted.send();
            answers.write().await;
        }
    }

    /// Makes a stream out of a connection if it begins with this packet and the user wants it.
    fn accelerate(&self, a: &Active, link: &Link, packet: &Packet<'_>) -> bool {
        let Some(s) = Segment::of(packet).filter(Segment::is_start) else { return false };
        self.switch.acceleration.includes(s.destination.port())
            && self.switch.connections.start(a.plan.id, &a.interface, link, &s, packet)
    }

    /// Tells a program on this computer that nobody gets its packet.
    fn refuse(&self, plan: &Plan, packet: &Packet<'_>, answers: &mut Writer<'_>) {
        let from = plan.gateway(packet.source());
        let answer = from.and_then(|from| unreachable(packet, Unreachable::Host, from));
        answer.iter().for_each(|a| answers.push(a));
    }

    fn is_away(&self, node: &NodeId) -> bool {
        lock(&self.away).get(node).is_some_and(|until| Instant::now() < *until)
    }

    /// Keeps a packet until there is a connection.
    fn hold(
        self: &Arc<Self>,
        active: &Arc<Vec<Active>>,
        id: NetworkId,
        node: NodeId,
        packet: &[u8],
    ) {
        let mut waiting = lock(&self.waiting);
        let is_first = !waiting.contains_key(&(id, node));
        let w = waiting.entry((id, node)).or_default();
        if w.bytes + packet.len() <= MAX_WAITING {
            w.bytes += packet.len();
            w.packets.push(packet.to_vec());
        }
        if is_first {
            tokio::spawn(self.clone().reach(active.clone(), id, node));
        }
    }

    async fn reach(self: Arc<Self>, active: Arc<Vec<Active>>, id: NetworkId, node: NodeId) {
        let connect = async {
            let link = self.peers.reach(&node, PATIENCE).await?;
            link.belongs_to(&id).await;
            Some(link)
        };
        let link = timeout(PATIENCE, connect).await.ok().flatten();
        let now = Instant::now();
        {
            let mut away = lock(&self.away);
            away.retain(|_, until| now < *until);
            if link.is_none() {
                away.insert(node, now + AWAY);
            }
        }
        let packets = lock(&self.waiting).remove(&(id, node)).unwrap_or_default().packets;
        let packets = packets.iter().filter_map(|p| Packet::parse(p).ok());
        match link {
            Some(link) => {
                let current = self.switch.active();
                let a = current.iter().find(|a| a.plan.id == id);
                let packets = packets.filter(|p| !a.is_some_and(|a| self.accelerate(a, &link, p)));
                link.send(packets.map(|p| (p.flow(&self.hasher), p.bytes())));
            }
            None => {
                let Some(a) = active.iter().find(|a| a.plan.id == id) else { return };
                let mut answers = a.interface.writer();
                packets.for_each(|p| self.refuse(&a.plan, &p, &mut answers));
                answers.write().await;
            }
        }
    }
}

/// Packets for one node that were read together.
struct Batch {
    node: NodeId,
    link: Option<Link>,
    out: Vec<(u64, Vec<u8>)>,
}

impl Batch {
    fn send(mut self) {
        if let Some(link) = &self.link {
            lock(&link.packer).flush(|f, d| self.out.push((f, d)));
            link.touch();
            // If the connection has just ended, they are lost.
            let _ = link.connection.send_datagrams(self.out);
        }
    }
}

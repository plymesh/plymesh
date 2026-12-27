//! Carries IP packets between the virtual interfaces of this computer and other members.

use std::collections::{HashMap, HashSet};
use std::hash::RandomState;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use plymesh::{Endpoint, NodeId};
use plymesh_client_commands::{Code as Reason, Message};
use plymesh_local::Code;
use plymesh_netstack::dns::{self, Name};
use plymesh_netstack::{
    Filter, Packer, Packet, Segment, Unpacker, Unreachable, limit_segments, refusal, unreachable,
};
use plymesh_network::{NetworkId, Subnet};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tracing::{info, warn};

use crate::acceleration::{self, Connections, Ends, Sorted};
use crate::config::{Acceleration, Filters};
use crate::interface::{About, Interface, Interfaces, Reader, Writer, is_taken};
use crate::peers::{Incoming, Link, Peers};
use crate::subnets::{Gateway, Way};
use crate::{lock, names, routes, wire};

/// How long packets wait for a connection.
const PATIENCE: Duration = Duration::from_secs(3);
/// How much of them, for each node. The newest are dropped.
const MAX_WAITING: usize = 64 * 1024;
/// A node that cannot be reached is not tried again for this long because of packets.
const AWAY: Duration = Duration::from_secs(5);
/// Between attempts to create an interface.
const RETRY: Duration = Duration::from_secs(30);
/// Between looking for networks that this computer is in.
const LOOK: Duration = Duration::from_secs(5);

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
    /// Subnets of others that this computer uses, and who leads there.
    pub used: Vec<(Subnet, NodeId)>,
    /// Those of this computer that others may use.
    pub offered: Vec<Subnet>,
    /// Nobody can connect to this computer, whatever the configuration says.
    pub denies_incoming: bool,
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
    /// Without one, this computer can still pass on something to its subnets.
    interface: Option<Arc<Interface>>,
    /// If others cannot connect to everything.
    filter: Option<Arc<Filter>>,
    /// Subnets that the system sends packets for to the interface, the smallest first.
    routes: Vec<(Subnet, NodeId)>,
    ranges: Vec<Subnet>,
}

impl Active {
    fn new(
        plan: Plan,
        interface: Option<Arc<Interface>>,
        filter: Option<Arc<Filter>>,
        mut routes: Vec<(Subnet, NodeId)>,
    ) -> Self {
        let each = plan.others.iter().flat_map(|(node, all)| all.iter().map(|ip| (*ip, *node)));
        routes.sort_by_key(|(subnet, _)| std::cmp::Reverse(subnet.prefix()));
        let ranges = plan.ranges().into_iter().filter_map(|(ip, n)| Subnet::new(ip, n).ok());
        let ranges = ranges.collect();
        Self { by_address: each.collect(), plan, interface, filter, routes, ranges }
    }

    /// Whether the address belongs to the network itself.
    fn is_in_range(&self, ip: IpAddr) -> bool {
        self.ranges.iter().any(|range| range.contains(ip))
    }

    /// Who gets packets for this address, and whether it is its own.
    fn leads_to(&self, ip: IpAddr) -> Option<(NodeId, bool)> {
        if let Some(node) = self.by_address.get(&ip) {
            return Some((*node, true));
        }
        if self.routes.is_empty() || self.is_in_range(ip) {
            return None;
        }
        self.routes.iter().find(|(subnet, _)| subnet.contains(ip)).map(|(_, node)| (*node, false))
    }

    /// The subnet of this computer that others may use for this address.
    fn offers(&self, ip: IpAddr) -> Option<Subnet> {
        self.plan.offered.iter().find(|s| s.contains(ip)).copied()
    }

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
    gateway: Arc<Gateway>,
    routes: Mutex<HashMap<(NetworkId, Subnet), RouteState>>,
    /// The addresses of this computer, as long as others may use subnets.
    own: RwLock<Arc<Vec<IpAddr>>>,
    /// Of networks that may not exist.
    filters: Filters,
    /// For networks in which nobody can connect to this computer.
    closed: Mutex<HashMap<NetworkId, Arc<Filter>>>,
    acceleration: Acceleration,
    pub has_interfaces: bool,
}

impl Switch {
    pub fn new(filters: Filters, acceleration: Acceleration, has_interfaces: bool) -> Self {
        Self { filters, acceleration, has_interfaces, ..Self::default() }
    }

    /// The names of networks that have settings.
    pub fn configured(&self) -> Vec<String> {
        let mut all: Vec<_> = self.filters.keys().cloned().collect();
        all.sort();
        all
    }

    /// How something of another member may go on to a subnet of this computer.
    fn way(&self, active: &[Active], a: &Active, node: NodeId, to: IpAddr) -> Option<Way> {
        let subnet = a.offers(to)?;
        // Nobody gets into another network through this computer.
        let is_other = !active.iter().any(|a| a.is_in_range(to));
        is_other.then_some(Way { network: a.plan.id, node, subnet })
    }

    /// Whether this is an address of this computer outside of the networks. What others may
    /// connect to on this computer does not depend on the address.
    fn is_own(&self, ip: IpAddr) -> bool {
        self.own.read().unwrap_or_else(PoisonError::into_inner).contains(&ip)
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
        let mut out: Vec<_> =
            active.iter().map(|a| a.interface.as_ref().map(|i| i.writer())).collect();
        let (mut dropped, mut refused) = (0, Vec::new());
        let now = std::time::Instant::now();
        for d in datagrams {
            unpacker.push(d, |bytes| {
                let place = Packet::parse(bytes).ok().and_then(|p| {
                    let comes_from_there = |a: &Active| {
                        networks.contains(&a.plan.id)
                            && a.leads_to(p.source()).is_some_and(|(n, _)| n == node)
                    };
                    let is_right =
                        |a: &Active| a.plan.own.contains(&p.destination()) && comes_from_there(a);
                    if let Some(i) = active.iter().position(is_right) {
                        return Some((i, p, None));
                    }
                    let mut all = active.iter().enumerate();
                    all.find_map(|(i, a)| {
                        let is_member = networks.contains(&a.plan.id)
                            && a.by_address.get(&p.source()) == Some(&node);
                        let way = self.way(&active, a, node, p.destination());
                        Some((i, p, Some(way.filter(|_| is_member)?)))
                    })
                });
                let Some((i, p, way)) = place else {
                    dropped += 1;
                    return;
                };
                if let Some(way) = way {
                    let filter = active[i].filter.as_ref().filter(|_| self.is_own(p.destination()));
                    if filter.is_some_and(|f| !f.lets_in(&p, now)) {
                        refused.extend(unreachable(&p, Unreachable::Prohibited, p.destination()));
                    } else if Segment::of(&p).is_some() {
                        // These arrive as streams, or belong to one that does not exist any more.
                        refused.extend(refusal(&p));
                    } else {
                        self.gateway.pass(way, link, &p);
                    }
                    return;
                }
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
                    _ => {
                        if let Some(out) = &mut out[i] {
                            out.push(bytes);
                        }
                    }
                }
            });
            for out in out.iter_mut().flatten().filter(|out| out.is_full()) {
                out.write().await;
            }
        }
        for mut out in out.into_iter().flatten() {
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
            if a.by_address.get(&ends.there.ip()) != Some(&node) {
                return Err(Code::Denied);
            }
            let to = ends.here.ip();
            let is_member = a.plan.own.contains(&to);
            let way = if is_member { None } else { self.way(&active, a, node, to) };
            if !is_member && way.is_none() {
                return Err(Code::Denied);
            }
            let filter = a.filter.as_ref().filter(|_| is_member || self.is_own(to));
            let is_open = filter.is_none_or(|f| f.accepts_tcp(ends.here.port()));
            let place = match (way, &a.interface) {
                (Some(way), _) => Place::Subnet(way),
                (None, Some(interface)) => Place::Here(id, interface.clone()),
                (None, None) => return Err(Code::Unavailable),
            };
            Ok(is_open.then_some((ends, place)))
        };
        match result.await {
            Ok(Some((ends, Place::Subnet(way)))) => self.gateway.connect(way, ends, stream),
            Ok(Some((ends, Place::Here(id, interface)))) => {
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

    /// What has become of a subnet that this computer uses.
    pub fn route(&self, network: &NetworkId, subnet: &Subnet) -> Option<RouteState> {
        lock(&self.routes).get(&(*network, *subnet)).cloned()
    }

    /// What has become of the interface of a network, if there should be one.
    pub fn state(&self, network: &NetworkId) -> Option<State> {
        lock(&self.states).get(network).cloned()
    }
}

/// Where a connection of another member goes.
enum Place {
    Here(NetworkId, Arc<Interface>),
    Subnet(Way),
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
    Fails(Message),
}

/// What has become of a subnet that this computer uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteState {
    Works,
    /// This computer is in this network itself at the moment, or in one with the same addresses.
    Here,
    Fails(Message),
}

/// An interface, whose packets are read as long as this is there.
struct Running {
    about: About,
    interface: Arc<Interface>,
    reader: Option<AbortHandle>,
    routes: HashMap<Subnet, RouteState>,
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
    /// Addresses that interfaces of this program had. The system may still know them for a moment.
    had: Mutex<HashSet<IpAddr>>,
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
            had: Mutex::default(),
            away: Mutex::default(),
            hasher: RandomState::new(),
        }
    }

    /// Creates and removes interfaces so that they fit to the networks.
    pub async fn run(self: Arc<Self>, mut plans: watch::Receiver<Vec<Plan>>) {
        let mut running: HashMap<NetworkId, Running> = HashMap::new();
        let mut next_try = Instant::now();
        loop {
            let wanted = plans.borrow_and_update().clone();
            // The ones that are gone or have changed first, because of their addresses.
            running.retain(|id, r| {
                let plan = wanted.iter().find(|p| p.id == *id);
                plan.and_then(Plan::about).as_ref() == Some(&r.about)
            });
            lock(&self.switch.states).retain(|id, _| wanted.iter().any(|p| p.id == *id));
            let has_subnets = wanted.iter().any(|p| !p.used.is_empty() || !p.offered.is_empty());
            let is_system = matches!(self.interfaces, Interfaces::System);
            let has_to_look = has_subnets || (is_system && !running.is_empty());
            // Before anybody can use them, because of the filters.
            let local = if has_to_look { self.look(&wanted).await } else { Vec::new() };
            let is_moved = |r: &Running, p: &Plan| {
                let is_taken = is_system && local.iter().any(|l| routes::takes_from(&p.range, *l));
                if is_taken {
                    warn!(
                        interface = r.interface.name,
                        "this computer has come to another network"
                    );
                }
                is_taken
            };
            let before = running.len();
            running.retain(|id, r| !wanted.iter().any(|p| p.id == *id && is_moved(r, p)));
            if running.len() < before {
                next_try = Instant::now();
            }
            self.publish(&wanted, &running);
            let has_interfaces = !self.interfaces.is_none();
            if has_interfaces && Instant::now() >= next_try {
                self.create_missing(&wanted, &mut running).await;
                next_try = Instant::now() + RETRY;
            }
            self.update_routes(&wanted, &mut running, &local).await;
            let is_missing = |p: &Plan| has_interfaces && !running.contains_key(&p.id);
            let all_work = !wanted.iter().any(is_missing);
            tokio::select! {
                changed = plans.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    next_try = Instant::now();
                }
                () = sleep_until(next_try), if !all_work => {}
                () = sleep(LOOK), if has_subnets || (is_system && !running.is_empty()) => {}
            }
        }
    }

    async fn create_missing(
        self: &Arc<Self>,
        wanted: &[Plan],
        running: &mut HashMap<NetworkId, Running>,
    ) {
        for plan in wanted {
            if running.contains_key(&plan.id) {
                continue;
            }
            let (state, new) = match self.create(plan).await {
                Ok(r) => (r.state(), Some(r)),
                Err(e) => (State::Fails(Message::of(&e)), None),
            };
            let old = lock(&self.switch.states).insert(plan.id, state.clone());
            if let State::Fails(error) = &state
                && old.as_ref() != Some(&state)
            {
                warn!(network = plan.name, %error, "there is no virtual interface");
            }
            if let State::Works { names_error: Some(error), .. } = &state {
                warn!(network = plan.name, error, "the system does not know the names");
            }
            running.extend(new.map(|r| (plan.id, r)));
            self.publish(wanted, running);
            // Not before it is known where packets go.
            if let Some(r) = running.get_mut(&plan.id) {
                let task = self.clone().read(plan.id, r.interface.clone());
                r.reader = Some(tokio::spawn(task).abort_handle());
            }
        }
    }

    /// The addresses of this computer outside of the networks.
    async fn look(&self, wanted: &[Plan]) -> Vec<(IpAddr, u8)> {
        let mut local = tokio::task::spawn_blocking(routes::local).await.unwrap_or_default();
        let had = lock(&self.had).clone();
        local.retain(|(ip, _)| !had.contains(ip) && !wanted.iter().any(|p| p.own.contains(ip)));
        let own = Arc::new(local.iter().map(|(ip, _)| *ip).collect());
        *self.switch.own.write().unwrap_or_else(PoisonError::into_inner) = own;
        local
    }

    /// Tells the system which subnets of others are behind the interfaces. While this computer
    /// is in such a network itself, it does not need another way there.
    async fn update_routes(
        &self,
        wanted: &[Plan],
        running: &mut HashMap<NetworkId, Running>,
        local: &[(IpAddr, u8)],
    ) {
        let is_system = matches!(self.interfaces, Interfaces::System);
        let is_here = |s: &Subnet| is_system && local.iter().any(|(ip, n)| s.overlaps(*ip, *n));
        for plan in wanted {
            let Some(r) = running.get(&plan.id) else { continue };
            let (name, address) = (r.interface.name.clone(), r.about.ipv4.0);
            let change = |subnet: Subnet, is_new: bool| {
                let name = name.clone();
                tokio::task::spawn_blocking(move || match (is_system, is_new) {
                    (false, _) => Ok(()),
                    (true, true) => routes::add(&subnet, &name, address),
                    (true, false) => routes::remove(&subnet, &name),
                })
            };
            let used = |s: &Subnet| plan.used.iter().any(|(u, _)| u == s);
            let old: Vec<Subnet> = r.routes.keys().copied().collect();
            for subnet in old.into_iter().filter(|s| !used(s) || is_here(s)) {
                let Some(r) = running.get_mut(&plan.id) else { continue };
                if r.routes.remove(&subnet) == Some(RouteState::Works) {
                    self.publish(wanted, running);
                    if let Err(error) = change(subnet, false).await.unwrap_or(Ok(())) {
                        warn!(network = plan.name, %subnet, %error, "cannot remove a route");
                    }
                }
            }
            for (subnet, _) in &plan.used {
                let Some(r) = running.get_mut(&plan.id) else { continue };
                let old = r.routes.get(subnet).cloned();
                if old == Some(RouteState::Works) {
                    continue;
                }
                if is_here(subnet) {
                    r.routes.insert(*subnet, RouteState::Here);
                    continue;
                }
                // The packets come as soon as the system knows about it.
                r.routes.insert(*subnet, RouteState::Works);
                self.publish(wanted, running);
                let is_taken = is_system && routes::is_taken(subnet);
                let error = match is_taken {
                    true => {
                        let text = "something else on this computer uses it already";
                        Some(Message::new(Reason::SubnetTaken, &[], text))
                    }
                    false => match change(*subnet, true).await {
                        Ok(Ok(())) => None,
                        Ok(Err(e)) => Some(Message::of(&e)),
                        Err(e) => Some(Message::new(Reason::Other, &[], e.to_string())),
                    },
                };
                match error {
                    None => info!(network = plan.name, %subnet, "using a subnet"),
                    Some(error) => {
                        let state = RouteState::Fails(error.clone());
                        if old.as_ref() != Some(&state) {
                            warn!(network = plan.name, %subnet, %error, "cannot use a subnet");
                        }
                        running.get_mut(&plan.id).map(|r| r.routes.insert(*subnet, state));
                    }
                }
            }
        }
        self.publish(wanted, running);
    }

    fn publish(&self, plans: &[Plan], running: &HashMap<NetworkId, Running>) {
        let is_closed = |id: &NetworkId| plans.iter().any(|p| p.id == *id && p.denies_incoming);
        let mut closed = lock(&self.switch.closed);
        closed.retain(|id, _| is_closed(id));
        let active = plans.iter().filter_map(|p| {
            let r = running.get(&p.id);
            if r.is_none() && p.offered.is_empty() {
                return None;
            }
            let filter = match p.denies_incoming {
                // It has to know what this computer has sent before.
                true => {
                    let new = || Arc::new(Filter::new(Vec::new()));
                    Some(closed.entry(p.id).or_insert_with(new).clone())
                }
                false => self.switch.filters.get(&p.name).cloned().flatten(),
            };
            let works = |s: &Subnet| r.is_some_and(|r| r.routes.get(s) == Some(&RouteState::Works));
            let routes = p.used.iter().filter(|(s, _)| works(s)).copied().collect();
            Some(Active::new(p.clone(), r.map(|r| r.interface.clone()), filter, routes))
        });
        let active: Vec<_> = active.collect();
        let routes = running.iter().flat_map(|(id, r)| {
            let all = r.routes.iter();
            all.map(|(subnet, state)| ((*id, *subnet), state.clone()))
        });
        *lock(&self.switch.routes) = routes.collect();
        // Connections must not go through what they carry.
        let with_interface = active.iter().filter(|a| a.interface.is_some());
        let mut excluded: Vec<_> = with_interface.flat_map(|a| a.plan.ranges()).collect();
        if matches!(self.interfaces, Interfaces::System) {
            let routes = active.iter().flat_map(|a| &a.routes);
            excluded.extend(routes.map(|(subnet, _)| (subnet.addr(), subnet.prefix())));
        }
        self.endpoint.exclude_networks(excluded);
        let active = Arc::new(active);
        *self.switch.active.write().unwrap_or_else(PoisonError::into_inner) = active.clone();
        self.switch.connections.retain(|id, node, ends| {
            let is_right = |a: &Active| {
                a.plan.id == *id
                    && a.plan.own.contains(&ends.here.ip())
                    && a.leads_to(ends.there.ip()).is_some_and(|(n, _)| n == *node)
            };
            active.iter().any(is_right)
        });
        self.switch.gateway.retain(|way| {
            let is_right = |a: &Active| {
                a.plan.id == way.network
                    && a.plan.offered.contains(&way.subnet)
                    && a.plan.others.iter().any(|(node, _)| *node == way.node)
            };
            active.iter().any(is_right)
        });
    }

    async fn create(&self, plan: &Plan) -> io::Result<Running> {
        let about = plan.about().ok_or_else(|| io::Error::other("this computer has no address"))?;
        let gateway = plan.gateway(about.ipv4.0.into());
        if matches!(self.interfaces, Interfaces::System) {
            let range = &plan.range;
            let local = self.look(std::slice::from_ref(plan)).await;
            let message = match local.iter().find(|l| routes::takes_from(range, **l)) {
                Some((ip, n)) => {
                    let address = format!("{ip}/{n}");
                    let text =
                        format!("this computer is in a network with the same addresses, {address}");
                    Some(Message::new(Reason::SameAddresses, &[("address", &address)], text))
                }
                None if gateway.is_some_and(is_taken) => {
                    let text = format!("something else on this computer uses {range} already");
                    let args = [("range", &*range.to_string())];
                    Some(Message::new(Reason::AddressesTaken, &args, text))
                }
                None => None,
            };
            if let Some(message) = message {
                return Err(message.error(io::ErrorKind::AddrInUse));
            }
            lock(&self.had).insert(about.ipv4.0.into());
        }
        let (interfaces, a) = (self.interfaces.clone(), about.clone());
        let created = tokio::task::spawn_blocking(move || interfaces.create(&a));
        let interface = Arc::new(created.await.map_err(io::Error::other)??);
        info!(network = plan.name, interface = interface.name, address = %about.ipv4.0, "connected");
        Ok(Running { about, interface, reader: None, routes: HashMap::new() })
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
                let Some((node, is_member)) = a.leads_to(p.destination()) else {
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
                if !is_member && segment.as_ref().is_some_and(|s| !s.is_start()) {
                    // The connection has ended without telling the program.
                    refusal(&p).iter().for_each(|answer| answers.push(answer));
                    continue;
                }
                let i = batches.iter().position(|b| b.node == node).unwrap_or_else(|| {
                    let link = self.peers.link(&node).filter(|l| l.networks().contains(&id));
                    batches.push(Batch { node, link, out: Vec::new() });
                    batches.len() - 1
                });
                let Batch { link, out, .. } = &mut batches[i];
                if let Some(l) = link {
                    match self.accelerate(a, l, &p, is_member) {
                        Taken::Yes => continue,
                        Taken::No => {}
                        Taken::Never => {
                            self.refuse(&a.plan, &p, &mut answers);
                            continue;
                        }
                    }
                }
                limit_segments(bytes, Packer::MAX_WHOLE);
                let Ok(p) = Packet::parse(bytes) else { continue };
                match link {
                    Some(link) => {
                        let flow = p.flow(&self.hasher);
                        lock(&link.packer).push(flow, p.bytes(), |f, d| out.push((f, d)));
                    }
                    None if self.is_away(&node) => self.refuse(&a.plan, &p, &mut answers),
                    None => self.hold(&active, id, node, p.bytes()),
                }
            }
            batches.into_iter().for_each(Batch::send);
            sorted.send();
            answers.write().await;
        }
    }

    /// Makes a stream out of a connection if it begins with this packet and the user wants it.
    /// There is no other way into subnets.
    fn accelerate(&self, a: &Active, link: &Link, packet: &Packet<'_>, is_member: bool) -> Taken {
        let Some(s) = Segment::of(packet).filter(Segment::is_start) else { return Taken::No };
        let Some(interface) = &a.interface else { return Taken::No };
        let is_wanted = !is_member || self.switch.acceleration.includes(s.destination.port());
        let connections = &self.switch.connections;
        match is_wanted && connections.start(a.plan.id, interface, link, &s, packet, is_member) {
            true => Taken::Yes,
            false if is_member => Taken::No,
            false => Taken::Never,
        }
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
                let packets = packets.filter(|p| {
                    let Some(a) = a else { return true };
                    // The system repeats what cannot be sent now.
                    let is_member = a.leads_to(p.destination()).is_some_and(|(_, m)| m);
                    self.accelerate(a, &link, p, is_member) == Taken::No
                });
                link.send(packets.map(|p| (p.flow(&self.hasher), p.bytes())));
            }
            None => {
                let Some(a) = active.iter().find(|a| a.plan.id == id) else { return };
                let Some(interface) = &a.interface else { return };
                let mut answers = interface.writer();
                packets.for_each(|p| self.refuse(&a.plan, &p, &mut answers));
                answers.write().await;
            }
        }
    }
}

/// Whether a connection was made a stream.
#[derive(PartialEq, Eq)]
enum Taken {
    Yes,
    /// It has to go on as packets.
    No,
    /// It is not possible, and packets are no use.
    Never,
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

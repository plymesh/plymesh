//! The interface for applications.

use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use plymesh_proto::Time;
use plymesh_proto::control::Refusal;
use plymesh_proto::identity::{NodeId, SecretKey};
use tokio::time::timeout;

use crate::addr::{Access, NodeAddr, RelayAddr};
use crate::coding::Code;
use crate::driver::{Driver, Shared, bind, bind_default, listen};
use crate::engine::{
    ConnectError, ConnectionId, Engine, Filter, Options, PathInfo, RelayState, Route,
};
use crate::lookup::Lookup;
use crate::policy::{InvalidPolicy, Policy};
use crate::proxy::Proxy;
use crate::stream::{RecvStream, SendStream};
use crate::transport::{
    Codes, Connection as State, ConnectionError, MAX_DATAGRAM, ReadError, Settings, Stats, Traffic,
    WriteError,
};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Higher codes tell the peer about problems of the endpoint itself.
const MAX_CLOSE_CODE: u16 = 0xfeff;

/// Prepares an [`Endpoint`].
#[must_use]
pub struct Builder {
    key: Option<Arc<SecretKey>>,
    protocols: Vec<Vec<u8>>,
    relays: Vec<(RelayAddr, Vec<Access>)>,
    guests: bool,
    bind: Vec<SocketAddr>,
    tcp_local: Vec<SocketAddr>,
    listen_tcp: Vec<SocketAddr>,
    proxy: Option<Proxy>,
    relay_only: bool,
    single_interface: bool,
    lookup: Option<Arc<dyn Lookup>>,
    filter: Filter,
    settings: Settings,
    codes: Vec<Arc<dyn Code>>,
    policy: Policy,
}

impl Builder {
    /// The identity of this node. Without it, the node gets a new one every time.
    pub fn key(mut self, key: impl Into<Arc<SecretKey>>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Accepts connections for an application protocol, for example `b"my-app/1"`.
    /// Without this, the endpoint can only connect to others.
    pub fn protocol(mut self, protocol: impl Into<Vec<u8>>) -> Self {
        self.protocols.push(protocol.into());
        self
    }

    /// Stays connected to this relay, so that other nodes can reach this one.
    pub fn relay(mut self, relay: RelayAddr, access: Access) -> Self {
        match self.relays.iter_mut().find(|(r, _)| *r == relay) {
            Some((_, all)) => all.push(access),
            None => self.relays.push((relay, vec![access])),
        }
        self
    }

    /// Lets nodes connect through the relays that have no access to them themselves. All they
    /// need is the [address](Endpoint::addr) of this node, so use a [`filter`](Self::filter) or
    /// let them prove who they are. The relays have to allow this, see
    /// [`guests_allowed`](Endpoint::guests_allowed).
    ///
    /// What guests send and receive counts for this node.
    pub fn guests(mut self) -> Self {
        self.guests = true;
        self
    }

    /// Uses this local UDP address, at most one for IPv4 and one for IPv6. By default the
    /// endpoint uses any port of both.
    pub fn bind(mut self, addr: SocketAddr) -> Self {
        self.bind.push(addr);
        self
    }

    /// Starts TCP connections to relays from this local address, which other sockets can
    /// use at the same time. By default the system chooses.
    pub fn bind_tcp(mut self, addr: SocketAddr) -> Self {
        self.tcp_local.push(addr);
        self
    }

    /// Also accepts TCP connections from other nodes at this local address. This helps those
    /// whose network blocks UDP, if they can reach this node without a relay. Otherwise,
    /// only relays are used over TCP.
    pub fn listen_tcp(mut self, addr: SocketAddr) -> Self {
        self.listen_tcp.push(addr);
        self
    }

    /// Also tries to reach relays through this HTTP proxy, if neither UDP nor TCP works. By
    /// default there is none, see [`Proxy::from_env`].
    pub fn proxy(mut self, proxy: impl Into<Option<Proxy>>) -> Self {
        self.proxy = proxy.into();
        self
    }

    /// Never connects to other nodes directly. Otherwise, nodes tell each other their IP
    /// addresses once they are connected.
    pub fn relay_only(mut self) -> Self {
        self.relay_only = true;
        self
    }

    /// Uses only the network interface that the system chooses. Otherwise, if there are
    /// several physical ones with an address, the endpoint looks for paths over all of them.
    /// Then connections continue at once if one fails, but small amounts of data are sent
    /// over all of them all the time.
    ///
    /// The same applies if [`bind`](Self::bind) was called with the address of one
    /// interface, and as long as a VPN handles all traffic.
    pub fn single_interface(mut self) -> Self {
        self.single_interface = true;
        self
    }

    /// Finds the addresses of nodes when connecting by [`NodeId`] only.
    pub fn lookup(mut self, lookup: impl Lookup) -> Self {
        self.lookup = Some(Arc::new(lookup));
        self
    }

    /// Decides who may connect with which protocol. The node ID was verified. By default
    /// everyone may.
    ///
    /// The endpoint waits for the answer, so this must be quick, and it must not use the
    /// endpoint or its connections.
    pub fn filter(mut self, f: impl Fn(&NodeId, &[u8]) -> bool + Send + Sync + 'static) -> Self {
        self.filter = Arc::new(f);
        self
    }

    pub fn settings(mut self, settings: Settings) -> Self {
        self.settings = settings;
        self
    }

    /// Adds a way to restore lost packets, see [`coding`](crate::coding). At most three can be
    /// added. Each node uses the first one of its own that the other node has, too, and
    /// otherwise [`ReedSolomon`](crate::coding::ReedSolomon).
    pub fn code(mut self, code: impl Code) -> Self {
        self.codes.push(Arc::new(code));
        self
    }

    /// Which paths the data takes. By default see [`Policy::new`].
    pub fn policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Creates the endpoint. This does not wait for relays, see
    /// [`online`](Endpoint::online).
    ///
    /// # Panics
    ///
    /// Outside of a Tokio runtime.
    pub fn start(self) -> io::Result<Endpoint> {
        let key = match self.key {
            Some(key) => key,
            None => Arc::new(SecretKey::generate().map_err(io::Error::other)?),
        };
        let families = |ipv4| self.bind.iter().filter(|a| a.is_ipv4() == ipv4).count();
        if families(true) > 1 || families(false) > 1 {
            let text = "at most one address for each version of IP is possible";
            return Err(io::Error::new(io::ErrorKind::InvalidInput, text));
        }
        let codes = Codes::new(self.codes)
            .map_err(|text| io::Error::new(io::ErrorKind::InvalidInput, text))?;
        let sockets = match self.bind.as_slice() {
            [] => bind_default()?,
            addrs => addrs.iter().map(|a| bind(*a)).collect::<io::Result<_>>()?,
        };
        let listeners = self.listen_tcp.iter().map(|a| listen(*a)).collect::<io::Result<_>>()?;
        let local = sockets.iter().map(|s| s.local_addr()).collect::<io::Result<_>>()?;
        let options = Options {
            key,
            protocols: self.protocols,
            filter: self.filter,
            relays: self.relays,
            guests: self.guests,
            proxy: self.proxy,
            relay_only: self.relay_only,
            settings: self.settings,
            codes,
        };
        let start = Instant::now();
        let mut engine = Engine::new(options, Duration::ZERO)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        engine
            .set_policy(&self.policy, Duration::ZERO)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let node = engine.node_id();
        let single = self.single_interface;
        let (driver, shared) =
            Driver::new(engine, start, sockets, self.tcp_local, listeners, single)?;
        tokio::spawn(driver.run());
        let inner = Inner { shared, node, local, lookup: self.lookup };
        Ok(Endpoint(Arc::new(inner)))
    }
}

struct Inner {
    shared: Arc<Shared>,
    node: NodeId,
    local: Vec<SocketAddr>,
    lookup: Option<Arc<dyn Lookup>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.shared.with(|e, now| e.close(0, now));
    }
}

/// This node on the network. Clones refer to the same endpoint, which is closed when all
/// of them and all [`Connection`]s are dropped.
#[derive(Clone)]
pub struct Endpoint(Arc<Inner>);

impl Endpoint {
    pub fn builder() -> Builder {
        Builder {
            key: None,
            protocols: Vec::new(),
            relays: Vec::new(),
            guests: false,
            bind: Vec::new(),
            tcp_local: Vec::new(),
            listen_tcp: Vec::new(),
            proxy: None,
            relay_only: false,
            single_interface: false,
            lookup: None,
            filter: Arc::new(|_, _| true),
            settings: Settings::default(),
            codes: Vec::new(),
            policy: Policy::default(),
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.0.node
    }

    /// Local UDP addresses.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.0.local
    }

    /// How others can reach this node at the moment: through the relays it is connected
    /// to, and at its IP addresses, including those that the relays see.
    pub fn addr(&self) -> NodeAddr {
        self.0.shared.lock().addr()
    }

    /// Changes which paths the data takes, also for connections that exist, unless they have a
    /// policy of their own. Nothing is interrupted.
    pub fn set_policy(&self, policy: &Policy) -> Result<(), InvalidPolicy> {
        self.0.shared.with(|e, now| e.set_policy(policy, now))
    }

    /// Waits until the node is connected to one of its relays. Fails if all of them refuse
    /// access. The endpoint keeps trying in any case.
    pub async fn online(&self) -> Result<(), ConnectError> {
        poll_fn(|cx| {
            let mut e = self.0.shared.lock();
            if e.is_closed() {
                return Poll::Ready(Err(ConnectError::Closed));
            }
            if !e.online_relays().is_empty() || !e.has_relays() {
                return Poll::Ready(Ok(()));
            }
            if let Some(r) = e.refusal() {
                return Poll::Ready(Err(ConnectError::RelayRefused(r)));
            }
            e.watch_relays(cx.waker());
            Poll::Pending
        })
        .await
    }

    /// The relays of this node, and whether it can use them at the moment.
    pub fn relays(&self) -> Vec<(RelayAddr, RelayState)> {
        self.0.shared.lock().relay_states()
    }

    /// Waits until a relay wants a new [`Access::Credential`], because the service of its
    /// operator says that the old one has expired. Returns `None` once the endpoint is closed.
    ///
    /// Give it a new one with [`set_access`](Self::set_access) before waiting again. The relay
    /// is hardly ever tried before that, if there is no other access to it.
    pub async fn credential_expired(&self) -> Option<RelayAddr> {
        poll_fn(|cx| {
            let mut e = self.0.shared.lock();
            if e.is_closed() {
                return Poll::Ready(None);
            }
            if let Some(relay) = e.expired() {
                return Poll::Ready(Some(relay));
            }
            e.watch_relays(cx.waker());
            Poll::Pending
        })
        .await
    }

    /// Replaces everything that lets this node use one of its relays, for example to renew a
    /// permit or a credential. Connections through the relay continue if it accepts the
    /// new one for the same group.
    ///
    /// Fails if the relay is not one of those that [`Builder::relay`] was called with, or if
    /// `access` is empty, too long or has several credentials.
    pub fn set_access(&self, relay: &NodeId, access: Vec<Access>) -> io::Result<()> {
        self.0.shared.with(|e, now| e.set_access(relay, access, now))
    }

    /// Adds a relay to those that [`Builder::relay`] was called with. If it is one of them
    /// already, this changes its hosts and replaces everything that lets this node use it.
    pub fn set_relay(&self, relay: RelayAddr, access: Vec<Access>) -> io::Result<()> {
        self.0.shared.with(|e, now| e.set_relay(relay, access, now))
    }

    /// Networks, each with the length of its prefix, that this node carries in its connections.
    /// Neither are its addresses there told to others, nor does it use theirs, because packets
    /// would go round in circles. Replaces the previous ones.
    pub fn exclude_networks(&self, networks: Vec<(IpAddr, u8)>) {
        self.0.shared.with(|e, now| e.exclude(networks, now));
    }

    /// Leaves a relay. Connections through it continue on other ways, if there are some. Returns
    /// whether the relay was one of this node's.
    pub fn remove_relay(&self, relay: &NodeId) -> bool {
        self.0.shared.with(|e, now| e.remove_relay(relay, now))
    }

    /// Replaces the [revocation lists](crate::proto::issuer::RevocationList) that one of this
    /// node's relays should know. The relay only accepts them from nodes that have an
    /// [`Access::Permit`] from the same issuer.
    ///
    /// Fails if the node does not have this relay.
    pub fn set_revocations(&self, relay: &NodeId, lists: Vec<Vec<u8>>) -> io::Result<()> {
        match self.0.shared.with(|e, now| e.set_revocations(relay, lists, now)) {
            true => Ok(()),
            false => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the endpoint does not have this relay",
            )),
        }
    }

    /// Changes what [`Builder::guests`] has set. Once this is off, the relays let guests that
    /// are there no longer reach this node.
    pub fn allow_guests(&self, on: bool) {
        self.0.shared.with(|e, now| e.allow_guests(on, now));
    }

    /// Waits until one of this node's relays has said whether guests can come through it, and
    /// returns the reason if not. Only useful after they were allowed.
    pub async fn guests_allowed(&self, relay: &NodeId) -> Result<(), Refusal> {
        poll_fn(|cx| {
            let mut e = self.0.shared.lock();
            if e.is_closed() {
                return Poll::Ready(Err(Refusal::NotRegistered));
            }
            if let Some(answer) = e.guests(relay) {
                return Poll::Ready(answer);
            }
            e.watch_relays(cx.waker());
            Poll::Pending
        })
        .await
    }

    /// Connects to a node. There is one connection for each node and protocol: if it
    /// already exists, the result refers to the same one.
    pub async fn connect(
        &self,
        node: impl Into<NodeAddr>,
        protocol: &[u8],
    ) -> Result<Connection, ConnectError> {
        let mut addr = node.into();
        if let Some(lookup) = &self.0.lookup
            && addr.relays.is_empty()
            && addr.direct.is_empty()
            && addr.tcp.is_empty()
            && let Ok(Some(found)) = timeout(LOOKUP_TIMEOUT, lookup.lookup(addr.node)).await
        {
            // Whatever it says, this must stay the node that was asked for.
            addr = NodeAddr { node: addr.node, ..found };
        }
        let node = addr.node;
        self.0.shared.with(|e, now| e.connect(addr, protocol, now))?;
        let mut dialing = Dialing { shared: &self.0.shared, node, protocol, done: false };
        let id = poll_fn(|cx| {
            let r = self.0.shared.lock().poll_connect(node, protocol, cx.waker());
            r.map_or(Poll::Pending, Poll::Ready)
        })
        .await;
        dialing.done = true;
        Ok(self.connection(id?))
    }

    /// The next connection started by another node, or `None` if the endpoint was closed.
    ///
    /// If this node is connecting to the same node at that moment, only that call gets the
    /// connection.
    pub async fn accept(&self) -> Option<Connection> {
        let id = poll_fn(|cx| {
            let r = self.0.shared.lock().accept(cx.waker());
            r.map_or(Poll::Pending, Poll::Ready)
        })
        .await;
        Some(self.connection(id.ok()?))
    }

    fn connection(&self, id: ConnectionId) -> Connection {
        let (peer, protocol) = self.0.shared.lock().peer(id).expect("still in use").clone();
        Connection(Arc::new(Handle { endpoint: self.0.clone(), id, peer, protocol }))
    }

    /// Closes all connections and waits until the peers were told. Data that was written
    /// to connections which are still in use may get lost; drop them before to have it
    /// delivered.
    pub async fn close(&self) {
        self.0.shared.with(|e, now| e.close(0, now));
        let _ = self.0.shared.finished.subscribe().wait_for(|done| *done).await;
    }
}

/// Stops connecting if nobody waits any more.
struct Dialing<'a> {
    shared: &'a Shared,
    node: NodeId,
    protocol: &'a [u8],
    done: bool,
}

impl Drop for Dialing<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.shared.with(|e, now| e.cancel_connect(self.node, self.protocol, now));
        }
    }
}

/// Keeps a connection open.
pub(crate) struct Handle {
    endpoint: Arc<Inner>,
    id: ConnectionId,
    peer: NodeId,
    protocol: Vec<u8>,
}

impl Handle {
    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        self.with_time(|c, _| f(c))
    }

    fn with_time<T>(&self, f: impl FnOnce(&mut State, Time) -> T) -> T {
        let out = self.endpoint.shared.with(|e, now| e.with(self.id, |c| f(c, now)));
        out.expect("connections stay while they are in use")
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.endpoint.shared.with(|e, now| e.release(self.id, now));
    }
}

/// Why a datagram was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DatagramError {
    /// It has more than [`MAX_DATAGRAM`] bytes.
    TooLarge,
    Connection(ConnectionError),
}

impl DatagramError {
    /// With `false` if one was too large.
    fn of(sent: Result<bool, ConnectionError>) -> Result<(), Self> {
        match sent {
            Ok(true) => Ok(()),
            Ok(false) => Err(Self::TooLarge),
            Err(e) => Err(Self::Connection(e)),
        }
    }
}

impl fmt::Display for DatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "datagrams can have at most {MAX_DATAGRAM} bytes"),
            Self::Connection(e) => write!(f, "connection lost: {e}"),
        }
    }
}

impl std::error::Error for DatagramError {}

/// An encrypted connection to another node, whose identity was verified.
///
/// Clones refer to the same connection. It is closed when all clones and streams are
/// dropped, after everything written to finished streams was delivered.
#[derive(Clone)]
pub struct Connection(Arc<Handle>);

impl Connection {
    pub fn peer(&self) -> NodeId {
        self.0.peer
    }

    pub fn protocol(&self) -> &[u8] {
        &self.0.protocol
    }

    /// Opens a stream. This waits if the peer does not permit more at the moment. The peer
    /// only notices the stream once something is written to it.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let id = poll_fn(|cx| match self.0.with(|c| c.open(cx.waker())) {
            Ok(id) => Poll::Ready(Ok(id)),
            Err(WriteError::Connection(e)) => Poll::Ready(Err(e)),
            Err(_) => Poll::Pending,
        });
        Ok(self.streams(id.await?))
    }

    /// The next stream opened by the peer.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let id = poll_fn(|cx| match self.0.with(|c| c.accept(cx.waker())) {
            Ok(id) => Poll::Ready(Ok(id)),
            Err(ReadError::Connection(e)) => Poll::Ready(Err(e)),
            Err(_) => Poll::Pending,
        });
        Ok(self.streams(id.await?))
    }

    fn streams(&self, id: u64) -> (SendStream, RecvStream) {
        (SendStream::new(self.0.clone(), id), RecvStream::new(self.0.clone(), id))
    }

    /// Sends a message of at most [`MAX_DATAGRAM`] bytes that may get lost or arrive out of
    /// order. If too many are waiting, the oldest one is dropped.
    pub fn send_datagram(&self, data: &[u8]) -> Result<(), DatagramError> {
        DatagramError::of(self.0.with(|c| c.send_datagram(data)))
    }

    /// Sends datagrams that belong to several flows, for example those of a network that is
    /// carried through this connection. Each comes with a number that the application chooses
    /// for its flow. The peer does not learn it.
    ///
    /// Flows take turns, and whether one has much to send does not change how others are
    /// treated. If datagrams wait for too long some are dropped, so that senders like TCP
    /// slow down before the delay grows. Those that are too large are left out.
    pub fn send_datagrams(
        &self,
        datagrams: impl IntoIterator<Item = (u64, Vec<u8>)>,
    ) -> Result<(), DatagramError> {
        DatagramError::of(self.0.with_time(|c, now| c.send_datagrams(datagrams, now)))
    }

    /// The class of all datagrams of this connection in the [`Policy`], like
    /// [`SendStream::set_class`].
    pub fn set_datagram_class(&self, class: &str) {
        self.0.with(|c| c.set_class(None, class));
    }

    pub async fn read_datagram(&self) -> Result<Vec<u8>, ConnectionError> {
        self.read(State::recv_datagram).await
    }

    /// Waits for a datagram, and returns all that have arrived.
    pub async fn read_datagrams(
        &self,
    ) -> Result<impl ExactSizeIterator<Item = Vec<u8>> + Send + use<>, ConnectionError> {
        self.read(State::recv_datagrams).await.map(VecDeque::into_iter)
    }

    async fn read<T>(
        &self,
        read: fn(&mut State, &Waker) -> Result<T, ReadError>,
    ) -> Result<T, ConnectionError> {
        poll_fn(|cx| match self.0.with(|c| read(c, cx.waker())) {
            Ok(d) => Poll::Ready(Ok(d)),
            Err(ReadError::Connection(e)) => Poll::Ready(Err(e)),
            Err(_) => Poll::Pending,
        })
        .await
    }

    /// Closes the connection at once and tells the peer the reason. Data that was not
    /// delivered yet is lost. Codes from `0xff00` are reserved and sent as `0xfeff`.
    pub fn close(&self, code: u16) {
        self.0.with(|c| c.close(code.min(MAX_CLOSE_CODE)));
    }

    /// Waits until the connection has ended.
    pub async fn closed(&self) -> ConnectionError {
        let closed = |waker: &_| self.0.with(|c| c.wait_closed(waker));
        poll_fn(|cx| closed(cx.waker()).map_or(Poll::Pending, Poll::Ready)).await
    }

    pub fn stats(&self) -> Stats {
        self.0.with(|c| c.stats())
    }

    /// Which paths the data of this connection takes. `None` returns to the policy of the
    /// endpoint. The limits of lines apply to this connection alone.
    pub fn set_policy(&self, policy: Option<&Policy>) -> Result<(), InvalidPolicy> {
        self.0.endpoint.shared.with(|e, now| e.set_policy_of(self.0.id, policy, now))
    }

    /// What currently happens to the data of the application, for each class of the policy.
    pub fn traffic(&self) -> Vec<Traffic> {
        let traffic = self.0.endpoint.shared.with(|e, now| e.traffic(self.0.id, now));
        traffic.expect("connections stay while they are in use")
    }

    /// How packets currently reach the peer.
    pub fn route(&self) -> Route {
        let route = self.0.endpoint.shared.lock().route(self.0.id);
        route.expect("connections stay while they are in use")
    }

    /// All ways to the peer that work, starting with the one in use. Others are checked
    /// every few seconds.
    pub fn paths(&self) -> Vec<PathInfo> {
        self.0.endpoint.shared.lock().paths(self.0.id)
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint").field("node", &self.0.node).finish_non_exhaustive()
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection").field("peer", &self.0.peer).finish_non_exhaustive()
    }
}

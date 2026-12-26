//! Connects the [`Core`] to sockets.
//!
//! One loop owns the core and the UDP sockets. Each TCP connection has a task that opens
//! it and then writes, and one that reads. The loop never waits for either: if a connection does
//! not take its packets fast enough, they are dropped, as in any congested network.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use plymesh_proto::carrier::{Framing, Remote};
use plymesh_proto::listener::Limits;
use plymesh_proto::{MAX_DATAGRAM, RelayTag, Time};
use plymesh_udp::{Queue, Sender};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket, lookup_host};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet, spawn_blocking};
use tokio::time::{interval, sleep, sleep_until, timeout};
use tracing::{debug, error, info, warn};

use crate::callback::{Answers, Asker};
use crate::config::{Config, default_listen};
use crate::core::{Core, Target, Task, UnixTime};
use crate::front;
use crate::metrics::{self, Transport};
use crate::state::StateDir;
use crate::stream::{self, Accepted, Opened, Opener};

/// Packets waiting for one TCP connection, about 150 kB.
const WRITE_QUEUE: usize = 128;
/// A connection ends if the peer accepts no data for this long.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Time without a session after which a connection ends.
const UNUSED_TIMEOUT: Duration = Duration::from_secs(10);
/// To another relay, including TLS.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// For each name of another relay.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
/// Connections beyond the permitted number of registered nodes.
const SPARE_CONNECTIONS: usize = 512;
/// Connections from one IPv4 address or IPv6 /64.
const MAX_PER_SOURCE: usize = 64;
/// Packets handled before looking at other sockets.
const BATCH: usize = 64;
const SOCKET_BUFFER: usize = 4 << 20;
/// Time to deliver the last packets when shutting down.
const LINGER: Duration = Duration::from_secs(2);

enum Input {
    Connected(Accepted, SocketAddr),
    Packet(u64, Vec<u8>),
    Disconnected(u64),
    /// The addresses of another relay.
    Resolved(RelayTag, Vec<Target>),
}

struct Udp {
    socket: UdpSocket,
    sender: Sender,
    waiting: Queue,
}

impl Udp {
    fn new(socket: UdpSocket) -> Self {
        let sender = Sender::new(&socket);
        Self { socket, sender, waiting: Queue::new() }
    }
}

struct Connection {
    remote: Remote,
    /// Once this is dropped, the connection is closed after sending what is queued.
    writer: mpsc::Sender<Vec<u8>>,
    unused_since: Option<Time>,
}

pub struct Server {
    core: Core,
    state: StateDir,
    udp: Vec<Udp>,
    listeners: Vec<TcpListener>,
    /// Where other programs pass on connections.
    fronts: Vec<front::Listener>,
    connections: HashMap<u64, Connection>,
    per_source: HashMap<[u8; 8], usize>,
    max_connections: usize,
    next_connection: u64,
    opener: Opener,
    /// One for each connection, which may live a little longer.
    streams: JoinSet<()>,
    /// The service that decides about nodes.
    asker: Option<Asker>,
    answers: Option<Answers>,
    /// Writes to the disk without blocking everything else.
    saving: Option<JoinHandle<()>>,
    input: mpsc::Sender<Input>,
    inputs: mpsc::Receiver<Input>,
    metrics: Option<TcpListener>,
    /// Packets for UDP and streams that were dropped.
    congested: [u64; 2],
    start: Instant,
}

/// Uses the same port for UDP and TCP. If the system chooses it, another program may have the port
/// for one of them.
fn bind(addr: SocketAddr) -> io::Result<(UdpSocket, TcpListener)> {
    let more = if addr.port() == 0 { 9 } else { 0 };
    let attempts = (0..more).map(|_| bind_once(addr)).find(Result::is_ok);
    attempts.unwrap_or_else(|| bind_once(addr))
}

fn bind_once(addr: SocketAddr) -> io::Result<(UdpSocket, TcpListener)> {
    let open = |addr: SocketAddr, ty, protocol| {
        let s = Socket::new(Domain::for_address(addr), ty, Some(protocol))?;
        if addr.is_ipv6() {
            s.set_only_v6(true)?;
        }
        s.set_nonblocking(true)?;
        io::Result::Ok(s)
    };
    let tcp = open(addr, Type::STREAM, Protocol::TCP)?;
    // On Unix this allows restarting at once. On Windows it would allow other
    // programs to take over the port.
    #[cfg(unix)]
    tcp.set_reuse_address(true)?;
    tcp.bind(&addr.into())?;
    tcp.listen(1024)?;
    let tcp = TcpListener::from_std(tcp.into())?;

    let addr = tcp.local_addr()?;
    let udp = open(addr, Type::DGRAM, Protocol::UDP)?;
    // The system may grant less, which costs packets only under bursts.
    let _ = udp.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = udp.set_send_buffer_size(SOCKET_BUFFER);
    udp.bind(&addr.into())?;
    Ok((UdpSocket::from_std(udp.into())?, tcp))
}

fn listen_for_metrics(addr: SocketAddr) -> io::Result<TcpListener> {
    let listener = std::net::TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    info!(address = %addr, "serving metrics");
    if !addr.ip().is_loopback() {
        warn!("other computers may read the metrics");
    }
    TcpListener::from_std(listener)
}

pub(crate) fn unix_time() -> UnixTime {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

impl Server {
    pub fn new(config: &Config) -> io::Result<Self> {
        let state = StateDir::open(&config.state_dir)?;
        let key = Arc::new(state.key()?);
        let node = key.node_id();
        info!(%node, "identity");
        let settings = config.settings.clone();
        settings.check(&node).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if !settings.public
            && settings.nodes.is_empty()
            && settings.tokens.is_empty()
            && settings.networks.is_empty()
            && settings.callback.is_none()
        {
            warn!("the configuration allows no node to use this relay");
        }
        let max_connections = settings.sessions.saturating_add(SPARE_CONNECTIONS);
        let mut core =
            Core::new(key, settings, Limits::default(), Time::ZERO).map_err(io::Error::other)?;
        state.restore(&mut core)?;

        let asker = config.callback.as_ref().map(|c| Asker::new(c, node)).transpose()?;
        let (asker, answers) = asker.unzip();

        let named = |a: &SocketAddr, e: io::Error| {
            let hint = match e.kind() {
                io::ErrorKind::PermissionDenied if a.port() < 1024 => {
                    ", ports below 1024 may need a permission"
                }
                io::ErrorKind::AddrInUse => ", choose another one with `listen`",
                _ => "",
            };
            io::Error::new(e.kind(), format!("{a}: {e}{hint}"))
        };
        let mut sockets = Vec::new();
        match &config.listen {
            Some(addrs) => {
                for a in addrs {
                    sockets.push(bind(*a).map_err(|e| named(a, e))?);
                }
            }
            None => {
                let [v4, v6] = default_listen();
                sockets.push(bind(v4).map_err(|e| named(&v4, e))?);
                match bind(v6) {
                    Ok(s) => sockets.push(s),
                    Err(error) => warn!(%error, "not listening on IPv6"),
                }
            }
        }
        for (udp, _) in &sockets {
            info!(address = %udp.local_addr()?, "listening on UDP and TCP");
        }
        let metrics = config.metrics.map(|a| listen_for_metrics(a).map_err(|e| named(&a, e)));
        let mut fronts = Vec::new();
        for address in &config.fronts {
            let named = |e: io::Error| io::Error::new(e.kind(), format!("front {address}: {e}"));
            let listener = front::Listener::new(address).map_err(named)?;
            info!(%address, "listening for connections that other programs pass on");
            fronts.push(listener);
        }
        let (udp, listeners) = sockets.into_iter().map(|(u, l)| (Udp::new(u), l)).unzip();
        let (input, inputs) = mpsc::channel(1024);
        Ok(Self {
            core,
            state,
            udp,
            listeners,
            fronts,
            connections: HashMap::new(),
            per_source: HashMap::new(),
            max_connections,
            next_connection: 0,
            opener: Opener::new(config.tls.as_ref())?,
            streams: JoinSet::new(),
            asker,
            answers,
            saving: None,
            input,
            inputs,
            metrics: metrics.transpose()?,
            congested: [0; 2],
            start: Instant::now(),
        })
    }

    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.udp.iter().map(|u| u.socket.local_addr()).collect()
    }

    /// Where other programs can pass on connections, as far as this is over TCP.
    pub fn front_addrs(&self) -> Vec<SocketAddr> {
        self.fronts.iter().filter_map(front::Listener::local_addr).collect()
    }

    /// Where metrics are served, if at all.
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics.as_ref()?.local_addr().ok()
    }

    fn now(&self) -> Time {
        self.start.elapsed()
    }

    /// Serves until `shutdown` completes.
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) {
        let mut accepting = JoinSet::new();
        for listener in std::mem::take(&mut self.listeners) {
            accepting.spawn(accept(listener, self.input.clone()));
        }
        for front in std::mem::take(&mut self.fronts) {
            let input = self.input.clone();
            accepting.spawn(front.accept(move |stream, from| {
                let input = input.clone();
                async move {
                    let _ = input.send(Input::Connected(Accepted::Front(stream), from)).await;
                }
            }));
        }
        let (questions, mut asked) = mpsc::channel::<oneshot::Sender<String>>(1);
        if let Some(listener) = self.metrics.take() {
            accepting.spawn(metrics::serve(listener, questions));
        }
        let mut answers = self.answers.take();
        let mut cleanup = interval(Duration::from_secs(1));
        let mut shutdown = std::pin::pin!(shutdown);
        loop {
            self.send_all();
            self.flush();
            let wakeup = (self.start + self.core.next_wakeup()).into();
            tokio::select! {
                () = &mut shutdown => break,
                Some(input) = self.inputs.recv() => {
                    self.on_input(input);
                    for _ in 1..BATCH {
                        let Ok(input) = self.inputs.try_recv() else { break };
                        self.on_input(input);
                    }
                }
                () = readable(&self.udp, 0) => self.receive(0).await,
                () = readable(&self.udp, 1) => self.receive(1).await,
                Some(_) = self.streams.join_next() => {}
                Some(question) = asked.recv() => {
                    let connections = self.connections.len();
                    let transport = Transport { connections, congested: self.congested };
                    let _ = question.send(metrics::render(&self.core, &transport, self.now()));
                }
                Some((id, answer)) = next(&mut answers) => {
                    self.core.on_answer(id, answer, self.now(), unix_time());
                }
                _ = cleanup.tick() => {
                    self.close_unused();
                    self.save_approvals();
                }
                () = sleep_until(wakeup) => {}
            }
        }
        info!("shutting down");
        accepting.shutdown().await;
        self.core.shut_down(self.now());
        self.send_all();
        self.flush();
        self.connections.clear();
        // Nobody listens any more, and no connection should wait for that.
        self.inputs.close();
        if let Some(saving) = self.saving.take() {
            let _ = saving.await;
        }
        self.save_approvals();
        if let Some(saving) = self.saving.take() {
            let _ = saving.await;
        }
        let finish = async { while self.streams.join_next().await.is_some() {} };
        let _ = timeout(LINGER, finish).await;
    }

    async fn receive(&mut self, socket: usize) {
        let mut buf = [0; MAX_DATAGRAM + 1];
        for _ in 0..BATCH {
            match self.udp[socket].socket.try_recv_from(&mut buf) {
                Ok((len, from)) => {
                    let now = self.now();
                    self.core.receive(Remote::Udp(from), &buf[..len], now, unix_time());
                    self.send_all();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                // Windows reports that an earlier packet could not be delivered.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(error) => {
                    debug!(%error, "receiving failed");
                    // Do not use up the processor if this persists.
                    return sleep(Duration::from_millis(1)).await;
                }
            }
        }
    }

    fn on_input(&mut self, input: Input) {
        let now = self.now();
        match input {
            Input::Connected(stream, addr) => self.on_connected(stream, addr, now),
            Input::Packet(id, packet) => {
                // It may have been closed with packets still waiting here.
                if let Some(c) = self.connections.get(&id) {
                    self.core.receive(c.remote, &packet, now, unix_time());
                    self.send_all();
                }
            }
            Input::Disconnected(id) => {
                if let Some(c) = self.disconnect(id) {
                    self.core.on_disconnect(&c.remote, now);
                }
            }
            Input::Resolved(peer, targets) => self.core.on_resolved(peer, targets, now),
        }
    }

    fn on_connected(&mut self, stream: Accepted, addr: SocketAddr, now: Time) {
        let remote = Remote::Stream { addr, connection: self.next_connection };
        let count = self.per_source.get(&remote.group()).copied().unwrap_or_default();
        if self.connections.len() >= self.max_connections || count >= MAX_PER_SOURCE {
            debug!(%addr, "too many connections");
            return;
        }
        let opener = self.opener.clone();
        self.add_connection(addr, now, |mut queue| async move {
            let opened = tokio::select! {
                opened = opener.open(stream, addr) => opened,
                // There can be no packets before it is open.
                _ = queue.recv() => return None,
            };
            Some((opened, queue))
        });
    }

    /// Runs a connection once it is open, which `open` waits for.
    fn add_connection<F>(
        &mut self,
        addr: SocketAddr,
        now: Time,
        open: impl FnOnce(mpsc::Receiver<Vec<u8>>) -> F,
    ) -> Remote
    where
        F: Future<Output = Option<(io::Result<Opened>, mpsc::Receiver<Vec<u8>>)>> + Send + 'static,
    {
        let id = self.next_connection;
        self.next_connection += 1;
        let remote = Remote::Stream { addr, connection: id };
        *self.per_source.entry(remote.group()).or_default() += 1;
        let (writer, queue) = mpsc::channel(WRITE_QUEUE);
        let (opening, input) = (open(queue), self.input.clone());
        self.streams.spawn(async move {
            match opening.await {
                Some((Ok(opened), queue)) => serve(id, opened, queue, input.clone()).await,
                Some((Err(error), _)) => debug!(%addr, %error, "opening a connection failed"),
                None => {}
            }
            let _ = input.send(Input::Disconnected(id)).await;
        });
        self.connections.insert(id, Connection { remote, writer, unused_since: Some(now) });
        remote
    }

    /// Does what the core needs for connecting to other relays.
    fn start(&mut self, task: Task, now: Time) {
        match task {
            Task::Resolve { peer, hosts } => {
                let input = self.input.clone();
                self.streams.spawn(async move {
                    let targets = resolve(hosts).await;
                    let _ = input.send(Input::Resolved(peer, targets)).await;
                });
            }
            Task::Connect { peer, target, websocket } => {
                let remote = self.add_connection(target.addr, now, |queue| async move {
                    let opened = timeout(CONNECT_TIMEOUT, stream::connect(target, websocket)).await;
                    Some((opened.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())), queue))
                });
                self.core.on_connecting(peer, remote, now);
            }
        }
    }

    fn disconnect(&mut self, id: u64) -> Option<Connection> {
        let c = self.connections.remove(&id)?;
        let group = c.remote.group();
        if let Some(count) = self.per_source.get_mut(&group) {
            *count -= 1;
            if *count == 0 {
                self.per_source.remove(&group);
            }
        }
        Some(c)
    }

    fn close_unused(&mut self) {
        let now = self.now();
        let mut unused = Vec::new();
        for (id, c) in &mut self.connections {
            if self.core.has_session(&c.remote) {
                c.unused_since = None;
            } else if now >= *c.unused_since.get_or_insert(now) + UNUSED_TIMEOUT {
                unused.push(*id);
            }
        }
        for id in unused {
            self.disconnect(id);
        }
    }

    /// Not more often than the disk can write them.
    fn save_approvals(&mut self) {
        if self.saving.as_ref().is_some_and(|s| !s.is_finished()) {
            return;
        }
        let Some(approvals) = self.core.take_approvals() else { return };
        let state = self.state.clone();
        self.saving = Some(spawn_blocking(move || {
            if let Err(error) = state.save_approvals(&approvals) {
                error!(%error, "could not save the approved nodes");
            }
        }));
    }

    fn send_all(&mut self) {
        let now = self.now();
        while let Some(question) = self.core.next_question() {
            if let Some(asker) = &self.asker {
                asker.ask(question, unix_time());
            }
        }
        self.send_packets(now);
        let mut has_tasks = false;
        while let Some(task) = self.core.next_task() {
            self.start(task, now);
            has_tasks = true;
        }
        if has_tasks {
            self.send_packets(now);
        }
    }

    /// Packets for UDP are sent together, which is much faster.
    fn flush(&mut self) {
        for u in &mut self.udp {
            let refused = u.sender.send(&u.socket, &mut u.waiting);
            // Dropped if the buffer is full.
            self.congested[0] += (refused + u.waiting.len()) as u64;
            u.waiting.clear();
        }
    }

    fn send_packets(&mut self, now: Time) {
        while let Some((remote, packet)) = self.core.poll(now, unix_time()) {
            match remote {
                Remote::Udp(to) => {
                    let same_family = |u: &&mut Udp| {
                        u.socket.local_addr().is_ok_and(|a| a.is_ipv4() == to.is_ipv4())
                    };
                    if let Some(u) = self.udp.iter_mut().find(same_family) {
                        u.waiting.push_back((packet, to));
                    }
                }
                Remote::Stream { connection, .. } => {
                    if let Some(c) = self.connections.get(&connection) {
                        self.congested[1] += u64::from(c.writer.try_send(packet).is_err());
                    }
                }
                // Nodes behind other relays are not known here, and there is one socket for
                // all interfaces.
                Remote::Relayed { .. } | Remote::UdpFrom { .. } => {}
            }
        }
        if let Some(plan) = self.core.take_plan()
            && let Err(error) = self.state.save_plan(&plan)
        {
            error!(%error, "could not save the plan of the mesh");
        }
        for list in self.core.take_revocation_lists() {
            if let Err(error) = self.state.save(&list) {
                error!(network = %list.network, %error, "could not save the revocation list");
            }
        }
    }
}

async fn next<T>(channel: &mut Option<mpsc::Receiver<T>>) -> Option<T> {
    match channel {
        Some(c) => c.recv().await,
        None => std::future::pending().await,
    }
}

async fn readable(sockets: &[Udp], socket: usize) {
    match sockets.get(socket) {
        // Errors show up when receiving.
        Some(u) => drop(u.socket.readable().await),
        None => std::future::pending().await,
    }
}

async fn accept(listener: TcpListener, input: mpsc::Sender<Input>) {
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                let _ = stream.set_nodelay(true);
                let stream = Accepted::Tcp(stream);
                if input.send(Input::Connected(stream, addr)).await.is_err() {
                    return;
                }
            }
            Err(error) => {
                // For example, too many open files. Waiting may help.
                warn!(%error, "accepting a connection failed");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn resolve(hosts: Vec<String>) -> Vec<Target> {
    let mut targets = Vec::new();
    for host in hosts {
        match timeout(RESOLVE_TIMEOUT, lookup_host(&host)).await {
            Ok(Ok(addrs)) => targets.extend(addrs.map(|addr| Target { host: host.clone(), addr })),
            Ok(Err(error)) => debug!(%host, %error, "resolving the name of a relay failed"),
            Err(_) => debug!(%host, "resolving the name of a relay took too long"),
        }
    }
    targets
}

/// Runs a connection until it ends or its queue is closed.
async fn serve(
    id: u64,
    opened: Opened,
    mut queue: mpsc::Receiver<Vec<u8>>,
    input: mpsc::Sender<Input>,
) {
    let Opened { reader, mut writer, framing, received } = opened;
    let mut reading = tokio::spawn(read(id, reader, framing, received, input));
    let mut packets = Vec::with_capacity(BATCH);
    loop {
        tokio::select! {
            count = queue.recv_many(&mut packets, BATCH) => if count == 0 { break },
            _ = &mut reading => return,
        }
        let Ok(bytes) = framing.encode(packets.drain(..)) else { break };
        let write = async {
            writer.write_all(&bytes).await?;
            writer.flush().await
        };
        if !matches!(timeout(WRITE_TIMEOUT, write).await, Ok(Ok(()))) {
            // Nothing more can be sent. Closing in order could take forever.
            return reading.abort();
        }
    }
    reading.abort();
    let _ = timeout(WRITE_TIMEOUT, writer.shutdown()).await;
}

/// Reads packets until the connection ends.
async fn read(
    id: u64,
    mut reader: impl AsyncRead + Unpin,
    framing: Framing,
    received: Vec<u8>,
    input: mpsc::Sender<Input>,
) {
    let mut decoder = framing.decoder();
    let mut buf = [0; 16 * 1024];
    let mut result = decoder.push(&received);
    loop {
        while let Ok(Some(packet)) = decoder.next_packet() {
            if input.send(Input::Packet(id, packet)).await.is_err() {
                return;
            }
        }
        if result.is_err() || decoder.next_packet().is_err() {
            return;
        }
        match reader.read(&mut buf).await {
            Ok(len @ 1..) => result = decoder.push(&buf[..len]),
            _ => return,
        }
    }
}

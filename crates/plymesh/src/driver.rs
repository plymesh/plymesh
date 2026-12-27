//! Connects the [`Engine`] to sockets.
//!
//! One task owns the UDP sockets. Each TCP or WebSocket connection has a task that reads
//! and one that writes.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use plymesh_proto::carrier::{Framing, Remote};
use plymesh_proto::control::{Candidate, Transport};
use plymesh_proto::handshake::random_u64;
use plymesh_proto::websocket::Side;
use plymesh_proto::{MAX_DATAGRAM, Time};
use plymesh_udp::{Queue, Sender};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket, lookup_host};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{sleep, sleep_until, timeout};

use crate::engine::{Engine, Owner, PUNCH_TIME, Task};
use crate::interfaces::{
    Interface, changes, choose, default_source, interfaces, restrict, source_of,
};
use crate::nics::{Nic, Nics};
use crate::websocket;

/// Packets handled before looking at other sockets.
const BATCH: usize = 32;
/// Packets waiting for one TCP connection. As long as half of this is free, a batch fits.
const WRITE_QUEUE: usize = 2 * BATCH;
const SOCKET_BUFFER: usize = 4 << 20;
/// How often to look for changed addresses of this computer if the system tells when they
/// change, and if it does not.
const SCAN_INTERVAL: Duration = Duration::from_secs(60);
const SCAN_INTERVAL_ALONE: Duration = Duration::from_secs(5);
/// Changes often come in groups.
const SCAN_PAUSE: Duration = Duration::from_millis(200);
/// For finding the addresses of a relay or connecting to it.
const TASK_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one attempt to connect to a node behind a NAT may take, and the pause after it.
const PUNCH_AGAIN: Duration = Duration::from_millis(2500);
const PUNCH_PAUSE: Duration = Duration::from_millis(100);
/// A TCP connection ends if the relay accepts no data for this long.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// When closing, how long to deliver what the application has written.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
/// Then this is left to repeat notices that got lost.
const LINGER: Duration = Duration::from_millis(300);

/// Shared by the driver and all handles.
pub struct Shared {
    engine: Mutex<Engine>,
    /// Wakes the driver.
    pub changed: Notify,
    start: Instant,
    pub finished: watch::Sender<bool>,
}

impl Shared {
    pub fn now(&self) -> Time {
        self.start.elapsed()
    }

    pub fn lock(&self) -> MutexGuard<'_, Engine> {
        self.engine.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Does something that may lead to packets.
    pub fn with<T>(&self, f: impl FnOnce(&mut Engine, Time) -> T) -> T {
        let out = f(&mut self.lock(), self.now());
        self.changed.notify_one();
        out
    }
}

enum Event {
    Resolved(u64, Vec<(SocketAddr, String)>),
    Connected(Owner, Stream, SocketAddr),
    NotConnected(Owner),
    /// With the local address.
    PortOpened(SocketAddr),
    Accepted(TcpStream, SocketAddr),
    Packet(u64, Vec<u8>),
    Disconnected(u64),
    Scanned(io::Result<Vec<Interface>>),
}

enum Stream {
    Tcp(TcpStream),
    /// With bytes that were already received.
    WebSocket(Box<websocket::Stream>, Vec<u8>),
}

struct Link {
    remote: Remote,
    /// This side's address.
    local: Option<IpAddr>,
    writer: mpsc::Sender<Vec<u8>>,
    reader: AbortHandle,
}

impl Drop for Link {
    /// The writer finishes what is queued and then closes the connection.
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct Udp {
    socket: UdpSocket,
    ipv4: bool,
    sender: Sender,
    /// What the system did not take yet.
    waiting: Queue,
}

impl Udp {
    fn new(socket: UdpSocket, ipv4: bool) -> Self {
        let sender = Sender::new(&socket);
        Self { socket, ipv4, sender, waiting: Queue::new() }
    }

    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Ready> {
        if self.socket.poll_recv_ready(cx).is_ready() {
            return Poll::Ready(Ready::Read);
        }
        if !self.waiting.is_empty() && self.socket.poll_send_ready(cx).is_ready() {
            return Poll::Ready(Ready::Write);
        }
        Poll::Pending
    }

    fn send_waiting(&mut self) {
        // What the system refuses counts as lost.
        self.sender.send(&self.socket, &mut self.waiting);
    }
}

fn socket(addr: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let s = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    Ok(s)
}

pub fn listen(addr: SocketAddr) -> io::Result<TcpListener> {
    let s = socket(addr, Type::STREAM, Protocol::TCP)?;
    // Elsewhere this would let other programs take over the port.
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    s.bind(&addr.into())?;
    s.listen(128)?;
    TcpListener::from_std(s.into())
}

pub fn bind(addr: SocketAddr) -> io::Result<UdpSocket> {
    bind_to(addr, None)
}

fn bind_to(addr: SocketAddr, interface: Option<&Interface>) -> io::Result<UdpSocket> {
    UdpSocket::from_std(udp(addr, interface)?)
}

fn udp(addr: SocketAddr, interface: Option<&Interface>) -> io::Result<std::net::UdpSocket> {
    let s = socket(addr, Type::DGRAM, Protocol::UDP)?;
    if let Some(i) = interface {
        // Without this, the address of the socket still helps with most systems.
        let _ = restrict(&s, i, addr.is_ipv4());
    }
    // The system may grant less, which costs packets only under bursts.
    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = s.set_send_buffer_size(SOCKET_BUFFER);
    s.bind(&addr.into())?;
    Ok(s.into())
}

/// Any port, with IPv6 only if the system has it.
pub fn bind_default() -> io::Result<Vec<UdpSocket>> {
    let mut out = vec![bind((Ipv4Addr::UNSPECIFIED, 0).into())?];
    out.extend(bind((Ipv6Addr::UNSPECIFIED, 0).into()));
    Ok(out)
}

pub struct Driver {
    shared: Arc<Shared>,
    /// Those that follow the system.
    udp: Vec<Udp>,
    /// Those of single network interfaces.
    nics: Vec<(Nic, Udp)>,
    next_nic: u32,
    /// All addresses with the names of their interfaces.
    interface_names: Vec<(IpAddr, String)>,
    single_interface: bool,
    /// Looked at first when waiting for sockets.
    turn: usize,
    /// Where TCP connections start from.
    tcp_local: Vec<SocketAddr>,
    /// Where this node can be reached, as far as the sockets are concerned.
    bound: Vec<Candidate>,
    last_scan: Instant,
    next_scan: Instant,
    is_scanning: bool,
    network: Option<watch::Receiver<()>>,
    /// How the users call the relays at these addresses.
    hosts: HashMap<SocketAddr, String>,
    links: HashMap<u64, Link>,
    next_link: u64,
    tasks: JoinSet<()>,
    writers: JoinSet<()>,
    events: mpsc::Receiver<Event>,
    sender: mpsc::Sender<Event>,
    /// A TCP connection has taken packets from its queue.
    space: Arc<Notify>,
}

impl Drop for Driver {
    /// Also if the runtime is shut down, so that nobody waits forever.
    fn drop(&mut self) {
        self.shared.with(|e, now| {
            e.close(0, now);
            e.stop_flushing();
        });
        // Whoever waits may use the same ports again at once.
        self.udp.clear();
        self.nics.clear();
        self.shared.finished.send_replace(true);
    }
}

impl Driver {
    pub fn new(
        engine: Engine,
        start: Instant,
        sockets: Vec<UdpSocket>,
        tcp_local: Vec<SocketAddr>,
        listeners: Vec<TcpListener>,
        single_interface: bool,
    ) -> io::Result<(Self, Arc<Shared>)> {
        let shared = Arc::new(Shared {
            engine: Mutex::new(engine),
            changed: Notify::new(),
            start,
            finished: watch::Sender::new(false),
        });
        let udp = sockets.into_iter().map(|socket| {
            let ipv4 = socket.local_addr()?.is_ipv4();
            Ok(Udp::new(socket, ipv4))
        });
        let udp = udp.collect::<io::Result<Vec<_>>>()?;
        let mut bound = Vec::new();
        for u in &udp {
            bound.push(Candidate { transport: Transport::Udp, addr: u.socket.local_addr()? });
        }
        for l in &listeners {
            bound.push(Candidate { transport: Transport::Tcp, addr: l.local_addr()? });
        }
        let (sender, events) = mpsc::channel(1024);
        let mut tasks = JoinSet::new();
        for l in listeners {
            tasks.spawn(accept(l, sender.clone()));
        }
        let network = changes();
        let mut driver = Self {
            shared: shared.clone(),
            udp,
            nics: Vec::new(),
            next_nic: 0,
            interface_names: Vec::new(),
            single_interface,
            turn: 0,
            tcp_local,
            bound,
            last_scan: start,
            next_scan: start,
            is_scanning: false,
            network,
            hosts: HashMap::new(),
            links: HashMap::new(),
            next_link: 0,
            tasks,
            writers: JoinSet::new(),
            events,
            sender,
            space: Arc::new(Notify::new()),
        };
        // So that the addresses are known from the beginning.
        if let Ok(all) = interfaces() {
            driver.on_scanned(&all);
        }
        driver.next_scan = start + driver.scan_interval();
        Ok((driver, shared))
    }

    /// Asks the system for the network interfaces. On Windows that can take longer than
    /// packets should wait.
    fn scan(&mut self) {
        let now = Instant::now();
        if std::mem::replace(&mut self.is_scanning, true) {
            // An older result must not arrive last.
            self.next_scan = now + SCAN_PAUSE;
            return;
        }
        self.last_scan = now;
        self.next_scan = now + self.scan_interval();
        let sender = self.sender.clone();
        self.tasks.spawn_blocking(move || {
            let _ = sender.blocking_send(Event::Scanned(interfaces()));
        });
    }

    fn scan_interval(&self) -> Duration {
        if self.network.is_some() { SCAN_INTERVAL } else { SCAN_INTERVAL_ALONE }
    }

    /// Finds the addresses at which others on the same network can reach this node, and
    /// the network interfaces to use.
    fn on_scanned(&mut self, all: &[Interface]) {
        self.update_nics(all);
        let mut ips: Vec<_> = all.iter().flat_map(|i| &i.networks).map(|(ip, _)| *ip).collect();
        ips.sort();
        ips.dedup();
        let mut local = Vec::new();
        for c in &self.bound {
            if !c.addr.ip().is_unspecified() {
                local.push(*c);
                continue;
            }
            let same = ips.iter().filter(|ip| ip.is_ipv4() == c.addr.is_ipv4());
            local.extend(
                same.map(|ip| Candidate { addr: SocketAddr::new(*ip, c.addr.port()), ..*c }),
            );
        }
        let now = self.shared.now();
        self.shared.lock().set_local(local, now);
        // Connections do not notice themselves that their address is gone.
        let gone = |l: &Link| {
            l.local.is_some_and(|ip| !ip.is_loopback() && !ips.contains(&ip) && !is_scoped(ip))
        };
        let gone: Vec<_> = self.links.iter().filter(|(_, l)| gone(l)).map(|(id, _)| *id).collect();
        for id in gone {
            self.on_event(Event::Disconnected(id));
        }
    }

    /// Opens and closes sockets of network interfaces.
    fn update_nics(&mut self, all: &[Interface]) {
        let mut old = std::mem::take(&mut self.nics);
        let before: Vec<_> = old.iter().map(|(n, _)| n.clone()).collect();
        for u in &self.udp {
            // A node that was told which address to use does not use others.
            let any = u.socket.local_addr().is_ok_and(|a| a.ip().is_unspecified());
            if self.single_interface || !any {
                continue;
            }
            let default = default_source(u.ipv4);
            let current: Vec<_> = before.iter().map(|n| n.addr.ip()).collect();
            for (i, ip) in choose(all, u.ipv4, default, &current) {
                let is_default = default.is_some_and(|ip| i.has_ip(ip));
                let known = old.iter().position(|(n, _)| n.addr.ip() == ip && n.name == i.name);
                let (mut nic, udp) = match known {
                    Some(known) => old.swap_remove(known),
                    None => {
                        let bound = bind_to(SocketAddr::new(ip, 0), Some(i));
                        let bound = bound.and_then(|s| Ok((s.local_addr()?, s)));
                        // It may be gone again.
                        let Ok((addr, socket)) = bound else { continue };
                        let networks = Vec::new();
                        let (number, name) = (self.next_nic, i.name.clone());
                        self.next_nic += 1;
                        let nic = Nic { socket: number, name, addr, networks, is_default };
                        (nic, Udp::new(socket, u.ipv4))
                    }
                };
                (nic.networks, nic.is_default) = (i.networks.clone(), is_default);
                self.nics.push((nic, udp));
            }
        }
        let list: Vec<_> = self.nics.iter().map(|(n, _)| n.clone()).collect();
        let names = all.iter().flat_map(|i| i.networks.iter().map(|(ip, _)| (*ip, i.name.clone())));
        let mut names: Vec<_> = names.collect();
        names.sort();
        if list != before || names != self.interface_names {
            self.interface_names = names.clone();
            let now = self.shared.now();
            let nics = Nics { list, source_of: Arc::new(source_of), names, ..Nics::default() };
            self.shared.lock().set_nics(nics, now);
        }
    }

    pub async fn run(mut self) {
        let mut buf = vec![0; MAX_DATAGRAM + 1];
        while !self.shared.lock().is_closed() {
            self.step(&mut buf, None).await;
        }
        let give_up = Instant::now() + FLUSH_TIMEOUT;
        while !self.shared.lock().is_settled() && Instant::now() < give_up {
            self.step(&mut buf, Some(give_up)).await;
        }
        self.shared.lock().stop_flushing();
        let end = Instant::now() + LINGER;
        while self.shared.lock().has_connections() && Instant::now() < end {
            self.step(&mut buf, Some(end)).await;
        }
        let now = self.shared.now();
        self.shared.lock().leave_relays(now);
        while self.send() {}
        self.links.clear();
        let finish = async { while self.writers.join_next().await.is_some() {} };
        let _ = timeout(LINGER, finish).await;
        // They have the TCP listeners.
        let _ = timeout(LINGER, self.tasks.shutdown()).await;
    }

    /// Sends everything that is due, then waits until something happens.
    async fn step(&mut self, buf: &mut [u8], until: Option<Instant>) {
        if Instant::now() >= self.next_scan {
            self.scan();
        }
        let more = self.send();
        let wakeup = match more {
            true => Instant::now(),
            false => {
                let at = self.shared.start + self.shared.lock().next_wakeup();
                until.map_or(at, |end| at.min(end)).min(self.next_scan)
            }
        };
        tokio::select! {
            () = self.shared.changed.notified() => {}
            (socket, busy) = poll_fn(|cx| poll_sockets(&self.udp, &self.nics, self.turn, cx)) => self.on_udp(socket, busy, buf),
            () = changed(&mut self.network) => {
                self.next_scan = self.next_scan.min(self.last_scan + SCAN_PAUSE);
            }
            Some(event) = self.events.recv() => {
                self.on_event(event);
                for _ in 1..BATCH {
                    let Ok(event) = self.events.try_recv() else { break };
                    self.on_event(event);
                }
            }
            () = self.space.notified() => self.shared.lock().on_link_free(),
            Some(_) = self.tasks.join_next() => {}
            Some(_) = self.writers.join_next() => {}
            () = sleep_until(wakeup.into()) => {}
        }
    }

    fn on_udp(&mut self, socket: usize, ready: Ready, buf: &mut [u8]) {
        self.turn = socket + 1;
        let (number, udp) = match socket.checked_sub(self.udp.len()) {
            None => (None, &mut self.udp[socket]),
            Some(i) => {
                let (nic, udp) = &mut self.nics[i];
                (Some(nic.socket), udp)
            }
        };
        let remote = |addr| match number {
            None => Remote::Udp(addr),
            Some(socket) => Remote::UdpFrom { socket, addr },
        };
        match ready {
            Ready::Write => {
                udp.send_waiting();
                if udp.waiting.is_empty() {
                    self.shared.lock().on_link_free();
                }
            }
            Ready::Read => {
                let mut engine = self.shared.lock();
                for _ in 0..BATCH {
                    match udp.socket.try_recv_from(buf) {
                        Ok((len, from)) => {
                            engine.receive(remote(from), &buf[..len], self.shared.now());
                        }
                        // Windows reports that an earlier packet could not be delivered.
                        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                        Err(_) => break,
                    }
                }
            }
        }
    }

    /// Returns whether there is more to send.
    fn send(&mut self) -> bool {
        let mut batch = Vec::with_capacity(BATCH);
        for _ in 0..4 {
            let shared = self.shared.clone();
            let mut engine = shared.lock();
            let now = shared.now();
            let is_free = |to: &Remote| self.is_free(to);
            while batch.len() < BATCH
                && let Some(p) = engine.poll(now, is_free)
            {
                batch.push(p);
            }
            for r in engine.take_unused() {
                if let Remote::Stream { connection, .. } = r {
                    self.links.remove(&connection);
                }
            }
            while let Some(task) = engine.next_task() {
                self.start_task(task, &engine);
            }
            drop(engine);
            let more = batch.len() == BATCH;
            for (to, packet) in batch.drain(..) {
                self.send_packet(to, packet);
            }
            self.flush();
            if !more {
                return false;
            }
        }
        true
    }

    fn is_free(&self, to: &Remote) -> bool {
        match to {
            Remote::Udp(addr) => {
                self.udp.iter().all(|u| u.ipv4 != addr.is_ipv4() || u.waiting.is_empty())
            }
            Remote::UdpFrom { socket, .. } => {
                let nic = self.nics.iter().find(|(n, _)| n.socket == *socket);
                nic.is_none_or(|(_, u)| u.waiting.is_empty())
            }
            Remote::Stream { connection, .. } => {
                self.links.get(connection).is_none_or(|l| l.writer.capacity() >= BATCH)
            }
            Remote::Relayed { .. } => true,
        }
    }

    /// Packets for UDP are sent together, which is much faster.
    fn flush(&mut self) {
        let nics = self.nics.iter_mut().map(|(_, u)| u);
        self.udp.iter_mut().chain(nics).for_each(Udp::send_waiting);
    }

    /// Those for UDP wait until [`flush`](Self::flush) is called.
    fn send_packet(&mut self, to: Remote, packet: Vec<u8>) {
        match to {
            Remote::Udp(addr) => {
                if let Some(u) = self.udp.iter_mut().find(|u| u.ipv4 == addr.is_ipv4()) {
                    u.waiting.push_back((packet, addr));
                }
            }
            Remote::UdpFrom { socket, addr } => {
                if let Some((_, u)) = self.nics.iter_mut().find(|(n, _)| n.socket == socket) {
                    u.waiting.push_back((packet, addr));
                }
            }
            Remote::Stream { connection, .. } => {
                if let Some(l) = self.links.get(&connection) {
                    // Only packets that do not belong to a connection can find it full.
                    let _ = l.writer.try_send(packet);
                }
            }
            Remote::Relayed { .. } => {}
        }
    }

    fn start_task(&mut self, task: Task, engine: &Engine) {
        let sender = self.sender.clone();
        match task {
            Task::Resolve(relay) => {
                let hosts = engine.relay_hosts(relay);
                let families: Vec<_> = self.udp.iter().map(|u| u.ipv4).collect();
                self.tasks.spawn(async move {
                    let mut addrs = Vec::new();
                    for host in &hosts {
                        if let Ok(Ok(found)) = timeout(TASK_TIMEOUT, lookup_host(host)).await {
                            let usable = found.filter(|a| families.contains(&a.is_ipv4()));
                            addrs.extend(usable.map(|a| (a, host.clone())));
                        }
                    }
                    let _ = sender.send(Event::Resolved(relay, addrs)).await;
                });
            }
            Task::ConnectTcp(owner, addr) => {
                let local = self.tcp_local.iter().find(|l| l.is_ipv4() == addr.is_ipv4());
                let local = local.copied();
                self.tasks.spawn(async move {
                    let event = match timeout(TASK_TIMEOUT, connect_tcp(addr, local)).await {
                        Ok(Ok(stream)) => Event::Connected(owner, Stream::Tcp(stream), addr),
                        _ => Event::NotConnected(owner),
                    };
                    let _ = sender.send(event).await;
                });
            }
            Task::OpenPort(relay, packet) => {
                let ip = self.tcp_local.iter().map(SocketAddr::ip);
                let ip = ip.into_iter().find(|ip| ip.is_ipv4() == relay.is_ipv4());
                let local = SocketAddr::new(ip.unwrap_or_else(|| any(relay.is_ipv4())), 0);
                self.tasks.spawn(async move {
                    let open = connect_tcp(relay, Some(local));
                    let Ok(Ok(mut stream)) = timeout(TASK_TIMEOUT, open).await else { return };
                    let Ok(local) = stream.local_addr() else { return };
                    let _ = sender.send(Event::PortOpened(local)).await;
                    if let Ok(bytes) = Framing::Tcp.encode([packet]) {
                        let _ = stream.write_all(&bytes).await;
                    }
                    // As long as it is there, the port is not given to others.
                    sleep(PUNCH_TIME).await;
                });
            }
            Task::Punch(owner, local, to) => {
                self.tasks.spawn(async move {
                    if let Ok(stream) = timeout(PUNCH_TIME, punch(local, to)).await {
                        let _ = sender.send(Event::Connected(owner, Stream::Tcp(stream), to)).await;
                    }
                });
            }
            Task::ConnectWebSocket(owner, addr) => {
                // From another port than for TCP, because that may be in use for this address.
                let local = self.tcp_local.iter().find(|l| l.is_ipv4() == addr.is_ipv4());
                let local = local.map(|l| SocketAddr::new(l.ip(), 0));
                let host = self.hosts.get(&addr).cloned().unwrap_or_else(|| addr.to_string());
                self.tasks.spawn(async move {
                    let open = async {
                        let stream = connect_tcp(addr, local).await?;
                        stream.set_nodelay(true)?;
                        websocket::open(stream, &host).await
                    };
                    let event = match timeout(TASK_TIMEOUT, open).await {
                        Ok(Ok((stream, received))) => {
                            let stream = Stream::WebSocket(Box::new(stream), received);
                            Event::Connected(owner, stream, addr)
                        }
                        _ => Event::NotConnected(owner),
                    };
                    let _ = sender.send(event).await;
                });
            }
            Task::SendFromNewPorts(to, packets) => {
                let Some(addr) = to.addr() else { return };
                for packet in packets {
                    // Closing it at once is fine, because the answer arrives elsewhere.
                    if let Ok(socket) = self.new_port(&to) {
                        let _ = socket.send_to(&packet, addr);
                    }
                }
            }
            Task::ConnectByProxy(owner, proxy, host) => {
                let local = self.tcp_local.iter().map(|l| SocketAddr::new(l.ip(), 0));
                let local: Vec<_> = local.collect();
                self.tasks.spawn(async move {
                    let open = async {
                        let stream = proxy.connect(&host, &local).await?;
                        let addr = stream.peer_addr()?;
                        let (stream, received) = websocket::open(stream, &host).await?;
                        io::Result::Ok((Stream::WebSocket(Box::new(stream), received), addr))
                    };
                    let event = match timeout(TASK_TIMEOUT, open).await {
                        Ok(Ok((stream, addr))) => Event::Connected(owner, stream, addr),
                        _ => Event::NotConnected(owner),
                    };
                    let _ = sender.send(event).await;
                });
            }
        }
    }

    /// A socket like the one for sending there, but with another port. It is not one of the
    /// runtime, because those cannot send at once.
    fn new_port(&self, to: &Remote) -> io::Result<std::net::UdpSocket> {
        let find = |s| self.nics.iter().find(|(n, _)| n.socket == s).map(|(n, _)| n);
        if let Some(nic) = to.socket().and_then(find) {
            let all = interfaces()?;
            let interface = all.iter().find(|i| i.name == nic.name);
            return udp(SocketAddr::new(nic.addr.ip(), 0), interface);
        }
        let ipv4 = to.addr().is_some_and(|a| a.is_ipv4());
        let usual = self.udp.iter().find(|u| u.ipv4 == ipv4).ok_or(io::ErrorKind::NotFound)?;
        udp(SocketAddr::new(usual.socket.local_addr()?.ip(), 0), None)
    }

    /// Starts using a connection. Without an owner, somebody else has made it.
    fn add_link(&mut self, owner: Option<Owner>, stream: Stream, addr: SocketAddr) {
        let now = self.shared.now();
        let id = self.next_link;
        self.next_link += 1;
        let remote = Remote::Stream { addr, connection: id };
        let wanted = match owner {
            Some(owner) => self.shared.lock().on_tcp_connected(owner, remote, now),
            None => self.shared.lock().on_tcp_accepted(remote, now),
        };
        if !wanted {
            return;
        }
        let tcp = match &stream {
            Stream::Tcp(s) => s,
            Stream::WebSocket(s, _) => s.get_ref().0,
        };
        let _ = tcp.set_nodelay(true);
        let local = tcp.local_addr().ok().map(|a| a.ip().to_canonical());
        let (writer, queue) = mpsc::channel(WRITE_QUEUE);
        let reader = match stream {
            Stream::Tcp(s) => {
                let (r, w) = s.into_split();
                self.start_link(id, r, w, Framing::Tcp, Vec::new(), queue)
            }
            Stream::WebSocket(s, received) => {
                let (r, w) = split(*s);
                self.start_link(id, r, w, Framing::WebSocket(Side::Client), received, queue)
            }
        };
        self.links.insert(id, Link { remote, local, writer, reader });
    }

    fn start_link(
        &mut self,
        id: u64,
        reader: impl AsyncRead + Unpin + Send + 'static,
        writer: impl AsyncWrite + Unpin + Send + 'static,
        framing: Framing,
        received: Vec<u8>,
        queue: mpsc::Receiver<Vec<u8>>,
    ) -> AbortHandle {
        let (space, events) = (self.space.clone(), self.sender.clone());
        self.writers.spawn(write(id, writer, framing, queue, space, events.clone()));
        tokio::spawn(async move {
            read(id, reader, framing, received, &events).await;
            let _ = events.send(Event::Disconnected(id)).await;
        })
        .abort_handle()
    }

    fn on_event(&mut self, event: Event) {
        let now = self.shared.now();
        match event {
            Event::Resolved(relay, found) => {
                let addrs = found.iter().map(|(a, _)| *a).collect();
                self.hosts.extend(found);
                self.shared.lock().on_resolved(relay, addrs, now);
            }
            Event::Connected(owner, stream, addr) => self.add_link(Some(owner), stream, addr),
            Event::PortOpened(local) => self.shared.lock().on_port_opened(local),
            Event::NotConnected(owner) => self.shared.lock().on_tcp_failed(owner, now),
            Event::Scanned(all) => {
                self.is_scanning = false;
                if let Ok(all) = all {
                    self.on_scanned(&all);
                }
            }
            Event::Accepted(stream, addr) => self.add_link(None, Stream::Tcp(stream), addr),
            Event::Packet(id, packet) => {
                // It may have been closed with packets still waiting here.
                if let Some(l) = self.links.get(&id) {
                    self.shared.lock().receive(l.remote, &packet, now);
                }
            }
            Event::Disconnected(id) => {
                if let Some(l) = self.links.remove(&id) {
                    self.shared.lock().on_disconnected(&l.remote, now);
                }
            }
        }
    }
}

async fn accept(listener: TcpListener, events: mpsc::Sender<Event>) {
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                if events.send(Event::Accepted(stream, addr)).await.is_err() {
                    return;
                }
            }
            // Perhaps too many files are open.
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Which of the sockets can be used, where those of interfaces have the higher numbers.
fn poll_sockets(
    udp: &[Udp],
    nics: &[(Nic, Udp)],
    turn: usize,
    cx: &mut Context<'_>,
) -> Poll<(usize, Ready)> {
    let count = udp.len() + nics.len();
    for i in (0..count).map(|i| (turn + i) % count) {
        let socket = udp.get(i).unwrap_or_else(|| &nics[i - udp.len()].1);
        if let Poll::Ready(ready) = socket.poll_ready(cx) {
            return Poll::Ready((i, ready));
        }
    }
    Poll::Pending
}

enum Ready {
    Read,
    Write,
}

/// Waits until the system reports a change of the network.
async fn changed(network: &mut Option<watch::Receiver<()>>) {
    if let Some(n) = network
        && n.changed().await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

/// Addresses that only work together with an interface are not in the list of all.
fn is_scoped(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

/// With a local address, others can use the same port at the same time. This is needed
/// for connecting to a node behind a NAT over TCP, which must be done from the port that
/// is connected to the relay.
pub async fn connect_tcp(addr: SocketAddr, local: Option<SocketAddr>) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    if let Some(local) = local {
        socket.set_reuseaddr(true)?;
        #[cfg(unix)]
        socket.set_reuseport(true)?;
        socket.bind(local)?;
    }
    socket.connect(addr).await
}

fn any(ipv4: bool) -> IpAddr {
    if ipv4 { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() }
}

/// Connects to a node that does the same in the other direction, so that the NATs of both think
/// that it was their node who started. Never ends without success.
async fn punch(local: SocketAddr, to: SocketAddr) -> TcpStream {
    loop {
        // The system repeats its packets less and less often, so it is better to start again. If
        // the other side is not ready yet, its NAT may refuse the connection.
        if let Ok(Ok(stream)) = timeout(PUNCH_AGAIN, connect_tcp(to, Some(local))).await {
            return stream;
        }
        // If both always waited equally long, they could miss each other every time.
        let more = random_u64().unwrap_or(0) % PUNCH_PAUSE.as_millis() as u64;
        sleep(PUNCH_PAUSE + Duration::from_millis(more)).await;
    }
}

/// Reads packets until the connection ends.
async fn read(
    id: u64,
    mut reader: impl AsyncRead + Unpin,
    framing: Framing,
    received: Vec<u8>,
    events: &mpsc::Sender<Event>,
) {
    let mut decoder = framing.decoder();
    let mut buf = vec![0; 64 * 1024];
    let mut result = decoder.push(&received);
    loop {
        while let Ok(Some(packet)) = decoder.next_packet() {
            if events.send(Event::Packet(id, packet)).await.is_err() {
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

async fn write(
    id: u64,
    mut writer: impl AsyncWrite + Unpin,
    framing: Framing,
    mut queue: mpsc::Receiver<Vec<u8>>,
    space: Arc<Notify>,
    events: mpsc::Sender<Event>,
) {
    let mut packets = Vec::with_capacity(BATCH);
    while queue.recv_many(&mut packets, BATCH).await > 0 {
        space.notify_one();
        let Ok(bytes) = framing.encode(packets.drain(..)) else { break };
        let write = async {
            writer.write_all(&bytes).await?;
            writer.flush().await
        };
        if !matches!(timeout(WRITE_TIMEOUT, write).await, Ok(Ok(()))) {
            // Nothing more can be sent. Without this, closing could take forever.
            drop(queue);
            let _ = events.send(Event::Disconnected(id)).await;
            return;
        }
    }
    let _ = timeout(WRITE_TIMEOUT, writer.shutdown()).await;
}

#[cfg(test)]
mod tests {
    use plymesh_proto::identity::SecretKey;

    use super::*;
    use crate::engine::Options;
    use crate::transport::{Codes, Settings};

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn driver(single_interface: bool, udp: IpAddr) -> Driver {
        let options = Options {
            key: Arc::new(SecretKey::generate().unwrap()),
            protocols: Vec::new(),
            filter: Arc::new(|_, _| true),
            relays: Vec::new(),
            guests: false,
            proxy: None,
            relay_only: false,
            settings: Settings::default(),
            codes: Codes::default(),
        };
        let engine = Engine::new(options, Duration::ZERO).unwrap();
        let sockets = vec![bind((udp, 0).into()).unwrap()];
        let start = Instant::now();
        let new = Driver::new(engine, start, sockets, vec![], vec![], single_interface);
        let mut driver = new.unwrap().0;
        // Whatever this computer really has.
        driver.nics.clear();
        driver
    }

    /// Run it on two computers at the same time, with `LOCAL` and `TO` as the addresses with
    /// ports of this and the other one. Neither of them accepts connections.
    #[tokio::test]
    #[ignore = "needs two computers"]
    async fn computers_connect_to_each_other_at_the_same_time() {
        let addr = |name| std::env::var(name).unwrap().parse::<SocketAddr>().unwrap();
        let (local, to) = (addr("LOCAL"), addr("TO"));
        let started = Instant::now();
        let mut stream = timeout(PUNCH_TIME, punch(local, to)).await.unwrap();
        println!("after {:?}", started.elapsed());
        assert_eq!((stream.local_addr().unwrap(), stream.peer_addr().unwrap()), (local, to));
        stream.write_all(b"hello").await.unwrap();
        let mut answer = [0; 5];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"hello");
    }

    /// Interfaces that can be used on every computer, and the real default one, if any.
    fn fake_interfaces() -> Vec<Interface> {
        let real = interfaces().unwrap().into_iter();
        let mut all: Vec<_> = real
            .filter(|i| default_source(true).is_some_and(|ip| i.has_ip(ip)))
            .map(|i| Interface { is_physical: true, ..i })
            .collect();
        while all.len() < 2 {
            let name = format!("test{}", all.len());
            let networks = vec![(LOCAL, 8)];
            all.push(Interface { name, networks, is_physical: true, ..Interface::default() });
        }
        all
    }

    #[tokio::test]
    async fn interfaces_have_their_own_sockets() {
        let mut d = driver(false, Ipv4Addr::UNSPECIFIED.into());
        let all = fake_interfaces();
        d.update_nics(&all);
        assert_eq!(d.nics.len(), 2);
        let nic = d.nics.iter().find(|(n, _)| n.addr.ip() == LOCAL).unwrap().0.clone();
        // A packet in both directions.
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let to = Remote::UdpFrom { socket: nic.socket, addr: peer.local_addr().unwrap() };
        assert!(d.is_free(&to));
        // Until the runtime has looked at a new socket, it seems busy.
        for (_, u) in &d.nics {
            u.socket.writable().await.unwrap();
        }
        d.send_packet(to, b"hello".to_vec());
        d.flush();
        let mut buf = [0; 10];
        let received = timeout(Duration::from_secs(5), peer.recv_from(&mut buf));
        assert_eq!(received.await.expect("lost").unwrap(), (5, nic.addr));
        peer.send_to(b"hello", nic.addr).await.unwrap();
        let (i, ready) = poll_fn(|cx| poll_sockets(&d.udp, &d.nics, d.turn, cx)).await;
        assert!(matches!(ready, Ready::Read) && d.nics[i - 1].0 == nic);
        d.on_udp(i, ready, &mut buf);
        // The others come first next time.
        assert_eq!(d.turn, i + 1);

        // Nothing changes as long as the interfaces stay.
        let sockets = |d: &Driver| d.nics.iter().map(|(n, _)| n.socket).collect::<Vec<_>>();
        let before = sockets(&d);
        d.update_nics(&all);
        assert_eq!(sockets(&d), before);
        // One was unplugged and comes back.
        let (left, gone): (Vec<_>, Vec<_>) = all.iter().cloned().partition(|i| i.has_ip(LOCAL));
        if !gone.is_empty() {
            d.update_nics(&gone);
            assert!(d.nics.len() == 1 && d.nics[0].0.addr.ip() != LOCAL);
            d.send_packet(to, b"dropped".to_vec());
        }
        d.update_nics(&[]);
        assert!(d.nics.is_empty() && !left.is_empty());
        d.update_nics(&all);
        assert!(d.nics.len() == 2 && sockets(&d).iter().all(|s| !before.contains(s)));
    }

    #[tokio::test]
    async fn packets_can_be_sent_from_new_ports() {
        let mut d = driver(false, Ipv4Addr::UNSPECIFIED.into());
        d.update_nics(&fake_interfaces());
        let nic = d.nics.iter().find(|(n, _)| n.addr.ip() == LOCAL).unwrap().0.clone();
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let addr = peer.local_addr().unwrap();
        let usual = d.udp[0].socket.local_addr().unwrap().port();
        for to in [Remote::Udp(addr), Remote::UdpFrom { socket: nic.socket, addr }] {
            let packets = vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()];
            let shared = d.shared.clone();
            d.start_task(Task::SendFromNewPorts(to, packets), &shared.lock());
            let mut ports = vec![usual, nic.addr.port()];
            for _ in 0..3 {
                let mut buf = [0; 9];
                let received = timeout(Duration::from_secs(5), peer.recv_from(&mut buf));
                let (len, from) = received.await.unwrap().unwrap();
                assert_eq!((len, from.ip()), (1, LOCAL));
                ports.push(from.port());
            }
            ports.sort();
            ports.dedup();
            assert_eq!(ports.len(), 5);
        }
        // Without a suitable socket, nothing happens.
        let ipv6 = Remote::Udp((Ipv6Addr::LOCALHOST, 9).into());
        assert!(d.new_port(&ipv6).is_err());
    }

    #[tokio::test]
    async fn one_socket_is_enough_if_the_application_says_so() {
        for mut d in [driver(true, Ipv4Addr::UNSPECIFIED.into()), driver(false, LOCAL)] {
            d.update_nics(&fake_interfaces());
            assert!(d.nics.is_empty());
        }
    }

    #[tokio::test]
    async fn tcp_connections_end_with_their_address() {
        let mut d = driver(false, Ipv4Addr::UNSPECIFIED.into());
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        for _ in 0..2 {
            let stream = TcpStream::connect(addr).await.unwrap();
            d.add_link(None, Stream::Tcp(stream), addr);
        }
        scan(&mut d).await;
        assert_eq!(d.links.len(), 2);
        // An address that this computer does not have.
        d.links.get_mut(&0).unwrap().local = Some(Ipv4Addr::new(203, 0, 113, 1).into());
        scan(&mut d).await;
        assert_eq!(d.links.keys().collect::<Vec<_>>(), [&1]);
    }

    /// Two at once, of which the second has to wait.
    async fn scan(d: &mut Driver) {
        d.scan();
        d.scan();
        assert!(d.next_scan <= Instant::now() + SCAN_PAUSE && d.tasks.len() == 1);
        loop {
            let event = timeout(Duration::from_secs(5), d.events.recv()).await.unwrap().unwrap();
            let is_scan = matches!(event, Event::Scanned(_));
            d.on_event(event);
            if is_scan {
                break;
            }
        }
        d.tasks.join_next().await;
        assert!(!d.is_scanning);
    }
}

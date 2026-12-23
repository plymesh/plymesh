//! Connects the [`Engine`] to sockets.
//!
//! One task owns the UDP sockets. Each TCP connection has a task that reads and one that
//! writes.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use plymesh_proto::carrier::{FrameDecoder, Remote, encode_frame};
use plymesh_proto::{MAX_DATAGRAM, Time};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket, lookup_host};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{sleep_until, timeout};

use crate::engine::Engine;
use crate::relay::Task;

/// Packets handled before looking at other sockets.
const BATCH: usize = 32;
/// Packets waiting for one TCP connection. As long as half of this is free, a batch fits.
const WRITE_QUEUE: usize = 2 * BATCH;
const SOCKET_BUFFER: usize = 4 << 20;
/// For finding the addresses of a relay or connecting to it.
const TASK_TIMEOUT: Duration = Duration::from_secs(10);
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
    Resolved(u64, Vec<SocketAddr>),
    Connected(u64, TcpStream, SocketAddr),
    Packet(u64, Vec<u8>),
    Disconnected(u64),
}

struct Link {
    remote: Remote,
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
    /// What the system did not take yet.
    waiting: VecDeque<(Vec<u8>, SocketAddr)>,
}

impl Udp {
    fn send(&mut self, packet: Vec<u8>, to: SocketAddr) {
        if self.waiting.is_empty() && !self.try_send(&packet, to) {
            self.waiting.push_back((packet, to));
        } else if !self.waiting.is_empty() {
            self.waiting.push_back((packet, to));
        }
    }

    /// Returns `false` if the socket is busy.
    fn try_send(&self, packet: &[u8], to: SocketAddr) -> bool {
        // After other errors the packet counts as lost.
        !matches!(self.socket.try_send_to(packet, to), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    }

    fn send_waiting(&mut self) {
        while let Some((packet, to)) = self.waiting.pop_front() {
            if !self.try_send(&packet, to) {
                return self.waiting.push_front((packet, to));
            }
        }
    }
}

pub fn bind(addr: SocketAddr) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    // The system may grant less, which costs packets only under bursts.
    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = s.set_send_buffer_size(SOCKET_BUFFER);
    s.bind(&addr.into())?;
    UdpSocket::from_std(s.into())
}

/// Any port, with IPv6 only if the system has it.
pub fn bind_default() -> io::Result<Vec<UdpSocket>> {
    let mut out = vec![bind((Ipv4Addr::UNSPECIFIED, 0).into())?];
    out.extend(bind((Ipv6Addr::UNSPECIFIED, 0).into()));
    Ok(out)
}

pub struct Driver {
    shared: Arc<Shared>,
    udp: Vec<Udp>,
    /// Where TCP connections start from.
    tcp_local: Vec<SocketAddr>,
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
        self.shared.finished.send_replace(true);
    }
}

impl Driver {
    pub fn new(
        engine: Engine,
        start: Instant,
        sockets: Vec<UdpSocket>,
        tcp_local: Vec<SocketAddr>,
    ) -> io::Result<(Self, Arc<Shared>)> {
        let shared = Arc::new(Shared {
            engine: Mutex::new(engine),
            changed: Notify::new(),
            start,
            finished: watch::Sender::new(false),
        });
        let udp = sockets.into_iter().map(|socket| {
            let ipv4 = socket.local_addr()?.is_ipv4();
            Ok(Udp { socket, ipv4, waiting: VecDeque::new() })
        });
        let (sender, events) = mpsc::channel(1024);
        let driver = Self {
            shared: shared.clone(),
            udp: udp.collect::<io::Result<_>>()?,
            tcp_local,
            links: HashMap::new(),
            next_link: 0,
            tasks: JoinSet::new(),
            writers: JoinSet::new(),
            events,
            sender,
            space: Arc::new(Notify::new()),
        };
        Ok((driver, shared))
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
    }

    /// Sends everything that is due, then waits until something happens.
    async fn step(&mut self, buf: &mut [u8], until: Option<Instant>) {
        let more = self.send();
        let wakeup = match more {
            true => Instant::now(),
            false => {
                let at = self.shared.start + self.shared.lock().next_wakeup();
                until.map_or(at, |end| at.min(end))
            }
        };
        tokio::select! {
            () = self.shared.changed.notified() => {}
            busy = ready(self.udp.first()) => self.on_udp(0, busy, buf),
            busy = ready(self.udp.get(1)) => self.on_udp(1, busy, buf),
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
        let udp = &mut self.udp[socket];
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
                            engine.receive(Remote::Udp(from), &buf[..len], self.shared.now());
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
            while let Some((relay, task)) = engine.next_task() {
                let hosts = engine.relay_hosts(relay);
                self.start_task(relay, task, hosts);
            }
            drop(engine);
            let more = batch.len() == BATCH;
            for (to, packet) in batch.drain(..) {
                self.send_packet(to, packet);
            }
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
            Remote::Stream { connection, .. } => {
                self.links.get(connection).is_none_or(|l| l.writer.capacity() >= BATCH)
            }
            Remote::Relayed { .. } => true,
        }
    }

    fn send_packet(&mut self, to: Remote, packet: Vec<u8>) {
        match to {
            Remote::Udp(addr) => {
                if let Some(u) = self.udp.iter_mut().find(|u| u.ipv4 == addr.is_ipv4()) {
                    u.send(packet, addr);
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

    fn start_task(&mut self, relay: u64, task: Task, hosts: Vec<String>) {
        let sender = self.sender.clone();
        match task {
            Task::Resolve => {
                let families: Vec<_> = self.udp.iter().map(|u| u.ipv4).collect();
                self.tasks.spawn(async move {
                    let mut addrs = Vec::new();
                    for host in &hosts {
                        if let Ok(Ok(found)) = timeout(TASK_TIMEOUT, lookup_host(host)).await {
                            addrs.extend(found.filter(|a| families.contains(&a.is_ipv4())));
                        }
                    }
                    let _ = sender.send(Event::Resolved(relay, addrs)).await;
                });
            }
            Task::ConnectTcp(addr) => {
                let local = self.tcp_local.iter().find(|l| l.is_ipv4() == addr.is_ipv4());
                let local = local.copied();
                self.tasks.spawn(async move {
                    if let Ok(Ok(stream)) = timeout(TASK_TIMEOUT, connect_tcp(addr, local)).await {
                        let _ = sender.send(Event::Connected(relay, stream, addr)).await;
                    }
                });
            }
        }
    }

    fn on_event(&mut self, event: Event) {
        let now = self.shared.now();
        match event {
            Event::Resolved(relay, addrs) => self.shared.lock().on_resolved(relay, addrs, now),
            Event::Connected(relay, stream, addr) => {
                let id = self.next_link;
                self.next_link += 1;
                let remote = Remote::Stream { addr, connection: id };
                let _ = stream.set_nodelay(true);
                let (read_half, write_half) = stream.into_split();
                let (writer, queue) = mpsc::channel(WRITE_QUEUE);
                let space = self.space.clone();
                self.writers.spawn(write(id, write_half, queue, space, self.sender.clone()));
                let reader = tokio::spawn(read(id, read_half, self.sender.clone())).abort_handle();
                let link = Link { remote, writer, reader };
                if self.shared.lock().on_tcp_connected(relay, remote, now) {
                    self.links.insert(id, link);
                }
            }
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

enum Ready {
    Read,
    Write,
}

async fn ready(udp: Option<&Udp>) -> Ready {
    let Some(udp) = udp else { return std::future::pending().await };
    if udp.waiting.is_empty() {
        let _ = udp.socket.readable().await;
        return Ready::Read;
    }
    tokio::select! {
        _ = udp.socket.readable() => Ready::Read,
        _ = udp.socket.writable() => Ready::Write,
    }
}

/// With a local address, others can use the same port at the same time. This is needed
/// for connecting to a node behind a NAT over TCP, which must be done from the port that
/// is connected to the relay.
async fn connect_tcp(addr: SocketAddr, local: Option<SocketAddr>) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    if let Some(local) = local {
        socket.set_reuseaddr(true)?;
        #[cfg(unix)]
        socket.set_reuseport(true)?;
        socket.bind(local)?;
    }
    socket.connect(addr).await
}

async fn read(id: u64, mut stream: OwnedReadHalf, events: mpsc::Sender<Event>) {
    let mut decoder = FrameDecoder::default();
    let mut buf = vec![0; 64 * 1024];
    while let Ok(len @ 1..) = stream.read(&mut buf).await {
        decoder.push(&buf[..len]);
        loop {
            match decoder.next_packet() {
                Ok(Some(packet)) => {
                    if events.send(Event::Packet(id, packet)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(_) => return drop(events.send(Event::Disconnected(id)).await),
            }
        }
    }
    let _ = events.send(Event::Disconnected(id)).await;
}

async fn write(
    id: u64,
    mut stream: OwnedWriteHalf,
    mut queue: mpsc::Receiver<Vec<u8>>,
    space: Arc<Notify>,
    events: mpsc::Sender<Event>,
) {
    let mut packets = Vec::with_capacity(BATCH);
    while queue.recv_many(&mut packets, BATCH).await > 0 {
        space.notify_one();
        let bytes: Vec<u8> =
            packets.drain(..).filter_map(|p| encode_frame(&p).ok()).flatten().collect();
        if !matches!(timeout(WRITE_TIMEOUT, stream.write_all(&bytes)).await, Ok(Ok(()))) {
            // Nothing more can be sent. Without this, closing could take forever.
            drop(queue);
            let _ = events.send(Event::Disconnected(id)).await;
            return;
        }
    }
    let _ = stream.shutdown().await;
}

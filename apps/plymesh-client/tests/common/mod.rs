//! Computers with clients that form networks, and the program that manages these, in one process
//! but with the sockets of the system.

#![allow(dead_code)]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use plymesh_client::client::{Client, Local};
use plymesh_client::config::Config;
use plymesh_client::forward::{self, Service};
use plymesh_client::interface::Interfaces;
use plymesh_client_commands::own::Own;
use plymesh_client_commands::status::{NetworkStatus, RouteStatus};
use plymesh_client_commands::{Command, Reply};
use plymesh_control::commands as control;
use plymesh_control::control::{PROGRAM, Running};
use plymesh_control::events::Event;
use plymesh_control::network::KeyKind;
use plymesh_relay::server::Server;
use plymesh_relay::state::StateDir;
use plymesh_system::commands::Running as Commands;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::sleep;

pub const PATIENCE: Duration = Duration::from_secs(30);

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("plymesh-nt-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A computer with a client.
pub struct Computer {
    pub dir: TempDir,
    client: Option<Client>,
    interfaces: Interfaces,
    /// For a network that is large already with few computers.
    is_large: bool,
}

/// Then connections that are not used end in such a network.
pub const IDLE: Duration = Duration::from_secs(2);

impl Computer {
    pub async fn new(config: &str) -> Self {
        Self::with(config, Interfaces::None).await
    }

    pub async fn with(config: &str, interfaces: Interfaces) -> Self {
        let this = Self { dir: TempDir::new(), client: None, interfaces, is_large: false };
        this.started(config).await
    }

    /// It thinks that a network with two others is large.
    pub async fn in_large(interfaces: Interfaces) -> Self {
        let this = Self { dir: TempDir::new(), client: None, interfaces, is_large: true };
        this.started("").await
    }

    async fn started(mut self, config: &str) -> Self {
        self.configure(config);
        self.start().await;
        self
    }

    pub fn configure(&self, config: &str) {
        fs::write(self.dir.0.join("config.toml"), config).unwrap();
    }

    pub async fn start(&mut self) {
        let mut config = Config::load(&self.dir.0).unwrap();
        if self.is_large {
            (config.many, config.idle) = (2, IDLE);
        }
        let interfaces = self.interfaces.clone();
        let client = Client::start_with(&self.dir.0, &config, Local::Tcp, interfaces).await;
        self.client = Some(client.unwrap());
    }

    pub async fn stop(&mut self) {
        self.client.take().unwrap().stop().await;
    }

    pub fn address(&self) -> plymesh::NodeAddr {
        self.client.as_ref().unwrap().address()
    }

    pub fn own(&self) -> Own {
        Own::load(&self.dir.0).unwrap()
    }

    pub async fn ask(&self, command: Command) -> Result<Reply, String> {
        self.own().ask(command).await.map_err(|e| e.to_string())
    }

    pub async fn join(&self, code: &str, computer: &str) -> Result<String, String> {
        let (code, computer) = (code.into(), Some(computer.into()));
        let command =
            Command::Join { code, computer, name: None, credential: None, deny_incoming: false };
        self.ask(command).await.map(|r| r.text.unwrap())
    }

    pub async fn leave(&self) -> Result<Reply, String> {
        self.ask(Command::LeaveNetwork { network: None }).await
    }

    pub async fn offer(&self, subnet: &str, stop: bool) -> Result<Reply, String> {
        self.ask(Command::OfferSubnet { subnet: subnet.into(), network: None, stop }).await
    }

    pub async fn use_subnet(&self, subnet: &str, stop: bool) -> Result<Reply, String> {
        let (network, through) = (None, None);
        self.ask(Command::UseSubnet { subnet: subnet.into(), network, through, stop }).await
    }

    /// The same as `f` says about the routes.
    pub async fn sees_route(&self, what: &str, f: impl Fn(&[RouteStatus]) -> bool) {
        self.sees_network(what, |n| f(&n.routes)).await;
    }

    pub async fn sees_network(&self, what: &str, f: impl Fn(&NetworkStatus) -> bool) {
        let end = Instant::now() + 2 * PATIENCE;
        loop {
            let network = self.network().await;
            if f(&network) {
                return;
            }
            assert!(Instant::now() < end, "not {what}: {network:?}");
            sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn network(&self) -> NetworkStatus {
        self.ask(Command::Networks).await.unwrap().networks.remove(0)
    }

    /// The names of the nodes that can be reached.
    pub async fn online(&self) -> Vec<String> {
        let peers = self.ask(Command::Status).await.unwrap().peers;
        peers.into_iter().filter(|p| p.route.is_some()).map(|p| p.name).collect()
    }

    pub async fn sees(&self, expected: &[&str]) {
        self.sees_within(expected, PATIENCE).await;
    }

    pub async fn sees_within(&self, expected: &[&str], patience: Duration) {
        let end = Instant::now() + patience;
        loop {
            let online = self.online().await;
            if online == expected {
                return;
            }
            assert!(Instant::now() < end, "{online:?} instead of {expected:?}");
            sleep(Duration::from_millis(20)).await;
        }
    }
}

/// The program that manages the network `home`.
pub struct Control {
    pub dir: TempDir,
    running: Option<Running>,
}

impl Control {
    pub async fn new(config: &str) -> Self {
        let mut this = Self { dir: TempDir::new(), running: None };
        fs::write(this.dir.0.join("config.toml"), config).unwrap();
        this.start().await;
        this.create("home").await;
        this
    }

    pub async fn start(&mut self) {
        let config = plymesh_control::config::Config::load(&self.dir.0).unwrap();
        self.running = Some(Running::start(&self.dir.0, &config, Local::Tcp).await.unwrap());
    }

    pub async fn stop(&mut self) {
        self.running.take().unwrap().stop().await;
    }

    pub async fn ask(&self, command: control::Command) -> Result<control::Reply, String> {
        let commands = Commands::load(&self.dir.0, PROGRAM).unwrap();
        let request = control::Request { own: commands.secret.clone(), command };
        let reply: control::Reply = commands.ask(&request, |_| true).await.unwrap();
        match reply.error {
            Some(error) => Err(error.text),
            None => Ok(reply),
        }
    }

    pub async fn create(&self, name: &str) {
        let command = control::Command::CreateNetwork { name: name.into(), range: None };
        self.ask(command).await.unwrap();
    }

    pub async fn status(&self) -> control::NetworkStatus {
        self.ask(control::Command::Status).await.unwrap().networks.remove(0)
    }

    /// What was done, and by whom.
    pub async fn events(&self) -> Vec<Event> {
        let command = control::Command::Events { count: 100 };
        let mut all = self.ask(command).await.unwrap().events;
        all.reverse();
        all
    }

    pub async fn sees(&self, what: &str, f: impl Fn(&control::NetworkStatus) -> bool) {
        let end = Instant::now() + 2 * PATIENCE;
        loop {
            let status = self.status().await;
            if f(&status) {
                return;
            }
            assert!(Instant::now() < end, "not {what}: {status:?}");
            sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn sees_request(&self, member: &str) {
        let is_it = |r: &control::RouteStatus| r.member == member && !r.is_approved;
        self.sees("a request", |n| n.routes.iter().any(is_it)).await;
    }

    pub async fn try_code(&self, kind: KeyKind) -> Result<String, String> {
        let command = control::Command::CreateKey { network: "home".into(), kind };
        self.ask(command).await.map(|r| r.text.unwrap())
    }

    /// A code that all computers can use.
    pub async fn code(&self) -> String {
        self.try_code(KeyKind::default()).await.unwrap()
    }

    pub async fn remove(&self, member: &str) -> Result<control::Reply, String> {
        let (network, member) = ("home".into(), member.into());
        self.ask(control::Command::RemoveMember { network, member }).await
    }

    pub async fn approve_subnet(
        &self,
        member: &str,
        subnet: &str,
        stop: bool,
    ) -> Result<control::Reply, String> {
        let (network, member, subnet) = ("home".into(), member.into(), subnet.into());
        self.ask(control::Command::ApproveSubnet { network, member, subnet, stop }).await
    }

    pub async fn approve(&self, computer: &str, is_approved: bool) {
        let (network, computer) = ("home".into(), computer.into());
        let command = control::Command::Approve { network, computer, is_approved };
        self.ask(command).await.unwrap();
    }

    /// Returns what the user should know.
    pub async fn add_relay(&self, address: &str, token: Option<&str>) -> Vec<String> {
        let (address, token) = (address.into(), token.map(Into::into));
        let command = control::Command::AddRelay { network: "home".into(), address, token };
        let notes = self.ask(command).await.unwrap().notes;
        notes.into_iter().map(|n| n.text).collect()
    }

    pub async fn remove_relay(&self, relay: &str, force: bool) -> Result<control::Reply, String> {
        let (network, relay) = ("home".into(), relay.into());
        self.ask(control::Command::RemoveRelay { network, relay, force }).await
    }
}

/// A network of `a`, `b` and `c`.
pub async fn three(config: &str) -> ([Computer; 3], Control) {
    let control = Control::new(config).await;
    (add_three(&control, config).await, control)
}

pub async fn add_three(control: &Control, config: &str) -> [Computer; 3] {
    let new = || Computer::new(config);
    let ([a, b, c], code) =
        tokio::join!(async { <[_; 3]>::from(tokio::join!(new(), new(), new())) }, control.code());
    for (computer, name) in [(&a, "a"), (&b, "b"), (&c, "c")] {
        assert_eq!(computer.join(&code, name).await.unwrap(), format!("{name}.home"));
    }
    tokio::join!(
        a.sees(&["b.home", "c.home"]),
        b.sees(&["a.home", "c.home"]),
        c.sees(&["a.home", "b.home"])
    );
    [a, b, c]
}

/// A service that sends back what it gets, as `echo`.
pub async fn echo() -> Service {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service = format!("echo={}", server.local_addr().unwrap()).parse().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = server.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    service
}

/// Uses it on `from`.
pub async fn use_echo(from: &Computer, node: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let own = from.own();
    let forward = forward::forward(&own, listener, node.into(), "echo".into()).await?;
    let work = async {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(b"hello").await?;
        let mut answer = [0; 5];
        stream.read_exact(&mut answer).await?;
        assert_eq!(&answer, b"hello");
        Ok(())
    };
    tokio::select! {
        result = work => result,
        e = forward => Err(e),
        () = sleep(PATIENCE) => panic!("nothing arrives"),
    }
}

/// Whether a service of `to` can be used on `from`.
pub async fn transfer(from: &Computer, to: &Computer, name: &str) {
    let own = to.own();
    let nodes = own.or_all(Vec::new()).await.unwrap();
    let (_, share) = forward::share(&own, vec![echo().await], nodes.into()).await.unwrap();
    tokio::select! {
        result = use_echo(from, name) => result.unwrap(),
        e = share => panic!("{e}"),
    }
}

/// A relay in a thread of its own.
pub struct Relay {
    dir: TempDir,
    listen: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Relay {
    pub fn new(settings: &str) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = listener.local_addr().unwrap();
        drop(listener);
        let mut this = Self { dir: TempDir::new(), listen, stop: None, thread: None };
        this.start(settings);
        this
    }

    pub fn start(&mut self, settings: &str) {
        let path = self.dir.0.join("relay.toml");
        let text = format!("state_dir = 'state'\nlisten = ['{}']\n{settings}", self.listen);
        fs::write(&path, text).unwrap();
        let config = plymesh_relay::config::Config::load(&path).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let (started, is_started) = std::sync::mpsc::channel();
        self.stop = Some(stop);
        self.thread = Some(std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async move {
                let server = Server::new(&config).unwrap();
                started.send(()).unwrap();
                server.run(async { drop(stopped.await) }).await;
            });
        }));
        is_started.recv().unwrap();
    }

    pub fn stop(&mut self) {
        drop(self.stop.take());
        let _ = self.thread.take().map(std::thread::JoinHandle::join);
    }

    pub fn address(&self) -> String {
        let key = StateDir::open(&self.dir.0.join("state")).unwrap().key().unwrap();
        format!("{}@{}", key.node_id(), self.listen)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Nothing goes directly, so that the relay is all that the computers have.
pub const ONLY: &str = "relay_only = true\n";

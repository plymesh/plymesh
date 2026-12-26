//! Computers with clients that form networks, in one process but with the sockets of the system.

#![allow(dead_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use plymesh_client::admin::{Command, NetworkStatus, Reply, RouteStatus};
use plymesh_client::client::{Client, Local};
use plymesh_client::config::Config;
use plymesh_client::interface::Interfaces;
use plymesh_client::own::Own;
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

    /// Returns the ID.
    pub async fn create(&self, network: &str, computer: &str) -> String {
        let (name, computer) = (network.to_owned(), Some(computer.to_owned()));
        let command = Command::CreateNetwork { name, computer, range: None };
        self.ask(command).await.unwrap().text.unwrap()
    }

    pub async fn invite(&self) -> String {
        let reply = self.ask(Command::Invite { network: None, minutes: 5 }).await;
        reply.unwrap().text.unwrap()
    }

    pub async fn join(&self, code: &str, computer: &str) -> Result<String, String> {
        let command =
            Command::Join { code: code.into(), computer: Some(computer.into()), name: None };
        self.ask(command).await.map(|r| r.text.unwrap())
    }

    pub async fn remove(&self, member: &str) -> Result<Reply, String> {
        self.ask(Command::RemoveMember { member: member.into(), network: None }).await
    }

    pub async fn leave(&self, destroy: bool) -> Result<Reply, String> {
        self.ask(Command::LeaveNetwork { network: None, destroy }).await
    }

    pub async fn offer(&self, subnet: &str, stop: bool) -> Result<Reply, String> {
        self.ask(Command::OfferSubnet { subnet: subnet.into(), network: None, stop }).await
    }

    pub async fn approve(&self, member: &str, subnet: &str, stop: bool) -> Result<Reply, String> {
        let (member, subnet) = (member.into(), subnet.into());
        self.ask(Command::ApproveSubnet { member, subnet, network: None, stop }).await
    }

    pub async fn use_subnet(&self, subnet: &str, stop: bool) -> Result<Reply, String> {
        let (network, through) = (None, None);
        self.ask(Command::UseSubnet { subnet: subnet.into(), network, through, stop }).await
    }

    /// The same as `f` says about the routes.
    pub async fn sees_route(&self, what: &str, f: impl Fn(&[RouteStatus]) -> bool) {
        let end = Instant::now() + PATIENCE;
        loop {
            let routes = self.network().await.routes;
            if f(&routes) {
                return;
            }
            assert!(Instant::now() < end, "not {what}: {routes:?}");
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

/// A network of `a`, `b` and `c`, which `a` manages.
pub async fn three(config: &str) -> [Computer; 3] {
    let a = Computer::new(config).await;
    a.create("home", "a").await;
    let [b, c] = add_two(&a, config).await;
    [a, b, c]
}

pub async fn add_two(a: &Computer, config: &str) -> [Computer; 2] {
    let (b, c) = tokio::join!(Computer::new(config), Computer::new(config));
    assert_eq!(b.join(&a.invite().await, "b").await.unwrap(), "b.home");
    assert_eq!(c.join(&a.invite().await, "c").await.unwrap(), "c.home");
    tokio::join!(
        a.sees(&["b.home", "c.home"]),
        b.sees(&["a.home", "c.home"]),
        c.sees(&["a.home", "b.home"])
    );
    [b, c]
}

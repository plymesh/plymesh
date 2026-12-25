//! Runs a relay on real sockets.
#![allow(dead_code)]

use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{env, fs, process, thread};

use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_relay::config::Config;
use plymesh_relay::server::Server;
use plymesh_relay::state::StateDir;
use tokio::sync::oneshot;

use crate::common::TOKEN;

pub const ANY_PORT: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

/// A directory that is removed at the end.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("plymesh-relay-test-{}-{n}", process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// An address that is free now. Better than [`ANY_PORT`] if others have to know it before.
pub fn free_port() -> SocketAddr {
    let is_free = |addr: &SocketAddr| UdpSocket::bind(addr).is_ok();
    let next = || TcpListener::bind(ANY_PORT).unwrap().local_addr().unwrap();
    std::iter::repeat_with(next).find(is_free).unwrap()
}

pub fn config(dir: &Path, listen: SocketAddr, more: &str) -> String {
    config_with_tokens(dir, listen, "", more)
}

/// `tokens` come in addition to the usual one.
fn config_with_tokens(dir: &Path, listen: SocketAddr, tokens: &str, more: &str) -> String {
    let token = str::from_utf8(TOKEN).unwrap();
    let path = dir.join("config.toml");
    let text = format!(
        "state_dir = 'state'\nlisten = ['{listen}']\n[access]\ntokens = ['{token}', {tokens}]\n\
         {more}"
    );
    fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

pub fn program_path() -> OsString {
    // The variable allows running these tests on another machine than built them.
    let path = env::var_os("CARGO_BIN_EXE_plymesh-relay");
    path.unwrap_or(env!("CARGO_BIN_EXE_plymesh-relay").into())
}

/// The usual text form of a certificate or key.
pub fn pem(name: &str, bytes: &[u8]) -> String {
    let digits = base64(bytes);
    format!("-----BEGIN {name}-----\n{digits}\n-----END {name}-----\n")
}

fn base64(bytes: &[u8]) -> String {
    let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bits: Vec<_> = bytes.iter().flat_map(|b| (0..8).rev().map(move |i| b >> i & 1)).collect();
    let six = |c: &[u8]| (0..6).fold(0, |n, i| n << 1 | c.get(i).copied().unwrap_or(0));
    let mut out: String = bits.chunks(6).map(|c| digits[six(c) as usize] as char).collect();
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// A relay in a thread of its own.
pub struct Relay {
    pub addr: SocketAddr,
    pub metrics: Option<SocketAddr>,
    /// Where other programs pass on connections.
    pub fronts: Vec<SocketAddr>,
    pub id: NodeId,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Relay {
    /// The ID that the relay in this directory will have.
    pub fn id_in(dir: &TempDir) -> NodeId {
        StateDir::open(&dir.0.join("state")).unwrap().key().unwrap().node_id()
    }

    pub fn start(dir: &TempDir, more: &str) -> Self {
        Self::start_at(dir, ANY_PORT, more)
    }

    pub fn start_with_tokens(dir: &TempDir, tokens: &str, more: &str) -> Self {
        Self::run(&config_with_tokens(&dir.0, ANY_PORT, tokens, more))
    }

    pub fn start_at(dir: &TempDir, listen: SocketAddr, more: &str) -> Self {
        Self::run(&config(&dir.0, listen, more))
    }

    fn run(config: &str) -> Self {
        let config = Config::load(config.as_ref()).unwrap();
        let (stop, stopped) = oneshot::channel();
        let (started, addr) = std::sync::mpsc::channel();
        let key_file = config.state_dir.join("relay.key");
        let thread = thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async move {
                let server = Server::new(&config).unwrap();
                let addr = server.local_addrs().unwrap()[0];
                started.send((addr, server.metrics_addr(), server.front_addrs())).unwrap();
                server.run(async { drop(stopped.await) }).await;
            });
        });
        let (addr, metrics, fronts) = addr.recv().unwrap();
        let id = SecretKey::from_secret_str(&fs::read_to_string(key_file).unwrap()).unwrap();
        Self { addr, metrics, fronts, id: id.node_id(), stop: Some(stop), thread: Some(thread) }
    }

    pub fn stop(&mut self) {
        self.stop.take().map(|s| s.send(()));
        self.thread.take().unwrap().join().unwrap();
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(t) = self.thread.take() {
            self.stop.take().map(|s| s.send(()));
            let _ = t.join();
        }
    }
}

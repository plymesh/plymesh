//! The running client.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use plymesh::{Endpoint, NodeAddr, NodeId};
use plymesh_local::{ENTRY_FILE, Entry, Stream};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::interface::Interfaces;
use crate::networks::{MEMBERS, Networks};
use crate::peers::{Known, Peers, is_known};
use crate::sessions::Sessions;
use crate::state::{State, new_secret, write};
use crate::tunnel::{Switch, Tunnel};
use crate::wire::PROTOCOL;

/// Another secret, only for the commands of the client.
pub const OWN_FILE: &str = "own";
#[cfg(unix)]
const SOCKET_FILE: &str = "local.sock";
/// For telling other nodes that this one stops.
const GOODBYE: Duration = Duration::from_secs(3);

/// Where applications connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Local {
    /// A socket in the directory if the system has such, otherwise as below.
    #[default]
    Usual,
    /// A port that only this computer can reach.
    Tcp,
}

enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
}

impl Listener {
    /// Returns its address for [`Entry`], too.
    async fn new(directory: &Path, local: Local) -> io::Result<(Self, String)> {
        #[cfg(unix)]
        if local == Local::Usual {
            use std::os::unix::fs::PermissionsExt;
            let path = directory.join(SOCKET_FILE);
            // This is the only client with this directory, so the socket is an old one.
            let _ = std::fs::remove_file(&path);
            match (UnixListener::bind(&path), path.to_str()) {
                (Ok(listener), Some(text)) => {
                    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600))?;
                    return Ok((Self::Unix(listener), format!("unix:{text}")));
                }
                (Err(e), _) if e.kind() != io::ErrorKind::InvalidInput => return Err(e),
                // The path is too long for a socket, or cannot be written to a file.
                _ => {}
            }
        }
        #[cfg(not(unix))]
        let _ = (directory, local);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = format!("tcp:{}", listener.local_addr()?);
        Ok((Self::Tcp(listener), address))
    }

    async fn accept(&self) -> io::Result<Stream> {
        match self {
            Self::Tcp(l) => l.accept().await.map(|(s, _)| s.into()),
            #[cfg(unix)]
            Self::Unix(l) => l.accept().await.map(|(s, _)| s.into()),
        }
    }
}

/// Uses the same ports as the last time if possible, because other nodes may know nothing else
/// about this one.
fn start_endpoint(
    state: &State,
    config: &Config,
    filter: impl Fn(&NodeId) -> bool + Clone + Send + Sync + 'static,
) -> io::Result<Endpoint> {
    let start = |local: &[SocketAddr]| {
        let filter = filter.clone();
        let builder = config
            .builder(state.directory())?
            .key(state.key()?)
            .protocol(PROTOCOL)
            .filter(move |node, _| filter(node));
        local.iter().fold(builder, |b, addr| b.bind(*addr)).start()
    };
    if let Some(port) = config.port {
        let both = [(Ipv4Addr::UNSPECIFIED, port).into(), (Ipv6Addr::UNSPECIFIED, port).into()];
        // The system may not have IPv6.
        return start(&both)
            .or_else(|_| start(&both[..1]))
            .map_err(|e| io::Error::new(e.kind(), format!("cannot use the UDP port {port}: {e}")));
    }
    let last = state.local();
    let endpoint = match start(&last) {
        Err(error) if !last.is_empty() => {
            info!(%error, "using another port than the last time");
            start(&[])?
        }
        result => result?,
    };
    state.set_local(endpoint.local_addrs())?;
    Ok(endpoint)
}

/// A node, which applications of this computer can use. Dropping it is like a crash.
pub struct Client {
    state: Arc<State>,
    endpoint: Endpoint,
    peers: Arc<Peers>,
    networks: Arc<Networks>,
    tasks: JoinSet<()>,
}

impl Client {
    /// Starts the client with its files in `directory`, which is created if necessary.
    pub async fn start(directory: &Path, config: &Config, local: Local) -> io::Result<Self> {
        Self::start_with(directory, config, local, Interfaces::None).await
    }

    /// The same, with virtual interfaces for the networks of this computer.
    pub async fn start_with(
        directory: &Path,
        config: &Config,
        local: Local,
        interfaces: Interfaces,
    ) -> io::Result<Self> {
        let state = Arc::new(State::open(directory)?);
        let known = Arc::new(RwLock::new(Known::default()));
        let filter = known.clone();
        let endpoint = start_endpoint(&state, config, move |node| is_known(&filter, node))?;
        let node = endpoint.node_id();
        info!(%node, "started");

        let (sender, mut incoming) = mpsc::channel(64);
        let (connected, mut links) = mpsc::unbounded_channel();
        let switch = Arc::new(Switch::default());
        let peers = Peers::new(endpoint.clone(), known, sender, connected, switch.clone(), &state);
        let peers = Arc::new(peers);
        let relays = config.relays(directory)?;
        let (e, p) = (endpoint.clone(), peers.clone());
        let networks = Networks::load(e.clone(), p.clone(), state.clone(), relays, switch.clone())?;
        let networks = Arc::new(networks);
        let tunnel = Arc::new(Tunnel::new(interfaces, e, p, switch));
        let (secret, own) = (new_secret()?, new_secret()?);
        let sessions = Sessions::new(
            state.clone(),
            peers.clone(),
            networks.clone(),
            node,
            secret.clone(),
            own.clone(),
        );
        let sessions = Arc::new(sessions);
        let (listener, address) = Listener::new(directory, local).await?;
        debug!(address, "applications can connect");
        write(&directory.join(OWN_FILE), own.as_bytes())?;
        // The last, because applications wait for it.
        let entry = serde_json::to_vec(&Entry { address, secret })?;
        write(&directory.join(ENTRY_FILE), &entry)?;

        let mut tasks = JoinSet::new();
        tasks.spawn(tunnel.run(networks.plans()));
        let (p, s) = (peers.clone(), sessions.clone());
        tasks.spawn(async move { p.accept().await });
        let n = networks.clone();
        tasks.spawn(async move {
            while let Some(stream) = incoming.recv().await {
                if stream.header.app == MEMBERS {
                    tokio::spawn(n.clone().serve(stream));
                } else {
                    tokio::spawn(s.clone().dispatch(stream));
                }
            }
        });
        let n = networks.clone();
        tasks.spawn(async move {
            while let Some(link) = links.recv().await {
                tokio::spawn(n.clone().attend(link));
            }
        });
        let n = networks.clone();
        tasks.spawn(async move { n.keep_current().await });
        tasks.spawn(async move {
            // They end with the client.
            let mut connections = JoinSet::new();
            loop {
                while connections.try_join_next().is_some() {}
                match listener.accept().await {
                    Ok(stream) => drop(connections.spawn(sessions.clone().serve(stream))),
                    Err(error) => {
                        warn!(%error, "cannot accept the connection of an application");
                        sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        Ok(Self { state, endpoint, peers, networks, tasks })
    }

    /// How others can reach this node at the moment.
    pub fn address(&self) -> NodeAddr {
        self.peers.address()
    }

    /// Whether other nodes can only be reached in the same local network.
    pub fn has_relays(&self) -> bool {
        self.networks.has_relays() || !self.address().relays.is_empty()
    }

    /// Tells other nodes and applications.
    pub async fn stop(mut self) {
        let directory = self.state.directory();
        let _ = std::fs::remove_file(directory.join(ENTRY_FILE));
        #[cfg(unix)]
        let _ = std::fs::remove_file(directory.join(SOCKET_FILE));
        self.tasks.shutdown().await;
        let _ = timeout(GOODBYE, self.endpoint.close()).await;
        self.state.unlock();
    }
}

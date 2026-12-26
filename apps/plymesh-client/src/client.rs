//! The running client.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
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

use crate::acceleration::TCP;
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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Local {
    /// A socket in the directory if the system has such, otherwise as below.
    #[default]
    Usual,
    /// A port that only this computer can reach.
    Tcp,
    /// The client is a service, and the files for applications are in another directory, which
    /// exists already. If the system has sockets there, only the administrator and these users
    /// can use the client. Otherwise it depends on who can read the directory.
    Service { directory: PathBuf, users: Vec<u32> },
}

enum Listener {
    Tcp(TcpListener),
    /// With the only users who may connect, if there is a choice.
    #[cfg(unix)]
    Unix(UnixListener, Option<Vec<u32>>),
}

impl Listener {
    /// Returns its address for [`Entry`], too.
    async fn new(directory: &Path, local: &Local) -> io::Result<(Self, String)> {
        #[cfg(unix)]
        if *local != Local::Tcp {
            use std::os::unix::fs::PermissionsExt;
            let path = directory.join(SOCKET_FILE);
            // This is the only client with this directory, so the socket is an old one.
            let _ = std::fs::remove_file(&path);
            match (UnixListener::bind(&path), path.to_str()) {
                (Ok(listener), Some(text)) => {
                    let users = match local {
                        Local::Service { users, .. } => Some(users.clone()),
                        _ => None,
                    };
                    let mode = if users.is_some() { 0o666 } else { 0o600 };
                    std::fs::set_permissions(&path, PermissionsExt::from_mode(mode))?;
                    return Ok((Self::Unix(listener, users), format!("unix:{text}")));
                }
                (Err(e), _) if e.kind() != io::ErrorKind::InvalidInput => return Err(e),
                _ if *local != Local::Usual => return Err(io::ErrorKind::InvalidFilename.into()),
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
            Self::Unix(l, users) => loop {
                let (stream, _) = l.accept().await?;
                let Some(users) = users else { return Ok(stream.into()) };
                // It may be gone already, which is no reason to let others wait.
                let Ok(user) = stream.peer_cred().map(|c| c.uid()) else { continue };
                if user == 0 || users.contains(&user) {
                    return Ok(stream.into());
                }
                debug!(user, "a user is not allowed to use the client");
            },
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
    /// Where the files for applications are.
    entry: PathBuf,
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
        let filters = config.filters(directory)?;
        let switch =
            Arc::new(Switch::new(filters, config.accelerate.clone(), !interfaces.is_none()));
        let (e, s, idle) = (endpoint.clone(), switch.clone(), config.idle);
        let peers = Peers::new(e, known, sender, connected, s, &state, idle);
        let peers = Arc::new(peers);
        let relays = config.relays(directory)?;
        let (e, p) = (endpoint.clone(), peers.clone());
        let (e2, p2, s) = (e.clone(), p.clone(), switch.clone());
        let networks = Networks::load(e2, p2, state.clone(), relays, config.many, s)?;
        let networks = Arc::new(networks);
        let tunnel = Arc::new(Tunnel::new(interfaces, e, p, switch.clone()));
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
        let directory = match &local {
            Local::Service { directory, .. } => directory,
            _ => directory,
        };
        let (listener, address) = Listener::new(directory, &local).await?;
        debug!(address, "applications can connect");
        let write = |name: &str, data: &[u8]| {
            let path = directory.join(name);
            write(&path, data)?;
            // Who reads it still has to be one of the users.
            #[cfg(unix)]
            if matches!(local, Local::Service { .. }) {
                let mode = std::os::unix::fs::PermissionsExt::from_mode(0o644);
                std::fs::set_permissions(&path, mode)?;
            }
            io::Result::Ok(())
        };
        write(OWN_FILE, own.as_bytes())?;
        // The last, because applications wait for it.
        write(ENTRY_FILE, &serde_json::to_vec(&Entry { address, secret })?)?;
        let entry = directory.to_owned();

        let mut tasks = JoinSet::new();
        tasks.spawn(tunnel.run(networks.plans()));
        let (p, s) = (peers.clone(), sessions.clone());
        tasks.spawn(async move { p.accept().await });
        let n = networks.clone();
        tasks.spawn(async move {
            while let Some(stream) = incoming.recv().await {
                match stream.header.app.as_str() {
                    MEMBERS => drop(tokio::spawn(n.clone().serve(stream))),
                    TCP => drop(tokio::spawn(switch.clone().accept(stream))),
                    _ => drop(tokio::spawn(s.clone().dispatch(stream))),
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
        Ok(Self { state, endpoint, peers, networks, entry, tasks })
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
        let _ = std::fs::remove_file(self.entry.join(ENTRY_FILE));
        let _ = std::fs::remove_file(self.entry.join(OWN_FILE));
        #[cfg(unix)]
        let _ = std::fs::remove_file(self.entry.join(SOCKET_FILE));
        self.tasks.shutdown().await;
        let _ = timeout(GOODBYE, self.endpoint.close()).await;
        self.state.unlock();
    }
}

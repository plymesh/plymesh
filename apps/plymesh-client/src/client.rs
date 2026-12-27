//! The running client.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use plymesh::{Endpoint, NodeAddr, NodeId};
pub use plymesh_system::commands::Local;
use plymesh_system::commands::{Listener, Published};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tracing::{info, warn};

use crate::acceleration::TCP;
use crate::codes::{CODES, Codes};
use crate::config::Config;
use crate::interface::Interfaces;
use crate::networks::{MEMBERS, Networks};
use crate::peers::{Known, Peers, is_known};
use crate::sessions::Sessions;
use crate::state::State;
use crate::tunnel::{Switch, Tunnel};
use crate::wire::PROTOCOL;

/// For telling other nodes that this one stops.
const GOODBYE: Duration = Duration::from_secs(3);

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
    published: Published,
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
        let listener = Listener::new(directory, &local).await?;
        let codes = Arc::new(Codes::new(endpoint.clone(), peers.clone()));
        let sessions = Sessions::new(
            state.clone(),
            peers.clone(),
            networks.clone(),
            codes.clone(),
            node,
            listener.secret.clone(),
            listener.own.clone(),
        );
        let sessions = Arc::new(sessions);
        let published = listener.publish()?;

        let mut tasks = JoinSet::new();
        tasks.spawn(tunnel.run(networks.plans()));
        let (p, s) = (peers.clone(), sessions.clone());
        tasks.spawn(async move { p.accept().await });
        let n = networks.clone();
        tasks.spawn(async move {
            while let Some(stream) = incoming.recv().await {
                match stream.header.app.as_str() {
                    MEMBERS => drop(tokio::spawn(n.clone().serve(stream))),
                    CODES => drop(tokio::spawn(codes.clone().serve(stream))),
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
        tasks.spawn(networks.clone().keep_contact());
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
        Ok(Self { state, endpoint, peers, networks, published, tasks })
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
        self.published.remove();
        self.tasks.shutdown().await;
        let _ = timeout(GOODBYE, self.endpoint.close()).await;
        self.state.unlock();
    }
}

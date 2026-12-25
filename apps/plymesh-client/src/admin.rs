//! What the commands of the client tell the running one. This is not for applications, and may
//! change with every version.

use std::io;

use plymesh::{NodeAddr, NodeId, Route};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sessions::Sessions;
use crate::state::wrong;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum Command {
    Status,
    Address,
    AddPeer { name: String, address: String },
    RemovePeer { name: String },
    Approve { app: String },
    RemoveApp { app: String },
    Allow { app: String, peer: String, is_allowed: bool },
}

#[derive(Serialize, Deserialize)]
pub struct Request {
    /// Always `admin`.
    #[serde(rename = "do")]
    action: String,
    pub own: String,
    #[serde(flatten)]
    pub command: Command,
}

impl Request {
    pub fn new(own: String, command: Command) -> Self {
        Self { action: "admin".into(), own, command }
    }

    pub fn parse(line: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(line).ok()?;
        (value["do"] == "admin").then(|| serde_json::from_value(value).ok())?
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Reply {
    pub error: Option<String>,
    /// The address of this node.
    pub address: Option<String>,
    pub peers: Vec<PeerStatus>,
    pub apps: Vec<AppStatus>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PeerStatus {
    pub name: String,
    pub node: String,
    /// How the data gets there, or nothing if there is no connection.
    pub route: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AppStatus {
    pub app: String,
    pub is_running: bool,
    /// It waits until the user approves it.
    pub is_waiting: bool,
    /// The names of the nodes that can reach it.
    pub nodes: Vec<String>,
}

impl Reply {
    pub fn error(text: impl Into<String>) -> Self {
        Self { error: Some(text.into()), ..Self::default() }
    }
}

pub async fn run(sessions: &Sessions, command: Command) -> Reply {
    if matches!(command, Command::Address) {
        // Without its relays, the address would be of little use.
        sessions.peers.online().await;
    }
    execute(sessions, command).unwrap_or_else(|e| Reply::error(e.to_string()))
}

fn find(sessions: &Sessions, peer: &str) -> io::Result<NodeId> {
    sessions.state.find(peer).ok_or_else(|| wrong(format!("there is no node {peer:?}")))
}

fn execute(sessions: &Sessions, command: Command) -> io::Result<Reply> {
    let Sessions { state, peers, .. } = sessions;
    match command {
        Command::Status => return Ok(status(sessions)),
        Command::Address => {
            let address = Some(peers.address().to_string());
            return Ok(Reply { address, ..Reply::default() });
        }
        Command::AddPeer { name, address } => {
            let address: NodeAddr = address.parse().map_err(|e| wrong(format!("{e}")))?;
            state.add_peer(&name, address.clone(), peers.address().node)?;
            peers.add(&name, address);
        }
        Command::RemovePeer { name } => {
            let node = find(sessions, &name)?;
            state.remove_peer(&node)?;
            // This ends everything between the nodes.
            peers.remove(&node);
        }
        Command::Approve { app } => {
            if !sessions.approve(&app)? {
                return Err(wrong(format!("{app} does not wait for approval")));
            }
        }
        Command::RemoveApp { app } => {
            if !state.remove_app(&app)? {
                return Err(wrong(format!("{app} has not been approved")));
            }
            sessions.end(&app);
        }
        Command::Allow { app, peer, is_allowed } => {
            let node = find(sessions, &peer)?;
            state.allow(&app, &node, is_allowed)?;
            if !is_allowed {
                sessions.cut(&app, Some(&node));
            }
        }
    }
    Ok(Reply::default())
}

fn status(sessions: &Sessions) -> Reply {
    let Sessions { state, peers, .. } = sessions;
    let route = |node: &str| {
        let link = peers.link(&node.parse().ok()?)?;
        let rtt = link.connection.stats().round_trip_time;
        let through = match link.connection.route() {
            Route::Direct(addr) => format!("direct, {addr}"),
            Route::DirectTcp(addr) => format!("direct over TCP, {addr}"),
            Route::Relay(relay) => format!("through relay {}", short(&relay)),
            other => format!("{other:?}"),
        };
        Some(format!("{through}, {} ms", rtt.as_millis()))
    };
    let peer =
        |p: plymesh_local::Peer| PeerStatus { route: route(&p.node), name: p.name, node: p.node };
    let all: Vec<_> = peers.list().into_iter().map(peer).collect();
    let name = |node: &String| {
        all.iter().find(|p| p.node == *node).map_or_else(|| node.clone(), |p| p.name.clone())
    };
    let waiting = sessions.waiting();
    let mut apps: Vec<_> = state
        .apps()
        .into_iter()
        .map(|a| AppStatus {
            is_running: sessions.is_running(&a.app),
            is_waiting: waiting.contains(&a.app),
            nodes: a.nodes.iter().map(name).collect(),
            app: a.app,
        })
        .collect();
    let is_new = |app: &String| !apps.iter().any(|a| a.app == *app);
    let new: Vec<_> = waiting.iter().filter(|app| is_new(app)).cloned().collect();
    apps.extend(new.into_iter().map(|app| {
        let nodes = Vec::new();
        AppStatus { app, is_running: false, is_waiting: true, nodes }
    }));
    let address = Some(peers.address().to_string());
    Reply { error: None, address, peers: all, apps }
}

/// Enough of an ID to recognise it.
pub fn short(node: &NodeId) -> String {
    node.to_string().chars().take(12).collect()
}

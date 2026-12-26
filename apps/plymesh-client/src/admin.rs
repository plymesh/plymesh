//! What the commands of the client tell the running one. This is not for applications, and may
//! change with every version.

use std::io;
use std::time::Duration;

use plymesh::{NodeAddr, NodeId, Route};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::networks::{Overview, SubnetRoute, now};
use crate::sessions::Sessions;
use crate::state::wrong;
use crate::tunnel::RouteState;
use crate::{names, tunnel};

/// In minutes.
const MAX_INVITATION: u32 = 7 * 24 * 60;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum Command {
    Status,
    Address,
    AddPeer {
        name: String,
        address: String,
    },
    RemovePeer {
        name: String,
    },
    Approve {
        app: String,
    },
    RemoveApp {
        app: String,
    },
    Allow {
        app: String,
        peer: String,
        is_allowed: bool,
    },
    /// Tells the ID of a node.
    Find {
        node: String,
    },
    Networks,
    /// For [`crate::doctor`].
    Doctor,
    /// `computer` is the name of this one in the network.
    CreateNetwork {
        name: String,
        computer: Option<String>,
        range: Option<String>,
    },
    Invite {
        network: Option<String>,
        minutes: u32,
    },
    /// `name` is what the network is called on this computer, if not as everywhere else.
    Join {
        code: String,
        computer: Option<String>,
        #[serde(default)]
        name: Option<String>,
    },
    RemoveMember {
        member: String,
        network: Option<String>,
    },
    LeaveNetwork {
        network: Option<String>,
        destroy: bool,
    },
    /// Lets others use a local network of this computer. The following three are undone with
    /// `stop`.
    OfferSubnet {
        subnet: String,
        network: Option<String>,
        stop: bool,
    },
    /// Agrees to that. Only for the computer that manages the network.
    ApproveSubnet {
        member: String,
        subnet: String,
        network: Option<String>,
        stop: bool,
    },
    UseSubnet {
        subnet: String,
        network: Option<String>,
        /// If several members have it.
        through: Option<String>,
        stop: bool,
    },
    BackupNetwork {
        network: Option<String>,
    },
    RestoreNetwork {
        backup: String,
        computer: Option<String>,
        #[serde(default)]
        name: Option<String>,
    },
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
    pub networks: Vec<NetworkStatus>,
    #[serde(default)]
    pub relays: Vec<RelayStatus>,
    /// The configuration has settings for these networks, but this computer is not in them.
    #[serde(default)]
    pub unknown: Vec<String>,
    /// What the user has asked for.
    pub text: Option<String>,
    /// What the user should know, too.
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PeerStatus {
    pub name: String,
    pub node: String,
    /// How the data gets there, or nothing if there is no connection.
    pub route: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RelayStatus {
    /// Without the ID.
    pub address: String,
    /// Why it cannot be used.
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub name: String,
    pub id: String,
    /// The addresses of the members are from there.
    pub range: String,
    /// This computer manages the network.
    pub is_admin: bool,
    /// This computer has been removed from it.
    pub is_removed: bool,
    /// When this computer needs a new certificate, in days.
    pub days_left: u64,
    /// How many can still be used.
    pub invitations: usize,
    /// The name of its virtual interface.
    pub interface: Option<String>,
    /// Why there is none, although there should be.
    pub interface_error: Option<String>,
    /// With an interface, the names of members end with this for all programs.
    #[serde(default)]
    pub zone: Option<String>,
    /// Why they do not.
    #[serde(default)]
    pub names_error: Option<String>,
    /// Ports that others can connect to through the interface, if these are not all.
    #[serde(default)]
    pub open: Option<Vec<String>>,
    pub members: Vec<MemberStatus>,
    #[serde(default)]
    pub routes: Vec<RouteStatus>,
}

/// A local network behind a member.
#[derive(Debug, Serialize, Deserialize)]
pub struct RouteStatus {
    pub subnet: String,
    /// The name of the member.
    pub member: String,
    /// It is this computer.
    pub is_own: bool,
    /// Others can use it.
    pub is_approved: bool,
    /// This computer wants to use it.
    pub is_used: bool,
    /// This computer is in this network itself at the moment.
    pub is_here: bool,
    /// Why it cannot be used.
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MemberStatus {
    pub name: String,
    pub node: String,
    pub addresses: Vec<String>,
    pub is_admin: bool,
    /// It is this computer.
    pub is_own: bool,
    pub route: Option<String>,
    /// There is only a connection when something needs it.
    #[serde(default)]
    pub is_on_demand: bool,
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

    fn text(text: impl Into<String>) -> Self {
        Self { text: Some(text.into()), ..Self::default() }
    }
}

pub async fn run(sessions: &Sessions, command: Command) -> Reply {
    let result = match command {
        // Without its relays, the address would be of little use.
        Command::Address | Command::Doctor => {
            sessions.peers.online().await;
            execute(sessions, command)
        }
        Command::Invite { network, minutes } => invite(sessions, network, minutes).await,
        Command::Join { code, computer, name } => {
            let joined = sessions.networks.join(&code, computer, name).await;
            joined.map(|(network, own)| Reply::text(format!("{own}.{network}")))
        }
        Command::LeaveNetwork { network, destroy } => {
            let left = sessions.networks.leave(network.as_deref(), destroy).await;
            left.map(|(name, is_told)| {
                let note = "the computer that manages the network could not be told. It still \
                            lists this one until somebody removes it there";
                let notes = if is_told { Vec::new() } else { vec![note.to_owned()] };
                Reply { notes, ..Reply::text(name) }
            })
        }
        Command::RemoveMember { member, network } => {
            let removed = sessions.networks.remove(&member, network.as_deref()).await;
            removed.map(|()| Reply::default())
        }
        command => execute(sessions, command),
    };
    result.unwrap_or_else(|e| Reply::error(e.to_string()))
}

async fn invite(sessions: &Sessions, network: Option<String>, minutes: u32) -> io::Result<Reply> {
    if !(1..=MAX_INVITATION).contains(&minutes) {
        return Err(wrong("an invitation is valid for at least a minute and at most 7 days"));
    }
    let lifetime = Duration::from_secs(60 * u64::from(minutes));
    let (code, notes) = sessions.networks.invite(network.as_deref(), lifetime).await?;
    Ok(Reply { notes, ..Reply::text(code) })
}

fn find(sessions: &Sessions, peer: &str) -> io::Result<NodeId> {
    sessions.find_node(peer).ok_or_else(|| wrong(format!("there is no node {peer:?}")))
}

fn execute(sessions: &Sessions, command: Command) -> io::Result<Reply> {
    let Sessions { state, peers, networks, .. } = sessions;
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
            let node = state.find(&name);
            let node = node.ok_or_else(|| wrong(format!("{name:?} has not been added")))?;
            state.remove_peer(&node)?;
            // This ends everything between the nodes.
            peers.remove(&node);
            // It may still be a member of a network.
            networks.refresh();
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
        Command::Find { node } => return Ok(Reply::text(find(sessions, &node)?.to_string())),
        Command::Networks => {
            let networks = networks.overview().into_iter().map(|n| show(sessions, n)).collect();
            return Ok(Reply { networks, ..Reply::default() });
        }
        Command::Doctor => {
            let all: Vec<_> = networks.overview().into_iter().map(|n| show(sessions, n)).collect();
            let relays = networks.relay_states();
            let unknown = networks.configured().into_iter();
            let unknown = unknown.filter(|name| !all.iter().any(|n| n.name == *name)).collect();
            return Ok(Reply { networks: all, relays, unknown, ..Reply::default() });
        }
        Command::CreateNetwork { name, computer, range } => {
            let id = networks.create(&name, computer, range.as_deref())?;
            return Ok(Reply::text(id.to_string()));
        }
        Command::OfferSubnet { subnet, network, stop } => {
            let is_waiting = networks.offer(&subnet, network.as_deref(), !stop)?;
            let note = format!(
                "others can use it after \"network route approve\" on the computer that manages \
                 the network, as long as {subnet} can be reached from here"
            );
            let notes = if is_waiting { vec![note] } else { Vec::new() };
            return Ok(Reply { notes, ..Reply::default() });
        }
        Command::ApproveSubnet { member, subnet, network, stop } => {
            networks.agree(&member, &subnet, network.as_deref(), !stop)?;
        }
        Command::UseSubnet { subnet, network, through, stop } => {
            networks.use_subnet(&subnet, network.as_deref(), through.as_deref(), !stop)?;
        }
        Command::BackupNetwork { network } => {
            return Ok(Reply::text(networks.backup(network.as_deref())?));
        }
        Command::RestoreNetwork { backup, computer, name } => {
            return Ok(Reply::text(networks.restore(&backup, computer, name)?));
        }
        Command::Invite { .. }
        | Command::Join { .. }
        | Command::RemoveMember { .. }
        | Command::LeaveNetwork { .. } => unreachable!("they take a while"),
    }
    Ok(Reply::default())
}

fn route(sessions: &Sessions, node: &NodeId) -> Option<String> {
    let link = sessions.peers.link(node)?;
    let rtt = link.connection.stats().round_trip_time;
    let through = match link.connection.route() {
        Route::Direct(addr) => format!("direct, {addr}"),
        Route::DirectTcp(addr) => format!("direct over TCP, {addr}"),
        Route::Relay(relay) => format!("through relay {}", short(&relay)),
        other => format!("{other:?}"),
    };
    Some(format!("{through}, {} ms", rtt.as_millis()))
}

fn show(sessions: &Sessions, n: Overview) -> NetworkStatus {
    let own = sessions.peers.address().node;
    let member = |m: plymesh::proto::roster::Entry| MemberStatus {
        addresses: m.addresses.iter().map(ToString::to_string).collect(),
        is_admin: m.node == n.admin,
        is_own: m.node == own,
        route: route(sessions, &m.node),
        is_on_demand: sessions.peers.is_on_demand(&m.node),
        node: m.node.to_string(),
        name: m.name,
    };
    let route = |r: SubnetRoute| {
        let (is_here, error) = match r.state {
            Some(RouteState::Here) => (true, None),
            Some(RouteState::Fails(error)) => (false, Some(error)),
            Some(RouteState::Works) | None => (false, None),
        };
        let name = n.members.iter().find(|m| m.node == r.node).map(|m| m.name.clone());
        RouteStatus {
            subnet: r.subnet.to_string(),
            member: name.unwrap_or_else(|| short(&r.node)),
            is_own: r.node == own,
            is_approved: r.is_approved,
            is_used: r.is_used,
            is_here,
            error,
        }
    };
    let routes = n.routes.into_iter().map(route).collect();
    let mut members: Vec<_> = n.members.into_iter().map(member).collect();
    members.sort_by(|a, b| a.name.cmp(&b.name));
    let (mut interface, mut interface_error, mut zone, mut names) = (None, None, None, None);
    match n.interface {
        Some(tunnel::State::Works { name, names_error }) => {
            interface = Some(name);
            zone = names_error.is_none().then(|| names::zone(&n.name));
            names = names_error;
        }
        Some(tunnel::State::Fails(error)) => interface_error = Some(error),
        None => {}
    }
    NetworkStatus {
        zone,
        names_error: names,
        interface,
        interface_error,
        open: n.open,
        name: n.name,
        id: n.id.to_string(),
        range: n.range.to_string(),
        routes,
        is_admin: n.admin == own,
        is_removed: n.is_removed,
        days_left: n.not_after.saturating_sub(now()) / (24 * 3600),
        invitations: n.invitations,
        members,
    }
}

fn status(sessions: &Sessions) -> Reply {
    let Sessions { state, peers, .. } = sessions;
    let peer = |p: plymesh_local::Peer| {
        let route = p.node.parse().ok().and_then(|node| route(sessions, &node));
        PeerStatus { route, name: p.name, node: p.node }
    };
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
    Reply { address, peers: all, apps, ..Reply::default() }
}

/// Enough of an ID to recognise it.
pub fn short(node: &NodeId) -> String {
    node.to_string().chars().take(12).collect()
}

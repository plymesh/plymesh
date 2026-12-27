//! What the running client does for its commands and the interface.

use std::io;
use std::time::Duration;

use plymesh::{NodeAddr, NodeId, Route};
use plymesh_client_commands::status::{
    AppStatus, MemberStatus, NetworkStatus, PeerStatus, RouteStatus, Way, WayKind,
};
use plymesh_client_commands::{Code, Command, Message, Progress, Reply};
use plymesh_network::Entry;
use plymesh_system::files::wrong;
use tokio::sync::mpsc;

use crate::networks::{Ask, Overview, SubnetRoute, now};
use crate::sessions::Sessions;
use crate::tunnel::RouteState;
use crate::{names, tunnel};

/// `show` gets what the user has to know before the answer.
pub async fn run(
    sessions: &Sessions,
    command: Command,
    show: &mpsc::UnboundedSender<Progress>,
) -> Reply {
    let result = match command {
        // Without its relays, the address would be of little use.
        Command::Address | Command::Doctor => {
            sessions.peers.online().await;
            execute(sessions, command)
        }
        Command::Join { code, computer, name, credential, deny_incoming } => {
            let ask = Ask { computer, name, credential, deny_incoming };
            let joined = sessions.networks.join(&code, ask, show).await;
            joined.map(|(network, own)| Reply::text(format!("{own}.{network}")))
        }
        Command::LeaveNetwork { network } => {
            let left = sessions.networks.leave(network.as_deref()).await;
            left.map(|(name, is_told)| {
                let note = "the program that manages the network could not be reached. It still \
                            lists this computer until somebody removes it there";
                let note = (!is_told).then(|| Message::new(Code::StillListed, &[], note));
                let notes = note.into_iter().collect();
                Reply { notes, ..Reply::text(name) }
            })
        }
        Command::Pause { network, stop } => {
            let paused = sessions.networks.pause(network.as_deref(), !stop).await;
            paused.map(|()| Reply::new())
        }
        command => execute(sessions, command),
    };
    result.unwrap_or_else(|e| Reply::error(Message::of(&e)))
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
            return Ok(Reply { address, ..Reply::new() });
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
            return Ok(Reply { networks, ..Reply::new() });
        }
        Command::Doctor => {
            let all: Vec<_> = networks.overview().into_iter().map(|n| show(sessions, n)).collect();
            let relays = networks.relay_states();
            let unknown = networks.configured().into_iter();
            let unknown = unknown.filter(|name| !all.iter().any(|n| n.name == *name)).collect();
            return Ok(Reply { networks: all, relays, unknown, ..Reply::new() });
        }
        Command::OfferSubnet { subnet, network, stop } => {
            let waiting = networks.offer(&subnet, network.as_deref(), !stop)?;
            let note = |(network, own): (String, String)| {
                let text = format!(
                    "others can use it after \"plymesh-control route approve {network} {own} \
                     {subnet}\", as long as {subnet} can be reached from here"
                );
                let args = [("network", &*network), ("member", &*own), ("subnet", &*subnet)];
                Message::new(Code::NeedsApproval, &args, text)
            };
            let notes = waiting.map(note).into_iter().collect();
            return Ok(Reply { notes, ..Reply::new() });
        }
        Command::UseSubnet { subnet, network, through, stop } => {
            networks.use_subnet(&subnet, network.as_deref(), through.as_deref(), !stop)?;
        }
        Command::AllowIncoming { network, is_allowed } => {
            networks.deny_incoming(network.as_deref(), !is_allowed)?;
        }
        Command::Join { .. } | Command::LeaveNetwork { .. } | Command::Pause { .. } => {
            unreachable!("they take a while")
        }
    }
    Ok(Reply::new())
}

fn route(sessions: &Sessions, node: &NodeId) -> Option<Way> {
    let link = sessions.peers.link(node)?;
    Some(describe(link.connection.route(), link.connection.stats().round_trip_time))
}

fn describe(route: Route, rtt: Duration) -> Way {
    let (kind, through) = match route {
        Route::Direct(addr) => (WayKind::Direct, addr.to_string()),
        Route::DirectTcp(addr) => (WayKind::DirectTcp, addr.to_string()),
        Route::Relay(relay) => (WayKind::Relay, short(&relay)),
        other => (WayKind::Other, format!("{other:?}")),
    };
    Way { kind, through, ms: rtt.as_millis().try_into().unwrap_or(u64::MAX) }
}

fn show(sessions: &Sessions, n: Overview) -> NetworkStatus {
    let own = sessions.peers.address().node;
    let member = |m: Entry| MemberStatus {
        addresses: m.addresses.iter().map(ToString::to_string).collect(),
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
            names = names_error.map(|e| Message::new(Code::Other, &[], e));
        }
        Some(tunnel::State::Fails(error)) => interface_error = Some(error),
        None => {}
    }
    let (control, control_error) = match n.control {
        // Nobody has tried.
        _ if n.is_paused => (None, None),
        Ok((route, rtt)) => (Some(describe(route, rtt)), None),
        Err(error) => (None, Some(error)),
    };
    NetworkStatus {
        control,
        control_error,
        zone,
        names_error: names,
        interface,
        interface_error,
        open: n.open,
        name: n.name,
        id: n.id.to_string(),
        range: n.range.to_string(),
        routes,
        is_removed: n.is_removed,
        is_paused: n.is_paused,
        denies_incoming: n.denies_incoming,
        days_left: n.not_after.saturating_sub(now()) / (24 * 3600),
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
    Reply { address, peers: all, apps, ..Reply::new() }
}

/// Enough of an ID to recognise it.
pub fn short(node: &NodeId) -> String {
    node.to_string().chars().take(12).collect()
}

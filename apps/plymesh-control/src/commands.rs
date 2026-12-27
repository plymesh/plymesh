//! What the commands of this program tell the running one. This may change with every version.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use plymesh::{NodeId, RelayState, Route};
use plymesh_local::{Stream, write_line};
use plymesh_network::NetworkRelay;
use plymesh_system::commands::{Challenge, Listener, read_line_with};
use plymesh_system::files::is_same;
use serde::{Deserialize, Serialize};
use tokio::io::BufReader;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tracing::warn;

use crate::control::{Control, PROGRAM, now};
use crate::network::{KeyKind, Network};

/// For the request of a command.
const PATIENCE: Duration = Duration::from_secs(10);
/// Where there are no sockets of the system, any user can connect.
const MAX_COMMANDS: usize = 64;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum Command {
    /// Everything about all networks.
    Status,
    CreateNetwork {
        name: String,
        range: Option<String>,
    },
    DeleteNetwork {
        network: String,
        force: bool,
    },
    AddRelay {
        network: String,
        address: String,
        token: Option<String>,
    },
    RemoveRelay {
        network: String,
        relay: String,
        force: bool,
    },
    CreateKey {
        network: String,
        kind: KeyKind,
    },
    RemoveKey {
        network: String,
        id: String,
    },
    RenameMember {
        network: String,
        member: String,
        name: String,
    },
    RemoveMember {
        network: String,
        member: String,
    },
    /// Lets a computer in that waits, or refuses this.
    Approve {
        network: String,
        computer: String,
        is_approved: bool,
    },
    /// Lets others use a local network behind a member, or not any more.
    ApproveSubnet {
        network: String,
        member: String,
        subnet: String,
        stop: bool,
    },
}

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub own: String,
    #[serde(flatten)]
    pub command: Command,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Reply {
    pub error: Option<String>,
    /// What the user has asked for.
    pub text: Option<String>,
    /// What the user should know, too.
    pub notes: Vec<String>,
    /// For [`Command::Status`].
    pub node: String,
    pub networks: Vec<NetworkStatus>,
    pub services: Vec<ServiceStatus>,
}

/// Something that decides who can join.
#[derive(Debug, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    /// Why it cannot be used, if that is known.
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub name: String,
    pub id: String,
    /// The addresses of the members are from there.
    pub range: String,
    pub members: Vec<MemberStatus>,
    pub waiting: Vec<WaitingStatus>,
    pub keys: Vec<KeyStatus>,
    pub relays: Vec<RelayStatus>,
    pub routes: Vec<RouteStatus>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MemberStatus {
    pub name: String,
    pub node: String,
    pub addresses: Vec<String>,
    /// Who it is, as a service has said.
    pub user: Option<String>,
    /// How this program reaches it, or nothing if it is not connected.
    pub route: Option<String>,
}

/// A computer that somebody has to approve.
#[derive(Debug, Serialize, Deserialize)]
pub struct WaitingStatus {
    pub name: String,
    pub node: String,
    /// In seconds.
    pub age: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeyStatus {
    pub id: String,
    /// In seconds. Nothing if it does not end by itself.
    pub time_left: Option<u64>,
    pub is_once: bool,
    pub needs_approval: bool,
    /// What decides about each computer.
    pub service: Option<String>,
    pub uses: u32,
    /// Nobody else can use it.
    pub is_used_up: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RelayStatus {
    pub address: String,
    pub has_token: bool,
    /// Why it cannot be used.
    pub error: Option<String>,
}

/// A local network behind a member.
#[derive(Debug, Serialize, Deserialize)]
pub struct RouteStatus {
    pub subnet: String,
    /// The name of the member.
    pub member: String,
    /// Others can use it.
    pub is_approved: bool,
}

impl Reply {
    fn text(text: impl Into<String>) -> Self {
        Self { text: Some(text.into()), ..Self::default() }
    }
}

/// Takes requests until the program stops.
pub async fn serve(control: Arc<Control>, listener: Listener) {
    let listener = Arc::new(listener);
    let places = Arc::new(Semaphore::new(MAX_COMMANDS));
    let mut all = JoinSet::new();
    loop {
        while all.try_join_next().is_some() {}
        let Ok(place) = places.clone().acquire_owned().await else { return };
        match listener.accept().await {
            Ok(stream) => {
                let (control, listener) = (control.clone(), listener.clone());
                all.spawn(async move {
                    // Whoever connects is one of the right users, or has gone. See [`Listener`].
                    let _ = answer(&control, &listener, stream).await;
                    drop(place);
                });
            }
            Err(error) => {
                warn!(%error, "cannot accept the connection of a command");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn answer(control: &Control, listener: &Listener, stream: Stream) -> io::Result<()> {
    let mut stream = BufReader::new(stream);
    let read = async {
        let gone = || io::Error::from(io::ErrorKind::UnexpectedEof);
        let line = read_line_with(&mut stream, async {}).await?.ok_or_else(gone)?;
        let challenge: Challenge = serde_json::from_slice(&line)?;
        write_line(&mut stream, &challenge.answer(PROGRAM, &listener.own)).await?;
        let line = read_line_with(&mut stream, async {}).await?.ok_or_else(gone)?;
        Ok::<_, io::Error>(serde_json::from_slice::<Request>(&line)?)
    };
    let request = timeout(PATIENCE, read).await??;
    let result = match is_same(&request.own, &listener.own) {
        true => execute(control, request.command).await,
        false => Err(io::Error::other("this is not permitted")),
    };
    let failed = |e: io::Error| Reply { error: Some(e.to_string()), ..Reply::default() };
    write_line(&mut stream, &result.unwrap_or_else(failed)).await
}

async fn execute(control: &Control, command: Command) -> io::Result<Reply> {
    match command {
        Command::Status => {
            let networks = control.look(|n| show(control, n));
            let services = control.services().into_iter();
            let services = services.map(|(name, error)| ServiceStatus { name, error }).collect();
            let node = control.node().to_string();
            return Ok(Reply { networks, node, services, ..Reply::default() });
        }
        Command::CreateNetwork { name, range } => {
            return Ok(Reply::text(control.create(&name, range.as_deref())?.to_string()));
        }
        Command::DeleteNetwork { network, force } => control.delete(&network, force)?,
        Command::AddRelay { network, address, token } => {
            let notes = control.add_relay(&network, &address, token).await?;
            return Ok(Reply { notes, ..Reply::default() });
        }
        Command::RemoveRelay { network, relay, force } => {
            control.remove_relay(&network, &relay, force)?;
        }
        Command::CreateKey { network, kind } => {
            let (code, _, notes) = control.create_key(&network, kind).await?;
            return Ok(Reply { notes, ..Reply::text(code) });
        }
        Command::RemoveKey { network, id } => control.remove_key(&network, &id)?,
        Command::RenameMember { network, member, name } => {
            control.rename(&network, &member, &name)?;
        }
        Command::RemoveMember { network, member } => {
            let keys = control.remove_member(&network, &member).await?;
            let note = format!(
                "with one of these keys, that computer could join again: {}. If its user knows \
                 one, use \"key remove\"",
                keys.join(", ")
            );
            let notes = if keys.is_empty() { Vec::new() } else { vec![note] };
            return Ok(Reply { notes, ..Reply::default() });
        }
        Command::Approve { network, computer, is_approved } => {
            control.approve(&network, &computer, is_approved)?;
        }
        Command::ApproveSubnet { network, member, subnet, stop } => {
            control.agree(&network, &member, &subnet, !stop)?;
        }
    }
    Ok(Reply::default())
}

fn route(control: &Control, n: &Network, node: NodeId) -> Option<String> {
    let connection = control.connection(n.id, node)?;
    let rtt = connection.stats().round_trip_time;
    let through = match connection.route() {
        Route::Direct(addr) => format!("direct, {addr}"),
        Route::DirectTcp(addr) => format!("direct over TCP, {addr}"),
        Route::Relay(relay) => {
            let mut relays = n.roster.relays.iter();
            let known = relays.find(|r| r.node == relay).map(|r| r.hosts.join(","));
            format!("through relay {}", known.unwrap_or_else(|| relay.to_string()))
        }
        other => format!("{other:?}"),
    };
    Some(format!("{through}, {} ms", rtt.as_millis()))
}

fn show(control: &Control, n: &Network) -> NetworkStatus {
    let (now, states) = (now(), control.relay_states());
    let relay = |r: &NetworkRelay| RelayStatus {
        address: r.to_string(),
        has_token: r.token.is_some(),
        error: match states.get(&r.node) {
            Some(RelayState::Connected) => None,
            Some(RelayState::Refused(reason)) => Some(reason.to_string()),
            _ => Some("it does not answer".into()),
        },
    };
    let mut members: Vec<_> = n
        .roster
        .members
        .iter()
        .map(|m| MemberStatus {
            name: m.name.clone(),
            node: m.node.to_string(),
            addresses: m.addresses.iter().map(ToString::to_string).collect(),
            user: n.approval(&m.node).and_then(|a| a.user.clone()),
            route: route(control, n, m.node),
        })
        .collect();
    members.sort_by(|a, b| a.name.cmp(&b.name));
    let waiting = n.waiting().map(|w| WaitingStatus {
        name: w.name.clone(),
        node: w.node.clone(),
        age: now.saturating_sub(w.since),
    });
    let keys = n.keys(now).map(|k| KeyStatus {
        id: k.id.clone(),
        time_left: k.not_after.map(|end| end.saturating_sub(now)),
        is_once: k.is_once,
        needs_approval: k.needs_approval,
        service: k.service.clone(),
        uses: k.uses,
        is_used_up: k.is_used_up(),
    });
    let approved = n.roster.members.iter().flat_map(|m| m.subnets.iter().map(|s| (*s, m.node)));
    let approved = approved.map(|r| (r, true)).chain(n.requests().map(|r| (r, false)));
    let mut routes: Vec<_> = approved
        .map(|((subnet, node), is_approved)| RouteStatus {
            subnet: subnet.to_string(),
            member: n.roster.get(&node).map(|m| m.name.clone()).unwrap_or_default(),
            is_approved,
        })
        .collect();
    routes.sort_by(|a, b| (&a.subnet, &a.member).cmp(&(&b.subnet, &b.member)));
    NetworkStatus {
        name: n.name().to_owned(),
        id: n.id.to_string(),
        range: n.roster.range.to_string(),
        members,
        waiting: waiting.collect(),
        keys: keys.collect(),
        relays: n.roster.relays.iter().map(relay).collect(),
        routes,
    }
}

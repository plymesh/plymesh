//! What the running client says about itself and its networks.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Message;

/// How the data gets to another node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Way {
    pub kind: WayKind,
    /// The address of the node, or the start of the ID of the relay.
    pub through: String,
    /// There and back.
    pub ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WayKind {
    Direct,
    DirectTcp,
    Relay,
    #[serde(other)]
    Other,
}

impl fmt::Display for Way {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { kind, through, ms } = self;
        match kind {
            WayKind::Direct => write!(f, "direct, {through}, {ms} ms"),
            WayKind::DirectTcp => write!(f, "direct over TCP, {through}, {ms} ms"),
            WayKind::Relay => write!(f, "through relay {through}, {ms} ms"),
            WayKind::Other => write!(f, "{through}, {ms} ms"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub name: String,
    pub node: String,
    /// Nothing if there is no connection.
    pub route: Option<Way>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayStatus {
    /// Without the ID.
    pub address: String,
    /// Why it cannot be used.
    pub error: Option<Message>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub name: String,
    pub id: String,
    /// The addresses of the members are from there.
    pub range: String,
    /// The way to the program that manages the network, and why there is none.
    pub control: Option<Way>,
    pub control_error: Option<Message>,
    /// This computer has been removed from it.
    pub is_removed: bool,
    /// The user does not want to take part at the moment.
    pub is_paused: bool,
    /// When this computer needs a new certificate, in days.
    pub days_left: u64,
    /// The name of its virtual interface.
    pub interface: Option<String>,
    /// Why there is none, although there should be.
    pub interface_error: Option<Message>,
    /// With an interface, the names of members end with this for all programs.
    pub zone: Option<String>,
    /// Why they do not.
    pub names_error: Option<Message>,
    /// The user does not want others to connect to this computer.
    pub denies_incoming: bool,
    /// Ports that others can connect to through the interface, if these are not all.
    pub open: Option<Vec<String>>,
    pub members: Vec<MemberStatus>,
    pub routes: Vec<RouteStatus>,
}

/// A local network behind a member.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub error: Option<Message>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberStatus {
    pub name: String,
    pub node: String,
    pub addresses: Vec<String>,
    /// It is this computer.
    pub is_own: bool,
    pub route: Option<Way>,
    /// There is only a connection when something needs it.
    pub is_on_demand: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStatus {
    pub app: String,
    pub is_running: bool,
    /// It waits until the user approves it.
    pub is_waiting: bool,
    /// The names of the nodes that can reach it.
    pub nodes: Vec<String>,
}

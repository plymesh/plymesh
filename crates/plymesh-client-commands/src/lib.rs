//! How the commands and the interface of the client reach the one that runs, and what they tell
//! each other. This is not for applications, and may change with every version.

pub mod doctor;
pub mod message;
pub mod own;
pub mod status;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use self::message::{Code, Message};
pub use self::own::Own;
use self::status::{AppStatus, NetworkStatus, PeerStatus, RelayStatus};

pub const PROGRAM: &str = "plymesh-client";
/// The commands and the running client should have the same.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Whether this is for joining a network or for reaching a command, and not a name.
pub fn is_code(text: &str) -> bool {
    text.starts_with("plymesh1")
}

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
    /// For [`doctor`].
    Doctor,
    /// `computer` is the name of this one in the network, and `name` is what the network is
    /// called here, if not as everywhere else.
    Join {
        code: String,
        computer: Option<String>,
        #[serde(default)]
        name: Option<String>,
        /// For a service that decides who can join.
        #[serde(default)]
        credential: Option<String>,
        /// Others cannot connect to this computer from the beginning.
        #[serde(default)]
        deny_incoming: bool,
    },
    LeaveNetwork {
        network: Option<String>,
    },
    /// Takes no part in a network until this is undone with `stop`, but stays a member.
    Pause {
        network: Option<String>,
        stop: bool,
    },
    /// Whether other members can connect to this computer, as far as the configuration lets them.
    AllowIncoming {
        network: Option<String>,
        is_allowed: bool,
    },
    /// Lets others use a local network of this computer. This and the following are undone with
    /// `stop`.
    OfferSubnet {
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

/// What the user has to do or wait for before the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    /// Without a code, it is from whoever manages the network, and can be anything.
    pub about: Message,
    /// Where the user can do something about it. This can be anything, too.
    pub url: Option<String>,
}

impl std::fmt::Display for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.about.fmt(f)?;
        self.url.iter().try_for_each(|url| write!(f, ": {url}"))
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Reply {
    /// The [`VERSION`] of the running client.
    pub version: String,
    pub error: Option<Message>,
    /// Then this is not the answer yet.
    pub progress: Option<Progress>,
    /// The address of this node.
    pub address: Option<String>,
    pub peers: Vec<PeerStatus>,
    pub apps: Vec<AppStatus>,
    pub networks: Vec<NetworkStatus>,
    pub relays: Vec<RelayStatus>,
    /// The configuration has settings for these networks, but this computer is not in them.
    pub unknown: Vec<String>,
    /// What the user has asked for.
    pub text: Option<String>,
    /// What the user should know, too.
    pub notes: Vec<Message>,
}

impl Reply {
    /// With nothing but the version.
    pub fn new() -> Self {
        Self { version: VERSION.into(), ..Self::default() }
    }

    pub fn error(message: Message) -> Self {
        Self { error: Some(message), ..Self::new() }
    }

    pub fn progress(progress: Progress) -> Self {
        Self { progress: Some(progress), ..Self::new() }
    }

    pub fn text(text: impl Into<String>) -> Self {
        Self { text: Some(text.into()), ..Self::new() }
    }
}

//! How another computer is reached at the moment.

use std::fmt;

use serde::{Deserialize, Serialize};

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

//! What applications and the client tell each other: lines of JSON, see `docs/app/local.md`.
//!
//! Both sides ignore fields and events that they do not know, so that more can be added.

use serde::{Deserialize, Serialize};

/// Changes only if applications have to change, too.
pub const VERSION: u32 = 1;
/// Longest line in bytes, including its end.
pub const MAX_LINE: usize = 64 * 1024;
/// Most bytes in the name of an application.
pub const MAX_APP: usize = 100;
/// Most bytes in a name under which an application accepts streams.
pub const MAX_NAME: usize = 64;

/// What an application asks for. Together with an `id`, which is in the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Action {
    /// The first line of a connection, which stays open as long as the application runs.
    Hello(Hello),
    /// The only line of a connection that then carries the data of a stream.
    Open { ticket: String },
    /// Other nodes can reach the application under this name, until its connection ends.
    Accept {
        name: String,
        #[serde(default)]
        kind: Kind,
    },
    /// Opens a stream to the same application on another node.
    Connect {
        /// Its ID, or the name that the user gave it.
        node: String,
        name: String,
        #[serde(default)]
        kind: Kind,
    },
    /// Gives up a stream, or refuses it. The other side gets the code.
    Reset {
        ticket: String,
        #[serde(default)]
        code: u64,
    },
    /// Lists the nodes. From then on, there is an event whenever one of them changes.
    Peers,
    /// Does nothing. The answer comes after all events that happened before.
    Ping,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Hello {
    /// From [`Entry`](crate::Entry).
    pub secret: String,
    /// For example `example.com/chat`.
    pub app: String,
    /// From an earlier answer. Without it, the user has to approve the application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Only for commands of the client itself: another secret, and who may reach them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    /// The same: whoever has the code in the answer may reach them, too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<Offer>,
    /// The same: a code of another computer, which can then be given instead of a node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Lets others use a command of the client with a code, as long as it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Offer {
    /// Only the first computer that uses it.
    #[serde(default)]
    pub once: bool,
}

impl std::fmt::Debug for Hello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hello({})", self.app)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Stream,
    /// Each has a `u16` length before it. They may get lost.
    Datagrams,
}

/// The answer to an [`Action`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Answer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Code>,
    /// Only for [`Code::Reset`]: what the application there said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u64>,
    /// The error in words, for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome: Option<Welcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<Peer>>,
}

/// The answer to [`Hello`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    pub version: u32,
    /// The ID of this node.
    pub node: String,
    /// To be kept for the next time, if there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub max_datagram: usize,
    /// For [`Hello::offer`], and what the user should know about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl std::fmt::Debug for Welcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Welcome({} {})", self.version, self.node)
    }
}

/// Why something was not done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Code {
    /// The client does not know this action.
    Unknown,
    /// Something is missing or wrong in it.
    Invalid,
    /// The user of this or the other node does not permit it.
    Denied,
    /// The other node cannot be reached.
    Offline,
    /// The application does not run there, or does not accept this.
    Unavailable,
    /// The application on the other node has refused the stream, with a code of its own.
    Reset,
    /// Someone else has the name, or there is too much at the same time.
    Busy,
    /// Something that later versions of the client know.
    #[serde(other)]
    Other,
}

/// Something that the application did not ask for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event {
    /// The user has to approve the application first.
    Approval,
    /// Another node has opened a stream. It must be [opened](Action::Open) within 10 seconds.
    Stream {
        ticket: String,
        node: String,
        name: String,
        #[serde(default)]
        kind: Kind,
    },
    /// A stream has ended before its end: the other side gave it up with this code, or there
    /// is none because the connection was lost.
    Closed {
        ticket: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<u64>,
    },
    Peer(Peer),
    #[serde(other)]
    Unknown,
}

/// Another node that the user has added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub node: String,
    pub name: String,
    pub online: bool,
    /// Only in events: it is no longer in the list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removed: bool,
}

/// Whether an application can have this name: lowercase letters, digits, `.`, `-` and `_`, in
/// at least two parts with `/` between them.
pub fn is_app(name: &str) -> bool {
    let is_part = |p: &str| {
        let is_known = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b);
        !p.is_empty() && p.bytes().all(is_known)
    };
    name.len() <= MAX_APP && name.contains('/') && name.split('/').all(is_part)
}

/// Whether an application can accept streams under this name.
pub fn is_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len()) && !name.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use serde_json::{from_str, to_string};

    use super::*;

    #[test]
    fn lines_look_as_documented() {
        let connect = r#"{"do":"connect","node":"pm1x","name":"send","kind":"stream"}"#;
        let action =
            Action::Connect { node: "pm1x".into(), name: "send".into(), kind: Kind::Stream };
        assert_eq!(to_string(&action).unwrap(), connect);
        let short = r#"{"id":7,"do":"connect","node":"pm1x","name":"send","new":[1]}"#;
        assert_eq!(from_str::<Action>(short).unwrap(), action);
        assert_eq!(from_str::<Action>(r#"{"do":"peers"}"#).unwrap(), Action::Peers);
        assert_eq!(from_str::<Action>(r#"{"do":"fly","to":1}"#).unwrap(), Action::Unknown);
        for bad in ["{}", r#"{"do":"open"}"#, r#"{"do":1}"#, "[]", ""] {
            assert!(from_str::<Action>(bad).is_err(), "{bad}");
        }

        let event = r#"{"event":"stream","ticket":"t","node":"n","name":"x","kind":"datagrams"}"#;
        let (ticket, node, name) = ("t".into(), "n".into(), "x".into());
        let stream = Event::Stream { ticket, node, name, kind: Kind::Datagrams };
        assert_eq!(to_string(&stream).unwrap(), event);
        assert_eq!(from_str::<Event>(event).unwrap(), stream);
        assert_eq!(from_str::<Event>(r#"{"event":"new","a":1}"#).unwrap(), Event::Unknown);
        let lost = Event::Closed { ticket: "t".into(), code: None };
        assert_eq!(to_string(&lost).unwrap(), r#"{"event":"closed","ticket":"t"}"#);

        let refused = Answer { id: Some(3), error: Some(Code::Offline), ..Answer::default() };
        let text = r#"{"id":3,"ok":false,"error":"offline"}"#;
        assert_eq!(to_string(&refused).unwrap(), text);
        assert_eq!(from_str::<Answer>(text).unwrap(), refused);
        let later = from_str::<Answer>(r#"{"ok":false,"error":"tired"}"#).unwrap();
        assert_eq!(later.error, Some(Code::Other));
    }

    #[test]
    fn names_are_checked() {
        for good in ["example.com/chat", "a/b", "a.b/c-d/e_f"] {
            assert!(is_app(good), "{good}");
        }
        for bad in ["", "chat", "/a", "a/", "a//b", "A/b", "a/b c", "a/ä"] {
            assert!(!is_app(bad), "{bad}");
        }
        assert!(!is_app(&format!("a/{}", "b".repeat(MAX_APP))));
        assert!(is_name("ä b") && !is_name("") && !is_name("a\nb"));
        assert!(!is_name(&"a".repeat(MAX_NAME + 1)));
    }
}

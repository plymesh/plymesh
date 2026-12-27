//! Services of the operator that decide who can join, see `docs/app/control.md`.
//!
//! They only say whether somebody is allowed, who that is, and for how long. They get no keys.

use std::collections::BTreeMap;
use std::io;

use plymesh::NodeId;
use plymesh_callback::{Service, Settings};
use plymesh_network::messages::Wait;
use serde::{Deserialize, Serialize};

use crate::control::{PROGRAM, now};

/// Seconds that an answer is valid.
const VALID: std::ops::RangeInclusive<u64> = 60..=180 * 24 * 3600;
/// If the service does not say it.
const DEFAULT_VALID: u64 = 24 * 3600;
/// Longest name of a user, and longest reason, in bytes.
const MAX_USER: usize = 255;
const MAX_TEXT: usize = 1000;

/// What a service is asked.
#[derive(Debug, Clone, Copy)]
pub enum Event<'a> {
    /// A computer wants to join. The question is repeated as long as the answer is to wait.
    Join { node: &'a NodeId, computer: &'a str, credential: Option<&'a str> },
    /// Whether a member can stay.
    Renew { node: &'a NodeId, user: Option<&'a str> },
    /// Nothing, only whether it answers.
    Check,
}

/// Somebody is let in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Who it is, for the administrator.
    pub user: Option<String>,
    /// What the computer should be called.
    pub name: Option<String>,
    /// How long to rely on this, in seconds.
    pub valid: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Allow(Grant),
    /// The user has to do something first.
    Wait(Wait),
    /// With a reason for the user.
    Deny(String),
}

#[derive(Serialize)]
struct Request<'a> {
    version: u32,
    event: &'a str,
    network: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    computer: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a str>,
}

#[derive(Deserialize)]
struct Response {
    allow: Option<bool>,
    #[serde(default)]
    wait: bool,
    user: Option<String>,
    name: Option<String>,
    valid_seconds: Option<u64>,
    reason: Option<String>,
    text: Option<String>,
    url: Option<String>,
}

fn write_request(network: &str, event: Event) -> Vec<u8> {
    let mut r = Request {
        version: 1,
        event: "check",
        network,
        node: None,
        computer: None,
        credential: None,
        user: None,
    };
    match event {
        Event::Join { node, computer, credential } => {
            (r.event, r.node) = ("join", Some(node.to_string()));
            (r.computer, r.credential) = (Some(computer), credential);
        }
        Event::Renew { node, user } => {
            (r.event, r.node, r.user) = ("renew", Some(node.to_string()), user);
        }
        Event::Check => {}
    }
    serde_json::to_vec(&r).expect("text and numbers can be written")
}

/// For showing it in a terminal. Nothing if nothing is left.
fn clean(text: Option<String>, max: usize) -> Option<String> {
    let text = text?.replace(char::is_control, " ");
    let text = text[..text.floor_char_boundary(max)].trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn read_answer(body: &[u8]) -> Result<Answer, String> {
    // The error does not quote the text.
    let r: Response = serde_json::from_slice(body).map_err(|e| format!("bad answer: {e}"))?;
    let bad = |text| Err(format!("bad answer: {text}"));
    match (r.wait, r.allow) {
        (true, Some(true)) => bad("`allow` and `wait` at the same time"),
        (true, _) => {
            let url = clean(r.url, usize::MAX);
            if url.as_ref().is_some_and(|u| {
                !(u.starts_with("https://") || u.starts_with("http://")) || u.len() > MAX_TEXT
            }) {
                return bad("`url` is not an address of a page, or is longer than 1000 bytes");
            }
            Ok(Answer::Wait(match (clean(r.text, MAX_TEXT), url) {
                (None, None) => Wait::Approval,
                (text, url) => Wait::Service { text: text.unwrap_or_default(), url },
            }))
        }
        (false, Some(true)) => {
            let valid = r.valid_seconds.unwrap_or(DEFAULT_VALID);
            let valid = valid.clamp(*VALID.start(), *VALID.end());
            let (user, name) = (clean(r.user, MAX_USER), clean(r.name, MAX_USER));
            Ok(Answer::Allow(Grant { user, name, valid }))
        }
        (false, Some(false)) => {
            let reason = clean(r.reason, MAX_TEXT);
            Ok(Answer::Deny(reason.unwrap_or_default()))
        }
        (false, None) => bad("`allow` is missing"),
    }
}

/// All services in the configuration, by name.
pub struct Services(BTreeMap<String, Service>);

impl Services {
    pub fn new(all: BTreeMap<String, Settings>) -> io::Result<Self> {
        let all = all.into_iter().map(|(name, s)| Ok((name, Service::new(s, PROGRAM)?)));
        Ok(Self(all.collect::<io::Result<_>>()?))
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }

    /// Why a service cannot be used, as far as this is known.
    pub fn problem(&self, name: &str) -> Option<String> {
        match self.0.get(name) {
            None => Some(missing(name)),
            Some(service) => service.last().and_then(Result::err),
        }
    }

    /// An error means that there is no answer, which says nothing about who asks.
    pub async fn ask(&self, name: &str, network: &str, event: Event<'_>) -> Result<Answer, String> {
        let service = self.0.get(name).ok_or_else(|| missing(name))?;
        let read = |body: &[u8]| match event {
            // Those who do not know the question answer something else.
            Event::Check => Ok(Answer::Deny(String::new())),
            _ => read_answer(body),
        };
        service.ask(&write_request(network, event), now(), read).await
    }

    /// Whether the service answers, and accepts the signature.
    pub async fn check(&self, name: &str, network: &str) -> Result<(), String> {
        self.ask(name, network, Event::Check).await.map(|_| ())
    }
}

fn missing(name: &str) -> String {
    format!("the configuration has no [[auth]] with the name {name:?}")
}

#[cfg(test)]
mod tests {
    use plymesh::SecretKey;

    use super::*;

    #[test]
    fn reads_answers() {
        let read = |text: &str| read_answer(text.as_bytes());
        let all = r#"{"allow":true,"user":"ann\u001b[2J","name":"box","valid_seconds":600,"x":1}"#;
        let grant = |user: Option<&str>, name: Option<&str>, valid| {
            Ok(Answer::Allow(Grant {
                user: user.map(Into::into),
                name: name.map(Into::into),
                valid,
            }))
        };
        assert_eq!(read(all), grant(Some("ann [2J"), Some("box"), 600));
        assert_eq!(read(r#"{"allow":true,"user":" "}"#), grant(None, None, DEFAULT_VALID));
        assert_eq!(read(r#"{"allow":true,"valid_seconds":1}"#), grant(None, None, 60));
        let forever = format!(r#"{{"allow":true,"valid_seconds":{}}}"#, u64::MAX);
        assert_eq!(read(&forever), grant(None, None, *VALID.end()));

        let denied = read(r#"{"allow":false,"reason":"账号已停用"}"#);
        assert_eq!(denied, Ok(Answer::Deny("账号已停用".into())));
        assert_eq!(read(r#"{"allow":false}"#), Ok(Answer::Deny(String::new())));

        let wait = |text: &str, url: Option<&str>| {
            Ok(Answer::Wait(Wait::Service { text: text.into(), url: url.map(Into::into) }))
        };
        let url = "https://a.example/1";
        let full = format!(r#"{{"wait":true,"allow":false,"url":"{url}","text":"log in"}}"#);
        assert_eq!(read(&full), wait("log in", Some(url)));
        let page = format!(r#"{{"wait":true,"url":"{url}"}}"#);
        assert_eq!(read(&page), wait("", Some(url)));
        assert_eq!(read(r#"{"wait":true}"#), Ok(Answer::Wait(Wait::Approval)));
        for bad in [
            "",
            "{}",
            "[]",
            r#"{"allow":1}"#,
            r#"{"allow":null}"#,
            r#"{"wait":false}"#,
            r#"{"allow":true,"wait":true}"#,
            r#"{"allow":true,"valid_seconds":-1}"#,
            r#"{"wait":true,"url":"javascript:x"}"#,
            &format!(r#"{{"wait":true,"url":"https://{}"}}"#, "x".repeat(MAX_TEXT)),
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn writes_requests() {
        let node = &SecretKey::generate().unwrap().node_id();
        let write = |event| String::from_utf8(write_request("corp", event)).unwrap();
        let start = |event| format!(r#"{{"version":1,"event":"{event}","network":"corp""#);
        assert_eq!(write(Event::Check), start("check") + "}");
        let join = Event::Join { node, computer: "a\"b", credential: Some("c") };
        let rest = format!(r#","node":"{node}","computer":"a\"b","credential":"c"}}"#);
        assert_eq!(write(join), start("join") + &rest);
        let join = Event::Join { node, computer: "a", credential: None };
        assert_eq!(write(join), start("join") + &format!(r#","node":"{node}","computer":"a"}}"#));
        let renew = Event::Renew { node, user: Some("ann") };
        assert_eq!(write(renew), start("renew") + &format!(r#","node":"{node}","user":"ann"}}"#));
    }
}

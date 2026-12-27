//! Takes the questions of the [`Core`](crate::core::Core) to the service of the operator.
//!
//! Each one is a signed request over a connection of its own. They are rare, because the core
//! remembers the answers.

use std::io;
use std::sync::Arc;

use plymesh_callback::{Service, Settings};
use plymesh_proto::identity::NodeId;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc};
use tracing::debug;

use crate::core::{
    AccessEvent, Answer, Question, Stay, Unavailable, UnixTime, VALID, is_group_name,
};

/// Notices about nodes that left. More are dropped if the service is too slow for them.
const LEAVING_AT_ONCE: usize = 16;
const LEAVING_WAITING: usize = 1000;
/// If the service does not say how long its answer is valid.
const DEFAULT_VALID: u64 = 600;

#[derive(Serialize)]
struct Request<'a> {
    version: u32,
    event: &'a str,
    relay: String,
    node: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    since: Option<UnixTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sent_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct Response {
    allow: bool,
    group: Option<String>,
    rate_kbit: Option<u64>,
    valid_seconds: Option<u64>,
    reason: Option<String>,
}

impl<'a> Request<'a> {
    fn add(&mut self, stay: &'a Stay) {
        self.group = Some(&stay.group);
        self.since = Some(stay.since);
        self.sent_bytes = Some(stay.sent);
    }
}

fn write_request(relay: &NodeId, question: &Question) -> Vec<u8> {
    let mut r = Request {
        version: 1,
        event: "",
        relay: relay.to_string(),
        node: question.node.to_string(),
        credential: None,
        address: None,
        group: None,
        since: None,
        sent_bytes: None,
    };
    match &question.event {
        AccessEvent::Join { credential, address } => {
            r.event = "join";
            r.credential = Some(credential);
            r.address = address.map(|a| a.to_string());
        }
        AccessEvent::Renew(stay) => {
            r.event = "renew";
            r.add(stay);
        }
        AccessEvent::Leave(stay) => {
            r.event = "leave";
            r.add(stay);
        }
    }
    serde_json::to_vec(&r).expect("text and numbers can be written")
}

fn read_answer(body: &[u8]) -> Result<Answer, String> {
    // The error does not quote the text.
    let r: Response = serde_json::from_slice(body).map_err(|e| format!("bad answer: {e}"))?;
    if !r.allow {
        return Ok(Answer::Refuse { expired: r.reason.as_deref() == Some("expired") });
    }
    // Whoever forgets it must not let all customers reach each other.
    let Some(group) = r.group else {
        return Err("bad answer: `group` is missing".into());
    };
    if !is_group_name(&group) {
        return Err("bad answer: the name of the group is not allowed".into());
    }
    let valid = r.valid_seconds.unwrap_or(DEFAULT_VALID);
    if !VALID.contains(&valid) {
        debug!(valid, "the service wants an answer to be valid for an unusual time");
    }
    let rate = r.rate_kbit.map(|kbit| kbit.saturating_mul(1000 / 8));
    Ok(Answer::Allow { group, rate, valid })
}

struct Client {
    service: Service,
    relay: NodeId,
}

impl Client {
    async fn ask(&self, question: &Question, now: UnixTime) -> Result<Answer, Unavailable> {
        let body = write_request(&self.relay, question);
        // Nobody looks at the answer to a notice.
        let read = |body: &[u8]| match question.event {
            AccessEvent::Leave(_) => Ok(Answer::Refuse { expired: false }),
            _ => read_answer(body),
        };
        self.service.ask(&body, now, read).await.map_err(|_| Unavailable)
    }
}

/// Sends questions, whose answers come out of a channel.
pub struct Asker {
    client: Arc<Client>,
    answers: mpsc::Sender<(u64, Result<Answer, Unavailable>)>,
    leaving: (Arc<Semaphore>, Arc<Semaphore>),
}

pub type Answers = mpsc::Receiver<(u64, Result<Answer, Unavailable>)>;

impl Asker {
    pub fn new(settings: &Settings, relay: NodeId) -> io::Result<(Self, Answers)> {
        let client = Client { service: Service::new(settings.clone(), "plymesh-relay")?, relay };
        let (answers, receiver) = mpsc::channel(128);
        let [waiting, running] =
            [LEAVING_WAITING, LEAVING_AT_ONCE].map(|n| Arc::new(Semaphore::new(n)));
        Ok((Self { client: Arc::new(client), answers, leaving: (waiting, running) }, receiver))
    }

    pub fn ask(&self, question: Question, now: UnixTime) {
        let client = self.client.clone();
        if !matches!(question.event, AccessEvent::Leave { .. }) {
            // The core limits how many there are.
            let answers = self.answers.clone();
            tokio::spawn(async move {
                let answer = client.ask(&question, now).await;
                let _ = answers.send((question.id, answer)).await;
            });
            return;
        }
        let Ok(waiting) = self.leaving.0.clone().try_acquire_owned() else {
            debug!(node = %question.node, "too many notices for the service");
            return;
        };
        let running = self.leaving.1.clone();
        tokio::spawn(async move {
            let _running = running.acquire_owned().await;
            let _ = client.ask(&question, crate::server::unix_time()).await;
            drop(waiting);
        });
    }
}

#[cfg(test)]
mod tests {
    use plymesh_proto::identity::SecretKey;

    use super::*;

    #[test]
    fn reads_answers() {
        let read = |text: &str| read_answer(text.as_bytes());
        let allow = |rate, valid| Ok(Answer::Allow { group: "a".into(), rate, valid });
        let all = r#"{"allow":true,"group":"a","rate_kbit":500,"valid_seconds":60,"more":[]}"#;
        assert_eq!(read(all), allow(Some(62_500), 60));
        assert_eq!(read(r#"{"allow":true,"group":"a"}"#), allow(None, DEFAULT_VALID));
        assert_eq!(read(r#"{"allow":false}"#), Ok(Answer::Refuse { expired: false }));
        let expired = r#"{"allow":false,"reason":"expired"}"#;
        assert_eq!(read(expired), Ok(Answer::Refuse { expired: true }));
        for bad in [
            "",
            "{}",
            r#"{"allow":1}"#,
            r#"{"allow":true}"#,
            r#"{"allow":true,"group":null}"#,
            r#"{"allow":true,"group":""}"#,
            r#"{"allow":true,"group":"a\tb"}"#,
            r#"{"allow":true,"group":"a","rate_kbit":-1}"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn writes_requests() {
        let [relay, node] = [(); 2].map(|()| SecretKey::generate().unwrap().node_id());
        let write = |event| {
            String::from_utf8(write_request(&relay, &Question { id: 1, node, event })).unwrap()
        };
        let start =
            |event| format!(r#"{{"version":1,"event":"{event}","relay":"{relay}","node":"{node}""#);
        let address = Some("[::1]:5".parse().unwrap());
        assert_eq!(
            write(AccessEvent::Join { credential: "a\"b".into(), address }),
            start("join") + r#","credential":"a\"b","address":"[::1]:5"}"#
        );
        assert_eq!(
            write(AccessEvent::Renew(Stay { group: "g".into(), since: 5, sent: 0 })),
            start("renew") + r#","group":"g","since":5,"sent_bytes":0}"#
        );
        let leave = AccessEvent::Leave(Stay { group: "g".into(), since: 5, sent: 7 });
        assert_eq!(write(leave), start("leave") + r#","group":"g","since":5,"sent_bytes":7}"#);
    }
}

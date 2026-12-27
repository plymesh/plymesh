//! Lets a service of the operator decide who may use the relay.
//!
//! A node uploads a credential that only the service understands. The core puts a [`Question`]
//! into a queue, and someone else takes it to the service and returns the [`Answer`]. What was
//! approved is remembered for some time, so that nodes stay connected while the service does
//! not answer. They prove their identity in any case, so the credential is not kept.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use plymesh_proto::Time;
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{FromRelay, Limit, MAX_CREDENTIAL, Refusal};
use plymesh_proto::identity::NodeId;
use plymesh_proto::peering::Group;
use tracing::{debug, info, warn};

use super::{Core, GroupLimits, GroupState, Proof, UnixTime, hash_token, refused};
use crate::bucket::Bucket;

/// Nodes waiting for an answer, in total and from one network address. The others try again.
const MAX_WAITING: usize = 64;
const MAX_WAITING_PER_SOURCE: usize = 16;
/// Questions per second about nodes from one network address, and how many at once.
const SOURCE_RATE: f64 = 20.0;
const SOURCE_BURST: f64 = 50.0;
/// Renewals at the same time.
const MAX_RENEWALS: usize = 16;
/// The same credential is not asked about again for this long after a refusal.
const REMEMBER_REFUSAL: Duration = Duration::from_secs(10);
/// Seconds until the next attempt if the service did not answer.
const RETRY: u64 = 60;
/// Questions nobody has taken, of which only those about leaving are dropped.
const MAX_QUESTIONS: usize = 1000;
/// Longest name of a group in bytes.
pub const MAX_GROUP_NAME: usize = 64;
/// How long an answer may be valid, in seconds.
pub const VALID: std::ops::RangeInclusive<u64> = 10..=30 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackSettings {
    /// Seconds that an approval lasts longer if the service does not answer.
    pub grace: u64,
    pub max_groups: usize,
    /// Of each group that the service names.
    pub limits: GroupLimits,
}

/// Something to ask the service. Each needs an answer, except about leaving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub id: u64,
    pub node: NodeId,
    pub event: Event,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// A node wants to use the relay.
    Join {
        credential: String,
        address: Option<SocketAddr>,
    },
    /// The approval ends soon.
    Renew(Stay),
    Leave(Stay),
}

/// How a node has used the relay without leaving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stay {
    pub group: String,
    pub since: UnixTime,
    /// Bytes of the node that were passed on.
    pub sent: u64,
}

/// Without the credential, which must not get into the log.
impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Join { address, .. } => write!(f, "Join from {address:?}"),
            Event::Renew(stay) => write!(f, "Renew {stay:?}"),
            Event::Leave(stay) => write!(f, "Leave {stay:?}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Allow {
        /// Only nodes with the same can reach each other.
        group: String,
        /// Bytes per second that the node may send, or zero for no limit.
        rate: Option<u64>,
        /// Seconds.
        valid: u64,
    },
    Refuse {
        /// The node needs a new credential.
        expired: bool,
    },
}

/// The service did not answer, or not in a way that makes sense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

pub fn is_group_name(name: &str) -> bool {
    (1..=MAX_GROUP_NAME).contains(&name.len()) && !name.chars().any(char::is_control)
}

/// What a name becomes, so that all groups are handled in the same way.
fn group_of(name: &str) -> Group {
    let text = [b"plymesh-callback-group-v1", name.as_bytes()].concat();
    let hash = digest(&SHA256, &text);
    Group::Named(hash.as_ref().try_into().expect("SHA-256 is 32 bytes"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Approval {
    group: String,
    rate: Option<u64>,
    renew_at: UnixTime,
    expires: UnixTime,
}

/// A node that waits for an answer.
struct Join {
    client: u64,
    request: u32,
    credential: [u8; 32],
    source: [u8; 8],
}

struct Asked {
    node: NodeId,
    /// Otherwise, this is about a renewal.
    join: Option<Join>,
}

#[derive(Default)]
pub(super) struct Callback {
    questions: VecDeque<Question>,
    /// Ordered, so that tests can be repeated.
    asked: BTreeMap<u64, Asked>,
    next: u64,
    approvals: BTreeMap<NodeId, Approval>,
    /// Until when, for which credential, and why.
    refused: HashMap<NodeId, (Time, [u8; 32], Refusal)>,
    sources: HashMap<[u8; 8], Bucket>,
    /// The approvals have to be saved.
    changed: bool,
}

impl Callback {
    fn ask(&mut self, node: NodeId, event: Event) -> u64 {
        let id = self.next;
        self.next += 1;
        self.questions.push_back(Question { id, node, event });
        id
    }

    pub fn on_leave(&mut self, node: NodeId, stay: Stay) {
        if self.questions.len() < MAX_QUESTIONS {
            self.ask(node, Event::Leave(stay));
        }
    }

    fn is_asked(&self, node: &NodeId) -> bool {
        self.asked.values().any(|a| a.node == *node)
    }
}

impl Core {
    /// The next question for the service.
    pub fn next_question(&mut self) -> Option<Question> {
        self.callback.questions.pop_front()
    }

    /// What was approved, if that has changed since the last call.
    pub fn take_approvals(&mut self) -> Option<String> {
        if !std::mem::take(&mut self.callback.changed) {
            return None;
        }
        let lines = self.callback.approvals.iter().map(|(node, a)| {
            let rate = a.rate.map_or("-".into(), |r| r.to_string());
            format!("{node}\t{}\t{rate}\t{}\n", a.expires, a.group)
        });
        Some(lines.collect())
    }

    /// Restores what [`take_approvals`](Self::take_approvals) returned. Returns the number of
    /// lines that make no sense.
    pub fn restore_approvals(&mut self, saved: &str) -> usize {
        let mut bad = 0;
        for line in saved.lines() {
            let fields: Vec<_> = line.split('\t').collect();
            let read = || {
                let [node, expires, rate, group] = fields.as_slice() else { return None };
                let expires = expires.parse().ok()?;
                let rate = if *rate == "-" { None } else { Some(rate.parse().ok()?) };
                let group = Some(*group).filter(|g| is_group_name(g))?.to_owned();
                let node = node.parse::<NodeId>().ok()?;
                Some((node, Approval { group, rate, renew_at: expires, expires }))
            };
            match read() {
                Some((node, approval)) => drop(self.callback.approvals.insert(node, approval)),
                None => bad += 1,
            }
        }
        bad
    }

    /// Returns nothing if the service has to be asked first.
    pub(super) fn on_credential(
        &mut self,
        id: u64,
        request: u32,
        credential: Vec<u8>,
        now: Time,
    ) -> Option<FromRelay> {
        let c = self.clients.get(&id)?;
        let is_possible = self.settings.callback.is_some() && credential.len() <= MAX_CREDENTIAL;
        let Some(credential) = String::from_utf8(credential).ok().filter(|_| is_possible) else {
            return Some(refused(request, Refusal::NotAllowed));
        };
        let (node, remote) = (c.node, c.remote);
        let (hash, source) = (hash_token(credential.as_bytes()), remote.group());
        let cb = &mut self.callback;
        if let Some((until, refused_credential, reason)) = cb.refused.get(&node)
            && now < *until
            && *refused_credential == hash
        {
            return Some(refused(request, *reason));
        }
        let busy = Some(refused(request, Refusal::Busy));
        let waiting = cb.asked.values_mut().filter(|a| a.node == node);
        if let Some(join) = waiting.filter_map(|a| a.join.as_mut()).next() {
            if join.credential != hash {
                return busy;
            }
            // It asks again, or has connected again.
            (join.client, join.request) = (id, request);
            return None;
        }
        let joins = || cb.asked.values().filter_map(|a| a.join.as_ref());
        let same = joins().filter(|j| j.source == source).count();
        let bucket =
            cb.sources.entry(source).or_insert_with(|| Bucket::new(SOURCE_RATE, SOURCE_BURST, now));
        if joins().count() >= MAX_WAITING || same >= MAX_WAITING_PER_SOURCE || !bucket.take(1, now)
        {
            debug!(%node, "too many questions for the service");
            return busy;
        }
        let address = remote.addr().filter(|_| !matches!(remote, Remote::Relayed { .. }));
        let question = cb.ask(node, Event::Join { credential, address });
        let join = Some(Join { client: id, request, credential: hash, source });
        cb.asked.insert(question, Asked { node, join });
        None
    }

    /// The service has answered a question, or failed to.
    pub fn on_answer(
        &mut self,
        id: u64,
        answer: Result<Answer, Unavailable>,
        now: Time,
        unix: UnixTime,
    ) {
        let Some(asked) = self.callback.asked.remove(&id) else { return };
        let node = asked.node;
        let known = self.callback.approvals.get(&node).cloned();
        let answer = match answer {
            Ok(Answer::Allow { group, rate, valid }) => {
                let valid = valid.clamp(*VALID.start(), *VALID.end());
                let (renew_at, expires) = (unix + valid * 2 / 3, unix + valid);
                let approval = Approval { group, rate, renew_at, expires };
                self.callback.approvals.insert(node, approval.clone());
                self.callback.changed = true;
                Ok(approval)
            }
            Ok(Answer::Refuse { expired }) => {
                let reason = if expired { Refusal::CredentialExpired } else { Refusal::NotAllowed };
                info!(%node, ?reason, "the service refused");
                Err(reason)
            }
            Err(Unavailable) => match known.filter(|a| unix < self.end_of(a)) {
                Some(a) if asked.join.is_none() => {
                    let renew_at = unix + RETRY;
                    self.callback.approvals.insert(node, Approval { renew_at, ..a });
                    return;
                }
                Some(a) => {
                    info!(%node, "the service does not answer, but has approved this node before");
                    // There may be an answer soon.
                    let a = Approval { renew_at: unix + RETRY, ..a };
                    self.callback.approvals.insert(node, a.clone());
                    Ok(a)
                }
                None => Err(Refusal::Busy),
            },
        };
        match (answer, asked.join) {
            (Ok(approval), join) => self.admit(node, &approval, join, now, unix),
            (Err(reason), join) => {
                self.revoke(&node, reason, now);
                let Some(j) = join else { return };
                if reason != Refusal::Busy {
                    let until = now + REMEMBER_REFUSAL;
                    self.callback.refused.insert(node, (until, j.credential, reason));
                }
                self.answer(j.client, j.request, refused(j.request, reason), now);
            }
        }
    }

    /// When an approval ends if the service never answers again.
    fn end_of(&self, a: &Approval) -> UnixTime {
        a.expires.saturating_add(self.settings.callback.as_ref().map_or(0, |c| c.grace))
    }

    /// Registers a node that waits, or changes the registration it has.
    fn admit(
        &mut self,
        node: NodeId,
        approval: &Approval,
        join: Option<Join>,
        now: Time,
        unix: UnixTime,
    ) {
        let group = group_of(&approval.group);
        // The node may be in another group now, which it notices by losing its address.
        for address in self.approved(&node).filter(|(_, g)| *g != group).map(|(a, _)| a) {
            self.unregister(address, Some(Refusal::NotRegistered), now);
        }
        let limit = match (self.settings.nodes.get(&node).copied().flatten(), approval.rate) {
            (None, Some(rate)) => Limit { rate, is_shared: false },
            _ => self.settings.limit_of(&node, &group, None),
        };
        let Some(join) = join else {
            for (address, _) in self.approved(&node) {
                if let Some(r) = self.registrations.get_mut(&address) {
                    r.limit = limit;
                }
                self.quotas.set(node, group, limit, now);
            }
            return;
        };
        // It may have given up meanwhile.
        if self.clients.get(&join.client).is_none_or(|c| c.node != node) {
            return;
        }
        let answer = match self.make_group(group, &approval.group, now) {
            true => {
                // It may only show another credential.
                let mut own = self.registrations.values().filter(|r| r.client == join.client);
                let since = own.find_map(|r| match r.proof {
                    Proof::Approved { since, .. } if r.group == group => Some(since),
                    _ => None,
                });
                let (name, since) = (approval.group.clone(), since.unwrap_or(unix));
                let proof = Proof::Approved { group: name, since };
                self.register(join.client, join.request, (group, limit), (proof, false), now)
            }
            false => refused(join.request, Refusal::Busy),
        };
        self.answer(join.client, join.request, answer, now);
    }

    /// Returns whether the group exists now.
    fn make_group(&mut self, group: Group, name: &str, now: Time) -> bool {
        let Some(settings) = &self.settings.callback else { return false };
        if self.groups.contains_key(&group) {
            return true;
        }
        let named = self.groups.keys().filter(|g| matches!(g, Group::Named(_))).count();
        if named >= settings.max_groups {
            warn!(group = name, "too many groups");
            return false;
        }
        let state = GroupState::new(settings.limits, Some(name.to_owned()), now);
        self.groups.insert(group, state);
        true
    }

    /// Where a node is registered because of the service, usually once at most.
    fn approved(
        &self,
        node: &NodeId,
    ) -> impl Iterator<Item = (plymesh_proto::RelayAddress, Group)> + use<> {
        let id = self.clients.iter().filter(|(_, c)| c.node == *node);
        let all = id.flat_map(|(_, c)| &c.registered).filter_map(|a| {
            let r = self.registrations.get(a)?;
            matches!(r.proof, Proof::Approved { .. }).then_some((*a, r.group))
        });
        all.collect::<Vec<_>>().into_iter()
    }

    fn revoke(&mut self, node: &NodeId, reason: Refusal, now: Time) {
        for (address, _) in self.approved(node) {
            self.unregister(address, Some(reason), now);
        }
        self.callback.changed |= self.callback.approvals.remove(node).is_some();
    }

    pub(super) fn sweep_callback(&mut self, now: Time, unix: UnixTime) {
        if self.settings.callback.is_none() {
            return;
        }
        let ended = self.callback.approvals.iter().filter(|(_, a)| unix >= self.end_of(a));
        for node in ended.map(|(node, _)| *node).collect::<Vec<_>>() {
            self.revoke(&node, Refusal::Busy, now);
        }
        let mut due: Vec<_> = self
            .registrations
            .values()
            .filter_map(|r| Some((r.node, r.stay()?)))
            .filter(|(node, _)| {
                let approval = self.callback.approvals.get(node);
                approval.is_some_and(|a| unix >= a.renew_at) && !self.callback.is_asked(node)
            })
            .collect();
        due.sort_by_key(|(node, _)| *node);
        let running = self.callback.asked.values().filter(|a| a.join.is_none()).count();
        for (node, stay) in due.into_iter().take(MAX_RENEWALS.saturating_sub(running)) {
            let id = self.callback.ask(node, Event::Renew(stay));
            self.callback.asked.insert(id, Asked { node, join: None });
        }
        self.callback.refused.retain(|_, (until, ..)| now < *until);
        self.callback.sources.retain(|_, b| !b.is_full(now));
        self.groups.retain(|g, state| !matches!(g, Group::Named(_)) || !state.members.is_empty());
    }
}

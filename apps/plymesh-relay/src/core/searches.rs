//! Finding nodes that are connected to other relays.
//!
//! Every relay that shares the group is asked, and the first one that has the node counts.
//! Answers are kept for a short time, including that nobody has it. So nodes cannot cause
//! many more questions than they ask themselves.

use std::collections::HashMap;
use std::time::Duration;

use plymesh_proto::control::FromRelay;
use plymesh_proto::identity::NodeId;
use plymesh_proto::peering::Message;
use plymesh_proto::{RelayAddress, RelayTag, Time};

use super::{Core, Group};

const MAX_SEARCHES: usize = 4096;
const ASK_AGAIN: Duration = Duration::from_millis(300);
/// How long to wait for all answers.
const TIMEOUT: Duration = Duration::from_secs(1);
const KEEP_FOUND: Duration = Duration::from_secs(10);
/// Nodes ask again after this time at the earliest.
const KEEP_MISSING: Duration = Duration::from_secs(1);

type Key = (Group, NodeId);

enum State {
    Asking {
        again: Time,
        /// Relays that have not answered yet.
        open: Vec<RelayTag>,
        /// Sessions of nodes, with their request.
        waiting: Vec<(u64, u32)>,
    },
    Done(Option<RelayAddress>),
}

struct Search {
    key: Key,
    state: State,
    /// When to stop waiting, or to forget the result.
    until: Time,
}

#[derive(Default)]
pub struct Searches {
    /// By the number of the question.
    all: HashMap<u32, Search>,
    keys: HashMap<Key, u32>,
    last: u32,
    /// Not later than the first one that has something to do.
    pub due: Option<Time>,
}

impl Searches {
    fn remove(&mut self, request: u32) -> Option<Search> {
        let s = self.all.remove(&request)?;
        self.keys.remove(&s.key);
        Some(s)
    }

    /// Nodes behind this relay cannot be reached now.
    pub fn forget(&mut self, relay: RelayTag) {
        let there = |s: &Search| matches!(s.state, State::Done(Some(a)) if a.relay() == relay);
        self.retain(|s| !there(s));
    }

    fn retain(&mut self, f: impl Fn(&Search) -> bool) {
        let keys = &mut self.keys;
        self.all.retain(|_, s| {
            let stays = f(s);
            if !stays {
                keys.remove(&s.key);
            }
            stays
        });
    }

    fn wake_at(&mut self, at: Time) {
        self.due = Some(self.due.map_or(at, |due| due.min(at)));
    }
}

impl Core {
    /// Looks for a node on behalf of another one. The answer comes now or later.
    pub(super) fn search(
        &mut self,
        id: u64,
        request: u32,
        key: Key,
        now: Time,
    ) -> Option<FromRelay> {
        let found = |address| Some(FromRelay::Found { request, address });
        if let Some(number) = self.searches.keys.get(&key).copied()
            && let Some(s) = self.searches.all.get_mut(&number)
        {
            match &mut s.state {
                State::Asking { waiting, .. } => {
                    if !waiting.contains(&(id, request)) {
                        waiting.push((id, request));
                    }
                    return None;
                }
                State::Done(address) if now < s.until => return found(*address),
                State::Done(_) => drop(self.searches.remove(number)),
            }
        }
        // Nobody may use up what the others need.
        let may_ask = self.clients.get_mut(&id).is_some_and(|c| c.searches.take(1, now));
        if self.peers.is_empty() || !may_ask || self.searches.all.len() >= MAX_SEARCHES {
            return found(None);
        }
        let open: Vec<_> = self
            .peers
            .iter_mut()
            .filter_map(|(t, p)| p.can_find(&key.0, now).then_some(*t))
            .collect();
        if open.is_empty() {
            return found(None);
        }
        let number = self.searches.last.wrapping_add(1);
        self.searches.last = number;
        let question = Message::Lookup { request: number, group: key.0, node: key.1 };
        open.iter().for_each(|tag| self.send_to_peer(*tag, &question, now));
        let state = State::Asking { again: now + ASK_AGAIN, open, waiting: vec![(id, request)] };
        self.searches.all.insert(number, Search { key, state, until: now + TIMEOUT });
        self.searches.keys.insert(key, number);
        self.searches.wake_at(now + ASK_AGAIN);
        None
    }

    /// Another relay has answered.
    pub(super) fn on_found(
        &mut self,
        peer: RelayTag,
        number: u32,
        address: Option<RelayAddress>,
        now: Time,
    ) {
        let Some(s) = self.searches.all.get_mut(&number) else { return };
        let State::Asking { open, .. } = &mut s.state else { return };
        let Some(i) = open.iter().position(|p| *p == peer) else { return };
        open.swap_remove(i);
        if address.is_some() || open.is_empty() {
            self.finish(number, address, now);
        }
    }

    fn finish(&mut self, number: u32, address: Option<RelayAddress>, now: Time) {
        let Some(s) = self.searches.all.get_mut(&number) else { return };
        let done = std::mem::replace(&mut s.state, State::Done(address));
        s.until = now + if address.is_some() { KEEP_FOUND } else { KEEP_MISSING };
        let State::Asking { waiting, .. } = done else { return };
        for (id, request) in waiting {
            self.send(id, &FromRelay::Found { request, address }, now);
        }
    }

    pub(super) fn on_search_timers(&mut self, now: Time) {
        if self.searches.due.is_none_or(|due| now < due) {
            return;
        }
        self.searches.due = None;
        let (mut late, mut questions) = (Vec::new(), Vec::new());
        for (number, s) in &mut self.searches.all {
            let State::Asking { again, open, .. } = &mut s.state else { continue };
            if now >= s.until {
                late.push(*number);
                continue;
            }
            if now >= *again {
                *again = now + ASK_AGAIN;
                let question = Message::Lookup { request: *number, group: s.key.0, node: s.key.1 };
                questions.extend(open.iter().map(|tag| (*tag, question.clone())));
            }
            let next = (*again).min(s.until);
            self.searches.due = Some(self.searches.due.map_or(next, |due| due.min(next)));
        }
        questions.into_iter().for_each(|(tag, q)| self.send_to_peer(tag, &q, now));
        late.into_iter().for_each(|number| self.finish(number, None, now));
    }

    pub(super) fn sweep_searches(&mut self, now: Time) {
        self.searches.retain(|s| matches!(s.state, State::Asking { .. }) || now < s.until);
    }
}

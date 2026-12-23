//! Settles on one session when two nodes connect to each other at the same time.
//!
//! 1. By default the session started by the node with the smaller
//!    [`NodeId`] is used.
//! 2. A responder states, signed, whether it is idle, connecting too, or already
//!    connected ([`Standing`]).
//! 3. The initiator sends [`Signal::Open`] as soon as it uses a session. The
//!    responder uses it only after receiving that, never merely because it answered.
//! 4. A node whose own attempt failed asks the peer to use the other session, with
//!    [`Signal::Promote`].
//! 5. The smaller node, once it has a spare session, waits only [`GRACE`] for its
//!    own attempt. Then it yields: it promotes the spare, and holds back its own
//!    session if that still completes. Giving up its own outright would be wrong,
//!    since the spare may turn out not to work.
//!
//! A session in use is therefore never swapped for another one, unless the peer
//! restarted. Every decision relies on verified identities only.

use std::time::Duration;

pub use crate::attempt::AttemptId;
use crate::handshake::Standing;
use crate::identity::NodeId;
use crate::session::Signal;

/// How long to wait for one's own attempt once a spare session exists. Call
/// [`Resolver::on_grace`] when it has passed.
pub const GRACE: Duration = Duration::from_secs(1);

/// What to do with the session that came out of an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Action {
    Signal(Signal),
    Close,
}

pub type Actions = Vec<(AttemptId, Action)>;

/// Tracks all attempts between this node and one peer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Resolver {
    smaller: bool,
    /// Our unfinished attempt.
    connecting: Option<AttemptId>,
    /// We promoted the peer's session, see rule 5.
    yielded: bool,
    /// Our finished attempt, on hold.
    waiting: Option<AttemptId>,
    /// The peer's attempt that we answered.
    inbound: Option<AttemptId>,
    active: Option<AttemptId>,
}

impl Resolver {
    pub fn new(me: &NodeId, peer: &NodeId) -> Self {
        Self {
            smaller: me < peer,
            connecting: None,
            yielded: false,
            waiting: None,
            inbound: None,
            active: None,
        }
    }

    /// The session to use, if any.
    pub fn active(&self) -> Option<AttemptId> {
        self.active
    }

    /// Whether there is neither a session nor an attempt.
    pub fn is_idle(&self) -> bool {
        self.active.is_none()
            && self.inbound.is_none()
            && self.waiting.is_none()
            && self.connecting.is_none()
    }

    /// Registers an attempt before it is started. If this returns `false`, a session
    /// exists or is on its way, and the attempt should be dropped.
    pub fn connect(&mut self, id: AttemptId) -> bool {
        let idle = self.is_idle();
        if idle {
            self.connecting = Some(id);
        }
        idle
    }

    /// The peer's attempt was verified. Returns the standing to answer with.
    pub fn on_inbound(&mut self, id: AttemptId) -> Standing {
        self.inbound = Some(id);
        if self.connecting.is_some() || self.waiting.is_some() {
            Standing::Connecting
        } else if self.active.is_some() {
            Standing::Connected
        } else {
            Standing::Idle
        }
    }

    /// Our attempt completed, and the peer reported `peer` as its standing.
    pub fn on_completed(&mut self, id: AttemptId, peer: Standing) -> Actions {
        if self.connecting != Some(id) {
            return vec![(id, Action::Close)];
        }
        self.connecting = None;
        let yielded = std::mem::take(&mut self.yielded);
        let hold = if self.smaller {
            yielded && peer != Standing::Idle && self.inbound.is_some()
        } else {
            match peer {
                Standing::Idle => false,
                Standing::Connecting => true,
                // The peer uses the session it started, and its signal is on the way.
                // If we do not know that session, we restarted and it is obsolete.
                Standing::Connected => self.inbound.is_some(),
            }
        };
        if hold {
            self.waiting = Some(id);
            return vec![];
        }
        self.active = Some(id);
        let mut out = vec![(id, Action::Signal(Signal::Open))];
        out.extend(self.inbound.take().map(|spare| (spare, Action::Close)));
        out
    }

    /// Our attempt failed or timed out.
    pub fn on_failed(&mut self, id: AttemptId) -> Actions {
        if self.connecting != Some(id) {
            return vec![];
        }
        self.connecting = None;
        if std::mem::take(&mut self.yielded) {
            return vec![];
        }
        self.promote_inbound()
    }

    /// [`GRACE`] has passed since [`on_inbound`](Self::on_inbound).
    pub fn on_grace(&mut self) -> Actions {
        if !self.smaller || self.connecting.is_none() || self.yielded || self.inbound.is_none() {
            return vec![];
        }
        self.yielded = true;
        self.promote_inbound()
    }

    fn promote_inbound(&self) -> Actions {
        self.inbound.map(|id| (id, Action::Signal(Signal::Promote))).into_iter().collect()
    }

    /// The peer sent a signal on a session.
    pub fn on_signal(&mut self, id: AttemptId, signal: Signal) -> Actions {
        match signal {
            Signal::Open if self.inbound == Some(id) => {
                self.inbound = None;
                self.connecting = None;
                self.yielded = false;
                let obsolete = self.active.replace(id).into_iter().chain(self.waiting.take());
                obsolete.map(|old| (old, Action::Close)).collect()
            }
            Signal::Promote if self.waiting == Some(id) => {
                self.waiting = None;
                self.inbound = None;
                self.active = Some(id);
                vec![(id, Action::Signal(Signal::Open))]
            }
            _ => vec![],
        }
    }

    /// A session was closed by the peer, was reset, or expired.
    pub fn on_closed(&mut self, id: AttemptId) {
        for slot in [&mut self.active, &mut self.inbound, &mut self.waiting] {
            slot.take_if(|s| *s == id);
        }
    }

    /// Call this for every attempt passed to [`on_inbound`](Self::on_inbound), some
    /// time after [`TIMEOUT`](crate::attempt::TIMEOUT). If the peer does not use the
    /// session by then, it never will.
    pub fn on_inbound_expired(&mut self, id: AttemptId) -> Actions {
        if self.active == Some(id) {
            return vec![];
        }
        self.inbound.take_if(|s| *s == id);
        vec![(id, Action::Close)]
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashSet};

    use super::*;

    /// Indices of the smaller and the larger node. An attempt has the index of the
    /// node that started it as its ID.
    const S: usize = 0;
    const L: usize = 1;

    const OPEN: Action = Action::Signal(Signal::Open);
    const PROMOTE: Action = Action::Signal(Signal::Promote);

    /// What happens to the attempt of one node.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fate {
        Works,
        NeverArrives,
        ReplyLost,
        NotStarted,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
    enum Event {
        Connect(usize),
        Request(usize),
        Reply(usize, Standing),
        TimedOut(usize),
        Grace(usize),
        Expired(usize),
        /// Receiver, session, action of the other node.
        Peer(usize, AttemptId, Action),
    }

    #[derive(Clone, PartialEq, Eq, Hash)]
    struct World {
        nodes: [Resolver; 2],
        pending: BTreeSet<Event>,
        /// How often each node changed its active session.
        switches: [u8; 2],
        tried: [bool; 2],
    }

    impl World {
        fn new(fates: [Fate; 2]) -> Self {
            let ids = [NodeId::from_bytes([0; 32]), NodeId::from_bytes([1; 32])];
            let started = [S, L].into_iter().filter(|n| fates[*n] != Fate::NotStarted);
            World {
                nodes: [Resolver::new(&ids[S], &ids[L]), Resolver::new(&ids[L], &ids[S])],
                pending: started.map(Event::Connect).collect(),
                switches: [0; 2],
                tried: [false; 2],
            }
        }

        fn send(&mut self, from: usize, actions: Actions) {
            self.pending.extend(actions.into_iter().map(|(id, a)| Event::Peer(1 - from, id, a)));
        }

        fn enabled(&self, e: &Event) -> bool {
            match e {
                // Happens later than any timeout of the peer and any signal on its way.
                Event::Expired(n) => {
                    let (peer, id) = (1 - n, (1 - n) as AttemptId);
                    self.nodes[peer].connecting != Some(id)
                        && self.nodes[peer].waiting != Some(id)
                        && !self.pending.contains(&Event::Peer(*n, id, OPEN))
                        && !self.pending.contains(&Event::Peer(peer, id, PROMOTE))
                }
                // Cannot be decrypted before the handshake has completed.
                Event::Peer(n, id, _) if *id == *n as AttemptId => {
                    !self.pending.iter().any(|p| matches!(p, Event::Reply(i, _) if i == n))
                }
                _ => true,
            }
        }

        fn step(&self, e: &Event, fates: [Fate; 2]) -> World {
            let mut w = self.clone();
            w.pending.remove(e);
            let before = w.nodes.each_ref().map(|n| n.active);
            match *e {
                Event::Connect(n) => {
                    if w.nodes[n].connect(n as AttemptId) {
                        w.tried[n] = true;
                        w.pending.insert(match fates[n] {
                            Fate::NeverArrives => Event::TimedOut(n),
                            _ => Event::Request(n),
                        });
                    }
                }
                Event::Request(from) => {
                    let to = 1 - from;
                    let standing = w.nodes[to].on_inbound(from as AttemptId);
                    w.pending.extend([Event::Expired(to), Event::Grace(to)]);
                    w.pending.insert(match fates[from] {
                        Fate::ReplyLost => Event::TimedOut(from),
                        _ => Event::Reply(from, standing),
                    });
                }
                Event::Reply(n, standing) => {
                    let out = w.nodes[n].on_completed(n as AttemptId, standing);
                    w.send(n, out);
                }
                Event::Grace(n) => {
                    let out = w.nodes[n].on_grace();
                    w.send(n, out);
                }
                Event::TimedOut(n) => {
                    let out = w.nodes[n].on_failed(n as AttemptId);
                    w.send(n, out);
                }
                Event::Expired(n) => {
                    let out = w.nodes[n].on_inbound_expired((1 - n) as AttemptId);
                    w.send(n, out);
                }
                Event::Peer(n, id, Action::Signal(signal)) => {
                    let out = w.nodes[n].on_signal(id, signal);
                    w.send(n, out);
                }
                Event::Peer(n, id, Action::Close) => w.nodes[n].on_closed(id),
            }
            for (n, before) in before.into_iter().enumerate() {
                w.switches[n] += u8::from(w.nodes[n].active != before);
            }
            w
        }
    }

    /// Tries every order of events. Returns the number of states and all final ones.
    fn explore(fates: [Fate; 2]) -> (usize, Vec<World>) {
        let start = World::new(fates);
        let mut seen = HashSet::from([start.clone()]);
        let mut stack = vec![start];
        let mut finals = Vec::new();
        while let Some(w) = stack.pop() {
            let ready: Vec<_> = w.pending.iter().filter(|e| w.enabled(e)).cloned().collect();
            if ready.is_empty() {
                assert!(w.pending.is_empty(), "stuck: {:?}", w.pending);
                finals.push(w);
                continue;
            }
            for e in ready {
                let next = w.step(&e, fates);
                if seen.insert(next.clone()) {
                    stack.push(next);
                }
            }
        }
        (seen.len(), finals)
    }

    #[test]
    fn every_ordering_converges() {
        use Fate::*;
        let all = [Works, NeverArrives, ReplyLost, NotStarted];
        let mut total = 0;
        for fates in all.iter().flat_map(|s| all.map(|l| [*s, l])) {
            let (states, finals) = explore(fates);
            total += states;
            for w in finals {
                let context = format!("{fates:?}: {:?}", w.nodes);
                let active = w.nodes.each_ref().map(|n| n.active);
                assert_eq!(active[S], active[L], "disagreement, {context}");
                // Otherwise application data could get lost in an abandoned session.
                assert!(w.switches.iter().all(|n| *n <= 1), "switched, {context}");
                // Any attempt that can work must lead to a session.
                let usable = [S, L].iter().any(|n| w.tried[*n] && fates[*n] == Works);
                assert_eq!(active[S].is_some(), usable, "{context}");
            }
        }
        assert!(total > 500, "only {total} states explored");
    }

    #[test]
    fn restarted_peer_replaces_the_old_session() {
        let peer = NodeId::from_bytes([1; 32]);
        for me in [0, 2] {
            let me = NodeId::from_bytes([me; 32]);
            let mut old = Resolver::new(&me, &peer);
            assert!(old.connect(10));
            old.on_completed(10, Standing::Idle);
            let mut restarted = Resolver::new(&peer, &me);
            assert!(restarted.connect(11));
            assert_eq!(old.on_inbound(11), Standing::Connected);
            assert_eq!(old.active(), Some(10), "unproven, must not replace the old session");
            assert_eq!(restarted.on_completed(11, Standing::Connected), [(11, OPEN)]);
            assert_eq!(old.on_signal(11, Signal::Open), [(10, Action::Close)]);
            assert_eq!((old.active(), restarted.active()), (Some(11), Some(11)));
        }
    }
}

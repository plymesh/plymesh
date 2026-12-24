//! What connections need to know about relays: which node each one is, and how much this node
//! may send through it.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use plymesh_proto::carrier::Remote;
use plymesh_proto::control::Limit;
use plymesh_proto::identity::NodeId;
use plymesh_proto::{RelayAddress, Time};

use super::budget::Budget;

#[derive(Debug)]
struct Relay {
    node: NodeId,
    /// For all addresses without a limit of their own.
    shared: Option<Budget>,
    own: BTreeMap<RelayAddress, Option<Budget>>,
}

/// Relays by their numbers.
#[derive(Debug, Default)]
pub struct Relays(Mutex<BTreeMap<u64, Relay>>);

impl Relays {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<u64, Relay>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add(&self, relay: u64, node: NodeId) {
        self.lock().insert(relay, Relay { node, shared: None, own: BTreeMap::new() });
    }

    pub fn remove(&self, relay: u64) {
        self.lock().remove(&relay);
    }

    pub fn get(&self, relay: u64) -> Option<NodeId> {
        self.lock().get(&relay).map(|r| r.node)
    }

    /// The relay passes on only so much of what comes from this address of the node.
    pub fn set_limit(&self, relay: u64, local: RelayAddress, limit: Limit) {
        let mut all = self.lock();
        let Some(r) = all.get_mut(&relay) else { return };
        let budget = match limit.is_shared {
            true => {
                r.own.remove(&local);
                &mut r.shared
            }
            false => r.own.entry(local).or_default(),
        };
        let rate = limit.rate as f64;
        match budget {
            _ if limit.rate == 0 => *budget = None,
            Some(b) => b.rate = rate,
            None => *budget = Some(Budget::new(rate)),
        }
    }

    /// The budget for packets to this remote, if there is a limit.
    pub(super) fn with_budget<T>(
        &self,
        remote: &Remote,
        f: impl FnOnce(&mut Budget) -> T,
    ) -> Option<T> {
        let Remote::Relayed { relay, local, .. } = remote else { return None };
        let mut all = self.lock();
        let r = all.get_mut(relay)?;
        match r.own.get_mut(local) {
            Some(own) => own.as_mut(),
            None => r.shared.as_mut(),
        }
        .map(f)
    }

    /// Bytes per second that the relay lets through, if there is a limit.
    pub fn limit(&self, remote: &Remote) -> Option<f64> {
        self.with_budget(remote, |b| b.rate)
    }

    pub(super) fn reserve(&self, remote: &Remote, size: usize, now: Time) -> Option<Time> {
        self.with_budget(remote, |b| b.reserve(size, now))
    }

    pub(super) fn correct(&self, remote: &Remote, bytes: i64, now: Time) {
        self.with_budget(remote, |b| b.correct(bytes, now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_share_a_limit_or_have_their_own() {
        let relays = Relays::default();
        relays.add(1, NodeId::from_bytes([1; 32]));
        let to = |relay, local| {
            let (local, peer) = (RelayAddress(local), RelayAddress(99));
            Remote::Relayed { relay, local, peer }
        };
        let set = |local, rate, is_shared| {
            relays.set_limit(1, RelayAddress(local), Limit { rate, is_shared });
        };
        let limits = || [1, 2, 3].map(|local| relays.limit(&to(1, local)));
        assert_eq!(limits(), [None; 3]);
        set(1, 1000, true);
        set(2, 1000, true);
        set(3, 500, false);
        assert_eq!(limits(), [Some(1000.0), Some(1000.0), Some(500.0)]);
        assert_eq!(relays.limit(&to(2, 1)), None);
        let now = Time::from_secs(10);
        relays.correct(&to(1, 1), 1000, now);
        let next = |local| relays.reserve(&to(1, local), 0, now).unwrap();
        assert!(next(2) > now && next(3) < now);
        // Without a limit of its own, but also not that of the others.
        set(3, 0, false);
        set(1, 2000, true);
        assert_eq!(limits(), [Some(2000.0), Some(2000.0), None]);
        assert!(next(2) > now, "what was sent before still counts");
        set(3, 2000, true);
        assert_eq!(limits(), [Some(2000.0); 3]);
        relays.remove(1);
        assert_eq!(limits(), [None; 3]);
    }
}

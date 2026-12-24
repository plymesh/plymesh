//! What connections need to know about relays: which node each one is, and how much this node
//! may send through it.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use plymesh_proto::carrier::Remote;
use plymesh_proto::control::Limit;
use plymesh_proto::identity::NodeId;
use plymesh_proto::{RelayAddress, RelayTag, Time};

use super::budget::Budget;
use crate::relay::Address;

#[derive(Debug)]
struct Relay {
    node: NodeId,
    /// For all addresses without a limit of their own.
    shared: Option<Budget>,
    own: BTreeMap<RelayAddress, Option<Budget>>,
    addresses: Vec<Address>,
}

/// Relays by their numbers.
#[derive(Debug, Default)]
pub struct Relays(Mutex<BTreeMap<u64, Relay>>);

impl Relays {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<u64, Relay>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add(&self, relay: u64, node: NodeId) {
        self.lock().insert(
            relay,
            Relay { node, shared: None, own: BTreeMap::new(), addresses: Vec::new() },
        );
    }

    pub fn remove(&self, relay: u64) {
        self.lock().remove(&relay);
    }

    pub fn get(&self, relay: u64) -> Option<NodeId> {
        self.lock().get(&relay).map(|r| r.node)
    }

    /// The relay that the peer is connected to. It may exchange packets with the one that this
    /// node uses. Then the address of the peer begins with another tag than that of this node.
    pub fn exit(&self, remote: &Remote) -> Option<RelayTag> {
        let Remote::Relayed { relay, local, peer } = remote else { return None };
        let entry = RelayTag::from(&self.get(*relay)?);
        // Old versions have no tags in addresses, and no connections with other relays.
        Some(if local.relay() == entry { peer.relay() } else { entry })
    }

    /// Whether packets pass through a second relay.
    pub fn is_forwarded(&self, remote: &Remote) -> bool {
        let Remote::Relayed { relay, .. } = remote else { return false };
        let entry = self.get(*relay).map(|node| RelayTag::from(&node));
        entry.is_some() && self.exit(remote) != entry
    }

    /// Whether two remotes depend on the same relay.
    pub fn have_common(&self, a: &Remote, b: &Remote) -> bool {
        let used = |r: &Remote| {
            let Remote::Relayed { relay, .. } = r else { return [None; 2] };
            [self.get(*relay).map(|node| RelayTag::from(&node)), self.exit(r)]
        };
        let is_same = match (a, b) {
            (Remote::Relayed { relay: a, .. }, Remote::Relayed { relay: b, .. }) => a == b,
            _ => false,
        };
        let others = used(b);
        is_same || used(a).iter().any(|tag| tag.is_some() && others.contains(tag))
    }

    /// Sets the addresses of this node there. Returns further ones that are gone, if anything
    /// has changed.
    pub fn set_addresses(&self, relay: u64, new: Vec<Address>) -> Option<Vec<RelayAddress>> {
        let mut all = self.lock();
        let r = all.get_mut(&relay).filter(|r| r.addresses != new)?;
        let old = std::mem::replace(&mut r.addresses, new);
        let is_gone = |a: &Address| {
            a.base.is_some() && !r.addresses.iter().any(|n| (n.local, n.base) == (a.local, a.base))
        };
        Some(old.into_iter().filter(is_gone).map(|a| a.local).collect())
    }

    /// Where packets to this remote have to be sent first, if it is behind a relay.
    pub fn link(&self, remote: &Remote) -> Option<Remote> {
        let Remote::Relayed { relay, local, .. } = remote else { return None };
        let all = self.lock();
        all.get(relay)?.addresses.iter().find(|a| a.local == *local).map(|a| a.link)
    }

    /// Whether this node was given the address for a further network interface.
    pub fn is_extra(&self, relay: u64, local: RelayAddress) -> bool {
        let all = self.lock();
        let mut own = all.get(&relay).into_iter().flat_map(|r| &r.addresses);
        own.any(|a| a.local == local && a.base.is_some())
    }

    /// The same peer from all further addresses that belong to this one.
    pub fn further_ways(&self, remote: &Remote) -> Vec<Remote> {
        let Remote::Relayed { relay, local, peer } = *remote else { return Vec::new() };
        let all = self.lock();
        let own = all.get(&relay).into_iter().flat_map(|r| &r.addresses);
        let extras = own.filter(|a| a.base == Some(local));
        extras.map(|a| Remote::Relayed { relay, local: a.local, peer }).collect()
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
        let base = r.addresses.iter().find(|a| a.local == *local).and_then(|a| a.base);
        match r.own.get_mut(&base.unwrap_or(*local)) {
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
    fn a_path_may_depend_on_two_relays() {
        let relays = Relays::default();
        let ids = [1, 2, 3].map(|i| NodeId::from_bytes([i; 32]));
        (0..3).for_each(|i| relays.add(i as u64, ids[i]));
        let address = |i: usize| RelayAddress::new((&ids[i]).into(), [9; 5]);
        let path = |relay: usize, exit: usize| {
            let (local, peer) = (address(relay), address(exit));
            Remote::Relayed { relay: relay as u64, local, peer }
        };
        let tag = |i: usize| Some(RelayTag::from(&ids[i]));
        assert_eq!((relays.exit(&path(0, 0)), relays.exit(&path(0, 1))), (tag(0), tag(1)));
        assert!(!relays.is_forwarded(&path(0, 0)) && relays.is_forwarded(&path(0, 1)));
        for (a, b, expected) in [
            (path(0, 0), path(0, 1), true),
            (path(0, 1), path(1, 1), true),
            (path(0, 2), path(1, 2), true),
            (path(0, 1), path(1, 0), true),
            (path(0, 0), path(1, 1), false),
            (path(0, 1), path(2, 2), false),
        ] {
            assert_eq!(relays.have_common(&a, &b), expected, "{a:?} {b:?}");
            assert_eq!(relays.have_common(&b, &a), expected);
            let direct = Remote::Udp(([10, 0, 0, 1], 1).into());
            assert!(!relays.have_common(&a, &direct) && !relays.is_forwarded(&direct));
        }
        // An old relay, whose addresses mean nothing.
        let (local, peer) = (RelayAddress(1), RelayAddress(2));
        let old = Remote::Relayed { relay: 0, local, peer };
        assert!(relays.exit(&old) == tag(0) && !relays.is_forwarded(&old));
    }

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
        // What is sent over another interface counts, too.
        let link = Remote::Udp(([10, 0, 0, 1], 1).into());
        let address = |local, base: Option<u64>| Address {
            local: RelayAddress(local),
            base: base.map(RelayAddress),
            link,
        };
        set(1, 7, false);
        relays.set_addresses(1, vec![address(1, None), address(4, Some(1)), address(5, Some(2))]);
        assert_eq!([4, 5].map(|a| relays.limit(&to(1, a))), [Some(7.0), Some(2000.0)]);
        relays.remove(1);
        assert_eq!(limits(), [None; 3]);
    }
}

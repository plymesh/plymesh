//! Nodes without any permission of their own, which may only reach one node that wants them to.
//!
//! That node is their host. It says when it wants guests, and while it does, everyone who knows
//! its ID can become one. Whether they are welcome is for the host to find out, for example by
//! a secret that they have to know.
//!
//! What guests send and receive counts for their host.

use std::collections::{BTreeMap, HashMap};

use plymesh_proto::control::{FromRelay, Refusal};
use plymesh_proto::identity::NodeId;
use plymesh_proto::wire::{Writer, sha256};
use plymesh_proto::{RelayAddress, Time};
use tracing::{debug, info};

use super::{Core, Group, Proof, Registration, refused};

/// Most guests of one host.
pub const MAX_GUESTS: usize = 64;
/// If there is no room, a guest that has not used the relay for this long makes some. So
/// strangers cannot keep others out by just staying there.
const GUEST_IDLE: Time = Time::from_secs(30);

/// Those that want guests, and when each guest last used the relay.
#[derive(Default)]
pub(super) struct Hosts(HashMap<NodeId, BTreeMap<RelayAddress, HashMap<RelayAddress, Time>>>);

impl Hosts {
    fn guests(
        &mut self,
        node: &NodeId,
        host: &RelayAddress,
    ) -> Option<&mut HashMap<RelayAddress, Time>> {
        self.0.get_mut(node)?.get_mut(host)
    }

    /// Returns its guests.
    fn remove(&mut self, node: &NodeId, host: &RelayAddress) -> Vec<RelayAddress> {
        let Some(all) = self.0.get_mut(node) else { return Vec::new() };
        let guests = all.remove(host).unwrap_or_default();
        if all.is_empty() {
            self.0.remove(node);
        }
        guests.into_keys().collect()
    }
}

impl Registration {
    /// Where it is a guest.
    pub(super) fn host(&self) -> Option<RelayAddress> {
        match self.proof {
            Proof::Guest { host } => Some(host),
            _ => None,
        }
    }
}

/// Whether packets may go from one of these nodes to the other, as far as this is about guests.
pub(super) fn may_reach(
    from: (RelayAddress, &Registration),
    to: (RelayAddress, &Registration),
) -> bool {
    from.1.host().is_none_or(|h| h == to.0) && to.1.host().is_none_or(|h| h == from.0)
}

/// What the address of a guest depends on. One node can be the guest of several hosts, and
/// belong to their groups as well.
pub(super) fn scope(group: &Group, host: &NodeId) -> [u8; 32] {
    let w = Writer::new().var(b"plymesh-guest-v1").fixed(host.as_bytes());
    sha256(&w.fixed(group.scope()).finish())
}

impl Core {
    /// A node wants guests, or no more of them.
    pub(super) fn on_host(
        &mut self,
        id: u64,
        request: u32,
        (address, on): (RelayAddress, bool),
        now: Time,
    ) -> FromRelay {
        let Some(r) = self.registrations.get(&address).filter(|r| r.client == id) else {
            return refused(request, Refusal::NotRegistered);
        };
        if !on {
            self.stop_hosting(address, now);
            return FromRelay::Accepted { request };
        }
        if !r.may_host {
            debug!(node = %r.node, "may not have guests");
            return refused(request, Refusal::NotAllowed);
        }
        debug!(node = %r.node, "wants guests");
        self.hosts.0.entry(r.node).or_default().entry(address).or_default();
        FromRelay::Accepted { request }
    }

    /// Its guests have to leave.
    pub(super) fn stop_hosting(&mut self, address: RelayAddress, now: Time) {
        let Some(node) = self.registrations.get(&address).map(|r| r.node) else { return };
        for guest in self.hosts.remove(&node, &address) {
            self.unregister(guest, Some(Refusal::NotRegistered), now);
        }
    }

    pub(super) fn on_guest(
        &mut self,
        id: u64,
        request: u32,
        host: &NodeId,
        now: Time,
    ) -> FromRelay {
        // The host may be in several groups. All lead to it.
        let found = self.hosts.0.get(host).and_then(|all| all.keys().next().copied());
        let found = found.and_then(|a| Some((a, self.registrations.get(&a)?)));
        let (Some((address, r)), Some(c)) = (found, self.clients.get(&id)) else {
            return refused(request, Refusal::NotRegistered);
        };
        let (group, limit, node) = (r.group, r.limit, c.node);
        if node == *host {
            return refused(request, Refusal::NotAllowed);
        }
        let own = self.key.relay_address(&scope(&group, host), &node);
        let Some(guests) = self.hosts.guests(host, &address) else {
            return refused(request, Refusal::NotRegistered);
        };
        if !guests.contains_key(&own) && guests.len() >= MAX_GUESTS {
            let idle = guests.iter().filter(|(_, used)| now >= **used + GUEST_IDLE);
            let Some(oldest) = idle.min_by_key(|(_, used)| **used).map(|(a, _)| *a) else {
                info!(%host, "too many guests");
                return refused(request, Refusal::Busy);
            };
            self.unregister(oldest, Some(Refusal::Busy), now);
        }
        let proof = Proof::Guest { host: address };
        let answer = self.register(id, request, (group, limit), (proof, false), now);
        if let (FromRelay::Registered { address: own, .. }, Some(guests)) =
            (&answer, self.hosts.guests(host, &address))
        {
            guests.insert(*own, now);
        }
        answer
    }

    /// A registration has ended.
    pub(super) fn on_unregistered(&mut self, address: RelayAddress, r: &Registration, now: Time) {
        if let Some(host) = r.host() {
            let node = self.registrations.get(&host).map(|h| h.node);
            if let Some(guests) = node.and_then(|n| self.hosts.guests(&n, &host)) {
                guests.remove(&address);
            }
        }
        for guest in self.hosts.remove(&r.node, &address) {
            self.unregister(guest, Some(Refusal::NotRegistered), now);
        }
    }

    /// Whose limit counts for what a node sends.
    pub(super) fn payer(&self, address: &RelayAddress) -> Option<(NodeId, bool)> {
        let r = self.registrations.get(address)?;
        let r = r.host().map_or(Some(r), |host| self.registrations.get(&host))?;
        Some((r.node, r.limit.is_shared))
    }

    /// A packet went from one node to the other.
    pub(super) fn on_used(&mut self, from: RelayAddress, to: RelayAddress, now: Time) {
        for guest in [from, to] {
            let Some(host) = self.registrations.get(&guest).and_then(Registration::host) else {
                continue;
            };
            let node = self.registrations.get(&host).map(|h| h.node);
            let guests = node.and_then(|n| self.hosts.guests(&n, &host));
            if let Some(used) = guests.and_then(|g| g.get_mut(&guest)) {
                *used = now;
            }
        }
    }
}

//! Nodes without a certificate that a member has invited. Each can only reach that member,
//! which gives it a certificate.
//!
//! Invitations are not kept after a restart. Whoever has made them uploads them again.

use std::collections::HashMap;

use plymesh_proto::control::{FromRelay, Refusal};
use plymesh_proto::identity::NodeId;
use plymesh_proto::invite::{Invitation, Pass};
use plymesh_proto::membership::claimed_network;
use plymesh_proto::{RelayAddress, Time};
use tracing::{debug, info};

use super::{Core, Group, Proof, Registration, UnixTime, refused};

/// Most of one network that are valid at the same time.
const MAX_INVITATIONS: usize = 256;

pub(super) struct Invited {
    admin: NodeId,
    not_after: UnixTime,
    /// Who uses it. Only one node can at a time, so that nobody fills the network with it.
    by: Option<RelayAddress>,
}

pub(super) type Invitations = HashMap<[u8; 32], Invited>;

impl Registration {
    /// Whether packets may go from one of these nodes to the other, as far as this is about
    /// invitations.
    pub(super) fn may_reach(&self, other: &Self) -> bool {
        let accepts = |a: &Self, b: &Self| match a.proof {
            Proof::Invited { admin, .. } => b.node == admin && !b.is_invited(),
            _ => true,
        };
        accepts(self, other) && accepts(other, self)
    }

    pub(super) fn is_invited(&self) -> bool {
        matches!(self.proof, Proof::Invited { .. })
    }
}

impl Core {
    pub(super) fn on_invitation(
        &mut self,
        id: u64,
        request: u32,
        signed: &[u8],
        unix: UnixTime,
    ) -> FromRelay {
        let found = claimed_network(signed).ok().filter(|n| self.is_admitted(id, n));
        let found = found.and_then(|n| Some((n, Invitation::verify(signed, &n).ok()?)));
        let Some((network, new)) = found else { return refused(request, Refusal::NotAllowed) };
        let Some(group) = self.groups.get_mut(&Group::Network(network)) else {
            return refused(request, Refusal::NotAllowed);
        };
        group.invitations.retain(|_, i| unix < i.not_after);
        if unix >= new.not_after {
            return refused(request, Refusal::NotValidNow);
        }
        let is_known = group.invitations.contains_key(&new.pass);
        if !is_known && group.invitations.len() >= MAX_INVITATIONS {
            return refused(request, Refusal::Busy);
        }
        debug!(%network, admin = %new.admin, "invitation");
        let entry = group.invitations.entry(new.pass);
        entry.or_insert(Invited { admin: new.admin, not_after: new.not_after, by: None });
        FromRelay::Accepted { request }
    }

    pub(super) fn on_invited(
        &mut self,
        id: u64,
        request: u32,
        pass: &Pass,
        now: Time,
        unix: UnixTime,
    ) -> FromRelay {
        let hash = pass.hash();
        let mut all = self.groups.iter().filter(|(g, _)| matches!(g, Group::Network(_)));
        let found = all.find_map(|(g, s)| Some((*g, s.invitations.get(&hash)?)));
        let (Some((group, i)), Some(c)) = (found, self.clients.get(&id)) else {
            return refused(request, Refusal::NotAllowed);
        };
        if unix >= i.not_after {
            return refused(request, Refusal::NotValidNow);
        }
        let (admin, until, previous) = (i.admin, i.not_after, i.by);
        let own = self.key.relay_address(group.scope(), &c.node);
        let is_member = |r: &Registration| r.client == id && !r.is_invited();
        let limit = self.settings.limit_of(&c.node, &group, None);
        if self.registrations.get(&own).is_some_and(is_member) {
            // It has a certificate already, which permits more.
            return refused(request, Refusal::NotAllowed);
        }
        if let Some(previous) = previous.filter(|p| *p != own)
            && self.registrations.get(&previous).is_some_and(Registration::is_invited)
        {
            info!("another node has the same invitation");
            self.unregister(previous, Some(Refusal::NotAllowed), now);
        }
        let answer =
            self.register(id, request, (group, limit), Proof::Invited { admin, until }, now);
        if let FromRelay::Registered { address, .. } = &answer
            && let Some(i) = self.groups.get_mut(&group).and_then(|g| g.invitations.get_mut(&hash))
        {
            i.by = Some(*address);
        }
        answer
    }
}

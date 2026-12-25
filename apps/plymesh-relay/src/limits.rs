//! How much nodes may send.
//!
//! What a node has used belongs to its identity and not to a session. So nobody gets more by
//! connecting several times.

use std::collections::HashMap;

use plymesh_proto::Time;
use plymesh_proto::control::Limit;
use plymesh_proto::identity::NodeId;

use crate::bucket::Bucket;
use crate::core::{Group, Settings};

/// Whose limit was reached, in the order of [`Usage::over_limit`](crate::core::Usage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reached {
    Node,
    Group,
    Relay,
    /// Of the connection to another relay.
    Peer,
}

/// Which limits apply to a packet, in addition to that of the relay.
pub struct Packet<'a> {
    /// The sender and whether its limit is shared, unless it is connected to another relay.
    pub node: Option<(&'a NodeId, bool)>,
    pub group: (&'a Group, &'a mut Bucket),
    /// Of the connection to another relay.
    pub peer: Option<&'a mut Bucket>,
}

struct Quota {
    /// For all groups without a limit of their own.
    shared: Bucket,
    own: HashMap<Group, Bucket>,
}

/// What all nodes have used lately.
pub struct Quotas {
    relay: Bucket,
    nodes: HashMap<NodeId, Quota>,
}

impl Settings {
    /// What a node may send in a group. The most specific limit counts: that of the node,
    /// then of the token it came with, of the network, and of all nodes.
    pub fn limit_of(&self, node: &NodeId, group: &Group, token: Option<&[u8; 32]>) -> Limit {
        let of_node = self.nodes.get(node).copied().flatten();
        let of_group = match group {
            Group::Access => token.and_then(|t| self.tokens.get(t).copied().flatten()),
            Group::Network(id) => self.networks.get(id).and_then(|n| n.node_rate),
            Group::Named(_) => None,
        };
        match (of_node, of_group) {
            (None, Some(rate)) => Limit { rate, is_shared: false },
            (rate, _) => Limit { rate: rate.unwrap_or(self.node_rate), is_shared: true },
        }
    }
}

impl Quotas {
    /// `rate` is for all nodes together, in bytes per second.
    pub fn new(rate: u64, now: Time) -> Self {
        Self { relay: Bucket::bytes(rate, now), nodes: HashMap::new() }
    }

    /// The limit of a node has changed, or it is new.
    pub fn set(&mut self, node: NodeId, group: Group, limit: Limit, now: Time) {
        let shared = || Bucket::bytes(limit.rate, now);
        let quota = self
            .nodes
            .entry(node)
            .or_insert_with(|| Quota { shared: shared(), own: HashMap::new() });
        let bucket = match limit.is_shared {
            true => &mut quota.shared,
            false => quota.own.entry(group).or_insert_with(shared),
        };
        bucket.set_rate(limit.rate, now);
    }

    /// Takes from all limits, or from none of them if one was reached.
    pub fn take(
        &mut self,
        Packet { node, group, peer }: Packet<'_>,
        len: usize,
        now: Time,
    ) -> Result<(), Reached> {
        let own = match node {
            Some((node, is_shared)) => {
                let quota = self.nodes.get_mut(node).ok_or(Reached::Node)?;
                Some(match is_shared {
                    true => &mut quota.shared,
                    false => quota.own.get_mut(group.0).ok_or(Reached::Node)?,
                })
            }
            None => None,
        };
        let mut all = [
            (own, Reached::Node),
            (Some(group.1), Reached::Group),
            (Some(&mut self.relay), Reached::Relay),
            (peer, Reached::Peer),
        ];
        for (bucket, reached) in &mut all {
            if bucket.as_mut().is_some_and(|b| !b.has(len, now)) {
                return Err(*reached);
            }
        }
        for bucket in all.into_iter().filter_map(|(b, _)| b) {
            bucket.take(len, now);
        }
        Ok(())
    }

    /// For a packet that has nothing to do with the nodes of this relay.
    pub fn has_room(&mut self, len: usize, now: Time) -> bool {
        self.relay.has(len, now)
    }

    pub fn take_for_relay(&mut self, len: usize, now: Time) {
        self.relay.take(len, now);
    }

    /// Forgets nodes that have left, unless they could gain something by coming back.
    pub fn sweep(&mut self, is_registered: impl Fn(&NodeId) -> bool, now: Time) {
        self.nodes.retain(|node, q| {
            let mut all = q.own.values_mut().chain([&mut q.shared]);
            is_registered(node) || all.any(|b| !b.is_full(now))
        });
    }
}

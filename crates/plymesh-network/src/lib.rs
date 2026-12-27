//! Virtual networks: who belongs to them, with which names and addresses.
//!
//! Whoever holds the [`NetworkKey`] signs a certificate for each [`Member`]. Members show it to
//! each other inside an established session. It names the
//! [`NodeId`](plymesh_proto::identity::NodeId) of the member, so it is useless to anyone else.
//! The [`Roster`] tells who else is there.
//!
//! Relays know nothing of this. What members show them is a
//! [`Permit`](plymesh_proto::issuer::Permit) from the same key, which has no addresses in it.
//!
//! Everything can end with [`params`](plymesh_proto::params) that later versions add. Times are
//! seconds since the Unix epoch.

#![forbid(unsafe_code)]

#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
mod member;
pub mod messages;
pub mod range;
mod relay;
mod roster;
mod subnet;

pub use member::{MAX_ADDRESSES, MAX_SUBNETS, Member};
/// Identifies a network by a hash of its public keys.
pub use plymesh_proto::issuer::IssuerId as NetworkId;
/// Anyone who has it can admit nodes to the network.
pub use plymesh_proto::issuer::IssuerKey as NetworkKey;
pub use relay::{MAX_RELAYS, NetworkRelay};
pub use roster::{Entry, MAX_MEMBERS, MAX_NAME, MAX_ROSTER, Roster, is_name};
pub use subnet::Subnet;

/// What the network key has signed for one member. Both parts have the same number, so that they
/// end together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Papers {
    /// A [`Member`], for the other members.
    pub certificate: Vec<u8>,
    /// A [`Permit`](plymesh_proto::issuer::Permit) for relays, which learn nothing else from it.
    pub permit: Vec<u8>,
}

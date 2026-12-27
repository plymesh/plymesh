//! Entry point for `fuzz/`, compiled only by `cargo fuzz`.

use plymesh_proto::identity::NodeId;
use plymesh_proto::issuer::claimed_issuer;

use crate::{Member, Roster};

/// Feeds `data` to every parser. Whatever they accept must have exactly one encoding, except
/// for additions.
pub fn parsers(data: &[u8]) {
    // A signature cannot be guessed, but everything before it must hold up.
    if let Ok(network) = claimed_issuer(data) {
        assert!(Member::verify(data, &network, &NodeId::from_bytes([0; 32]), None, 0).is_err());
        assert!(Roster::verify(data, &network).is_err());
    }
    crate::member::fuzz(data);
    crate::roster::fuzz(data);
    crate::messages::fuzz(data);
}

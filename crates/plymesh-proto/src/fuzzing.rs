//! Entry points for `fuzz/`, compiled only by `cargo fuzz`.

use crate::auth::{self, Role};
use crate::carrier::FrameDecoder;
use crate::control::{Candidates, FromRelay, ToRelay};
use crate::identity::{NodeId, SecretKey};
use crate::membership::{Member, NetworkId, RevocationList, claimed_network};
use crate::packet::{DataHeader, HandshakePacket, Relayed, Reset};

/// Feeds `data` to every parser. Whatever they accept must have exactly one encoding,
/// unless the format allows for extensions.
pub fn parsers(data: &[u8]) {
    if let Ok(p) = HandshakePacket::decode(data) {
        assert_eq!(p.encode(), data);
    }
    if let Ok((h, head, _)) = DataHeader::decode(data) {
        assert_eq!(h.encode(), head);
    }
    if let Ok(r) = Reset::decode(data) {
        assert_eq!(r.encode(), data);
    }
    if let Ok(r) = Relayed::decode(data) {
        assert_eq!(r.encode().unwrap(), data);
    }
    // A signature cannot be guessed, but everything before it must hold up.
    if let Ok(network) = claimed_network(data) {
        assert!(Member::verify(data, &network, &NodeId::from_bytes([0; 32]), None, 0).is_err());
        assert!(RevocationList::verify(data, &network).is_err());
    }
    crate::membership::fuzz_bodies(data);
    for role in [Role::Initiator, Role::Responder] {
        if let Ok((claims, signatures)) = auth::decode(data, role) {
            assert_eq!(claims.seal(&signatures), data);
        }
    }
    if let Ok(Some(m)) = ToRelay::decode(data) {
        assert_eq!(m.encode().unwrap(), data);
    }
    if let Ok(Some(m)) = FromRelay::decode(data) {
        assert_eq!(m.encode(), data);
    }
    if let Ok(Some(m)) = Candidates::decode(data) {
        assert_eq!(Candidates::decode(&m.encode().unwrap()), Ok(Some(m)));
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(id) = text.parse::<NodeId>() {
            assert_eq!(id.to_string(), text);
        }
        if let Ok(id) = text.parse::<NetworkId>() {
            assert_eq!(id.to_string(), text);
        }
        if let Ok(key) = SecretKey::from_secret_str(text) {
            assert_eq!(*key.to_secret_string(), text);
        }
    }
    let mut decoder = FrameDecoder::default();
    for part in data.chunks(7) {
        decoder.push(part);
        while let Ok(Some(p)) = decoder.next_packet() {
            assert!(!p.is_empty() && p.len() <= crate::MAX_DATAGRAM);
        }
    }
}

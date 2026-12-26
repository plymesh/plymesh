//! Entry points for `fuzz/`, compiled only by `cargo fuzz`.

use crate::auth::{self, Role};
use crate::carrier::Framing;
use crate::control::{Candidates, FromRelay, ToRelay};
use crate::identity::{NodeId, SecretKey};
use crate::invite::Invitation;
use crate::membership::{Member, NetworkId, RevocationList, claimed_network};
use crate::mesh::Plan;
use crate::packet::{DataHeader, Forwarded, HandshakePacket, Relayed, Reset};
use crate::peering::Message;
use crate::roster::Roster;
use crate::websocket::{self, Request, Side};

/// Feeds `data` to every parser. Whatever they accept must have exactly one encoding,
/// unless the format allows for extensions.
pub fn parsers(data: &[u8]) {
    if let Ok(p) = HandshakePacket::decode(data) {
        assert_eq!(p.encode(), data);
    }
    if let Ok((h, head, _)) = DataHeader::decode(data) {
        assert_eq!(h.encode(0), head);
    }
    if let Ok(r) = Reset::decode(data) {
        assert_eq!(r.encode(), data);
    }
    if let Ok(r) = Relayed::decode(data) {
        assert_eq!(r.encode().unwrap(), data);
    }
    if let Ok(f) = Forwarded::decode(data) {
        assert!(data.len() <= crate::MAX_DATAGRAM);
        assert_eq!(f.encode().unwrap(), data);
    }
    if let Ok(Some(m)) = Message::decode(data) {
        assert_eq!(m.encode().unwrap(), data);
    }
    if let Ok(p) = Plan::decode(data) {
        assert_eq!(p.encode().unwrap(), data);
    }
    // A signature cannot be guessed, but everything before it must hold up.
    if let Ok(network) = claimed_network(data) {
        assert!(Member::verify(data, &network, &NodeId::from_bytes([0; 32]), None, 0).is_err());
        assert!(RevocationList::verify(data, &network).is_err());
        assert!(Invitation::verify(data, &network).is_err());
        assert!(Roster::verify(data, &network).is_err());
    }
    crate::membership::fuzz_bodies(data);
    crate::roster::fuzz(data);
    crate::invite::fuzz(data);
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
    for framing in
        [Framing::Tcp, Framing::WebSocket(Side::Client), Framing::WebSocket(Side::Server)]
    {
        // The result does not depend on how the bytes arrive.
        let [once, in_parts] = [data.len().max(1), 7].map(|size| {
            let (mut decoder, mut packets) = (framing.decoder(), Vec::new());
            for part in data.chunks(size) {
                let ended = decoder.push(part).is_err();
                while let Ok(Some(p)) = decoder.next_packet() {
                    assert!(!p.is_empty() && p.len() <= crate::MAX_DATAGRAM);
                    packets.push(p);
                }
                if ended || decoder.next_packet().is_err() {
                    break;
                }
            }
            packets
        });
        assert_eq!(once, in_parts);
    }
    if let Ok(Some(len)) = websocket::head_len(data) {
        assert!(data[..len].ends_with(b"\r\n\r\n"));
    }
    let (Ok(answer) | Err(answer)) = websocket::respond(data);
    let (request, _) = Request::new("relay.test:443").unwrap();
    // The key is random, so nothing else can be the right answer.
    assert!(request.check(data).is_err() && request.check(&answer).is_err());
}

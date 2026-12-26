//! Fixed values, so that the format cannot change by accident. The expected values
//! were computed independently with Python.

use zeroize::Zeroizing;

use super::*;
use crate::auth::Role;
use crate::identity::{MLDSA_PK, NodeId, PublicKeys};
use crate::membership::NetworkId;
use crate::packet::{DataHeader, HandshakePacket, Kind, RelayAddress, Relayed, Reset};
use crate::session::{self, Event, Session, Setup, next_root};

const NODE_ID: &str = "pm1mqccadhs33lphpsgelaf4fgpa2a4fhymmds4q6pwgu6xeutxza3fyhi";
const SECRET: &str = "pmsecret1aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypsaijcemsckjrhfausukzmfuxc6mbrgiztinjwg44dsor3hq6t4p3tym";

#[test]
fn node_id() {
    let keys = PublicKeys { ed25519: [0x11; 32], mldsa: [0x22; MLDSA_PK] };
    assert_eq!(keys.node_id().to_string(), NODE_ID);
    assert_eq!(NODE_ID.parse::<NodeId>().unwrap(), keys.node_id());
}

#[test]
fn network_id() {
    let keys = PublicKeys { ed25519: [0x11; 32], mldsa: [0x22; MLDSA_PK] };
    let id = NetworkId::from_bytes(keys.fingerprint(b"plymesh-network-id-v1"));
    assert_eq!(id.to_string(), "pn1kic3caiujusca5nthstpfiuaq4fu3lzp7poakl4wm4gj5gqo457eypy");
}

#[test]
fn relay_addresses() {
    let key = SecretKey::from_secret_str(SECRET).unwrap();
    let node = NodeId::from_bytes([7; 32]);
    let address = RelayAddress::new((&key.node_id()).into(), [0xc9, 0x55, 0x8e, 0x86, 0x70]);
    assert_eq!(key.relay_address(b"ab", &node), address);
    assert_ne!(key.relay_address(b"ac", &node), key.relay_address(b"ab", &node));
}

#[test]
fn secret_key_round_trips() {
    let key = SecretKey::from_secret_str(SECRET).unwrap();
    assert_eq!(*key.to_secret_string(), SECRET);
    // Not in Debug output, which tends to end up in logs.
    assert!(!format!("{key:?}").contains(&SECRET[9..20]));
}

#[test]
fn damaged_text_is_rejected() {
    let flipped = |at: usize| {
        let mut s = NODE_ID.as_bytes().to_vec();
        s[at] = if s[at] == b'a' { b'b' } else { b'a' };
        String::from_utf8(s).unwrap()
    };
    for at in 0..NODE_ID.len() {
        assert!(flipped(at).parse::<NodeId>().is_err(), "position {at}");
        assert!(NODE_ID[..at].parse::<NodeId>().is_err());
    }
    for s in [format!("{NODE_ID}a"), NODE_ID.to_uppercase(), SECRET.into(), "pm1é".into()] {
        assert!(s.parse::<NodeId>().is_err());
    }
}

#[test]
fn packet_headers() {
    let header = DataHeader {
        session: 0x0102_0304_0506_0708,
        generation: 9,
        step: 10,
        path: 11,
        number: 12,
    };
    let expected = [4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 12];
    assert_eq!(header.encode(0), expected);
    assert_eq!(DataHeader::decode(&expected).unwrap().0, header);

    let packet = HandshakePacket {
        kind: Kind::FromInitiator,
        attempt: 1,
        token: 2,
        ack: 3,
        cookie: &[],
        fragment: Some((4, b"xy")),
    };
    let expected =
        [1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 3, 0, 4, b'x', b'y'];
    assert_eq!(packet.encode(), expected);
    assert_eq!(HandshakePacket::decode(&expected).unwrap(), packet);

    let reset = Reset::new(&header, &[7; 16]);
    let expected = [
        5, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 12, 209, 38, 187, 46, 84, 167,
        162, 72, 227, 254, 113, 158, 254, 114, 218, 236,
    ];
    assert_eq!(reset.encode(), expected);
    assert_eq!(Reset::decode(&expected).unwrap(), reset);

    let (destination, source) = (RelayAddress(1), RelayAddress(2));
    let relayed = Relayed { destination, source, packet: b"xy" };
    let expected = [6, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, b'x', b'y'];
    assert_eq!(relayed.encode().unwrap(), expected);
    assert_eq!(Relayed::decode(&expected).unwrap(), relayed);
    for len in [0, crate::MAX_PACKET + 1] {
        let packet = &vec![0; len][..];
        assert!(Relayed { destination, source, packet }.encode().is_err());
        assert!(Relayed::decode(&[&expected[..17], packet].concat()).is_err());
    }
}

/// Both sides run the same code, so only a fixed value shows that every input counts.
#[test]
fn rekey_mixes_all_secrets() {
    let root = next_root(&Zeroizing::new([1; 48]), &[2; 32], &[3; 32], &[4; 32]).unwrap();
    let hex: String = root.iter().map(|b| format!("{b:02x}")).collect();
    let expected = "18be3124d7fe58cfec10f7de2492099bd559718f878d8ef4\
        b34bb9fbefb177840d43ef13c62b33e4e04434d915caf250";
    assert_eq!(hex, expected);
}

/// The expected packets come from a separate implementation of `docs/protocol.md`.
#[test]
fn data_packets() {
    let session = |role, packets_per_key| {
        let setup = Setup {
            config: session::Config::for_test(packets_per_key, Time::from_secs(3600)),
            transcript: [1; 32],
            master: Zeroizing::new([2; 32]),
            cipher_suite: 0x1302,
            role,
            local_id: if role == Role::Initiator { 3 } else { 4 },
            peer_id: if role == Role::Initiator { 4 } else { 3 },
            peer_reset_token: [0; 16],
        };
        Session::new(setup, NOW).unwrap()
    };
    let hex = |p: &[u8]| p.iter().map(|b| format!("{b:02x}")).collect::<String>();

    let (mut i, mut r) = (session(Role::Initiator, 100), session(Role::Responder, 2));
    let path = i.open_path().unwrap();
    let first = i.seal(path, b"hi", NOW).unwrap();
    assert_eq!(
        hex(&first),
        "0400000000000000040000000000000000000000000000dcfa20bb03b5afb6b164dd46c30379ce25b94e"
    );
    assert_eq!(r.open(&first, NOW).unwrap().event, Event::Data(b"hi".to_vec()));

    // The third packet uses the second step, on the second path.
    let (p0, p1) = (r.open_path().unwrap(), r.open_path().unwrap());
    r.seal(p0, b"", NOW).unwrap();
    r.seal(p1, b"", NOW).unwrap();
    assert_eq!(
        hex(&r.seal(p1, b"hi", NOW).unwrap()),
        "0400000000000000030001000000010000000000000001ae28491396783cac2e277cca31bddf484ad642"
    );
}

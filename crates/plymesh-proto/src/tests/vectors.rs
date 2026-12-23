//! Fixed values, so that the format cannot change by accident. The expected values
//! were computed independently with Python.

use zeroize::Zeroizing;

use super::*;
use crate::identity::{MLDSA_PK, NodeId, PublicKeys};
use crate::packet::{DataHeader, HandshakePacket, Kind, Reset};
use crate::session::next_root;

const NODE_ID: &str = "pm1mqccadhs33lphpsgelaf4fgpa2a4fhymmds4q6pwgu6xeutxza3fyhi";
const SECRET: &str = "pmsecret1aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypsaijcemsckjrhfausukzmfuxc6mbrgiztinjwg44dsor3hq6t4p3tym";

#[test]
fn node_id() {
    let keys = PublicKeys { ed25519: [0x11; 32], mldsa: [0x22; MLDSA_PK] };
    assert_eq!(keys.node_id().to_string(), NODE_ID);
    assert_eq!(NODE_ID.parse::<NodeId>().unwrap(), keys.node_id());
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
    assert_eq!(header.encode(), expected);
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

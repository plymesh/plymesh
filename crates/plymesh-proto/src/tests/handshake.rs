use std::sync::{Arc, Mutex};

use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
use rustls::server::ServerSessionMemoryCache;
use rustls::{ClientConfig, ClientConnection, Connection, HandshakeKind, ServerConnection};

use super::*;
use crate::auth::{Channel, Claims, MAX_AUTH, Role};
use crate::identity::{ED25519_SIG, MLDSA_PK, MLDSA_SIG, NodeId};
use crate::session::Event;
use crate::tls;

type Slot = Arc<Mutex<Vec<u8>>>;

fn assert_talk(i: &mut Established, r: &mut Established) {
    assert_receives(i, r);
    assert_receives(r, i);
}

fn assert_receives(from: &mut Established, to: &mut Established) {
    let path = from.session.open_path().unwrap();
    let p = from.session.seal(path, b"ping", NOW).unwrap();
    assert_eq!(to.session.open(&p, NOW).unwrap().event, Event::Data(b"ping".to_vec()));
}

/// Handshake with a rewritten initiator message; returns the responder's error.
fn tamper_initiator(f: impl FnMut(&mut Vec<u8>) + Send + 'static) -> Error {
    let (mut i, mut r) = pair(&config(), &config());
    i.tamper = Some(Box::new(f));
    let (oi, or) = drive(&mut i, &mut r);
    assert!(oi.is_none(), "initiator must not complete");
    assert!(r.output().unwrap().is_empty(), "a failed responder must stay silent");
    err(or)
}

fn tamper_responder(f: impl FnMut(&mut Vec<u8>) + Send + 'static) -> Error {
    let (mut i, mut r) = pair(&config(), &config());
    r.tamper = Some(Box::new(f));
    err(drive(&mut i, &mut r).0)
}

fn xor_from_end(back: usize) -> impl FnMut(&mut Vec<u8>) + Send + 'static {
    move |m| {
        let at = m.len() - back;
        m[at] ^= 1;
    }
}

fn capture(slot: &Slot) -> crate::handshake::Tamper {
    let slot = slot.clone();
    Box::new(move |m| *slot.lock().unwrap() = m.clone())
}

#[test]
fn both_sides_agree() {
    let (a, b) = (config(), config());
    let (mut i, mut r) = establish(&a, &b);
    assert_eq!((i.peer, r.peer), (b.node_id(), a.node_id()));
    assert_eq!((&i.params[..], &r.params[..]), (&b"params"[..], &b"params"[..]));
    assert_talk(&mut i, &mut r);
}

#[test]
fn works_with_chacha20() {
    let (mut a, b) = (config(), config());
    let mut p = tls::provider();
    p.cipher_suites = vec![cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
    a.tls_mut().client = Arc::new(tls::client_config(p).unwrap());
    let (mut i, mut r) = establish(&a, &b);
    assert_talk(&mut i, &mut r);
}

#[test]
fn works_one_byte_at_a_time() {
    let (mut i, mut r) = pair(&config(), &config());
    let (mut di, mut dr) = (None, None);
    for _ in 0..4 {
        for b in i.output().unwrap() {
            dr = r.receive(&[b], NOW).unwrap().or(dr);
        }
        for b in r.output().unwrap() {
            di = i.receive(&[b], NOW).unwrap().or(di);
        }
    }
    assert_talk(&mut di.unwrap(), &mut dr.unwrap());
}

// Signatures

#[test]
fn either_bad_signature_is_fatal() {
    let (mldsa, ed25519) = (MLDSA_SIG, MLDSA_SIG + ED25519_SIG);
    assert_eq!(tamper_initiator(xor_from_end(ed25519)), Error::BadEd25519Signature);
    assert_eq!(tamper_initiator(xor_from_end(mldsa)), Error::BadMlDsaSignature);
    assert_eq!(tamper_responder(xor_from_end(ed25519)), Error::BadEd25519Signature);
    assert_eq!(tamper_responder(xor_from_end(mldsa)), Error::BadMlDsaSignature);
}

#[test]
fn one_signature_is_not_enough() {
    let blank = |from: usize, len: usize| {
        move |m: &mut Vec<u8>| {
            let at = m.len() - from;
            m[at..at + len].fill(0);
        }
    };
    let no_mldsa = blank(MLDSA_SIG, MLDSA_SIG);
    let no_ed25519 = blank(MLDSA_SIG + ED25519_SIG, ED25519_SIG);
    assert_eq!(tamper_initiator(no_mldsa), Error::BadMlDsaSignature);
    assert_eq!(tamper_initiator(no_ed25519), Error::BadEd25519Signature);
    assert_eq!(tamper_responder(no_mldsa), Error::BadMlDsaSignature);
    assert_eq!(tamper_responder(no_ed25519), Error::BadEd25519Signature);
    let omitted = |m: &mut Vec<u8>| m.truncate(m.len() - MLDSA_SIG);
    assert_eq!(tamper_initiator(omitted), Error::Decode("truncated"));
}

#[test]
fn signatures_cover_every_claim() {
    // Role 1, version 2, suite 2, standing 1, peer 32, then these:
    for (field, at) in [("session ID", 38), ("reset token", 46), ("parameters", 64)] {
        let e = tamper_initiator(move |m| m[at] ^= 1);
        assert_eq!(e, Error::BadEd25519Signature, "{field}");
        let e = tamper_responder(move |m| m[at] ^= 1);
        assert_eq!(e, Error::BadEd25519Signature, "{field}");
    }
    assert_eq!(tamper_responder(|m| m[5] = 1), Error::BadEd25519Signature, "standing");
    assert_eq!(tamper_initiator(|m| m[5] = 1), Error::Decode("bad standing"));
}

/// Some of these cannot differ without breaking TLS first, so check them directly.
#[test]
fn signatures_cover_the_channel_and_the_previous_message() {
    let claims = Claims {
        role: Role::Responder,
        standing: Standing::Idle,
        peer: NodeId::from_bytes([1; 32]),
        session_id: 1,
        reset_token: [0; 16],
        params: vec![],
        alpn: vec![],
        keys: config().key().public().clone(),
    };
    let ch = Channel { purpose: Purpose::EndToEnd, binding: [0; 32], kx_group: 1, cipher_suite: 1 };
    let base = claims.signed_content(&ch, &[0; 32]);
    let mut other = [0; 32];
    other[31] = 1;
    assert_ne!(base, claims.signed_content(&ch, &other));
    for changed in [
        Channel { purpose: Purpose::Relay, ..ch.clone() },
        Channel { binding: other, ..ch.clone() },
        Channel { kx_group: 2, ..ch.clone() },
        Channel { cipher_suite: 2, ..ch.clone() },
    ] {
        assert_ne!(base, claims.signed_content(&changed, &[0; 32]));
    }
}

#[test]
fn signature_for_another_purpose_is_rejected() {
    let key = Arc::new(SecretKey::generate().unwrap());
    let a = Config::new(key, Purpose::Relay, b"test/1").unwrap();
    let (mut i, mut r) = pair(&a, &config());
    assert_eq!(err(drive(&mut i, &mut r).1), Error::BadEd25519Signature);
}

// Identity

#[test]
fn wrong_target_is_rejected_silently() {
    let other = NodeId::from_bytes([1; 32]);
    let mut i = Handshake::initiator(config(), other).unwrap();
    let mut r = Handshake::responder(config(), accept_all()).unwrap();
    let (oi, or) = drive(&mut i, &mut r);
    assert!(oi.is_none());
    assert_eq!(err(or), Error::WrongTarget);
    assert!(r.output().unwrap().is_empty());
}

#[test]
fn impostor_with_its_own_identity_is_rejected() {
    let mut i = Handshake::initiator(config(), config().node_id()).unwrap();
    let mut r = Handshake::responder(config(), accept_all()).unwrap();
    r.ignore_target = true;
    assert_eq!(err(drive(&mut i, &mut r).0), Error::PeerMismatch);
}

#[test]
fn impostor_with_the_victims_public_keys_is_rejected() {
    let victim = config();
    let mut i = Handshake::initiator(config(), victim.node_id()).unwrap();
    let mut r = Handshake::responder(config(), accept_all()).unwrap();
    r.ignore_target = true;
    let keys = victim.key().public().clone();
    r.tamper = Some(Box::new(move |m| {
        let at = m.len() - MLDSA_SIG - ED25519_SIG - MLDSA_PK - 32;
        m[at..at + 32].copy_from_slice(&keys.ed25519);
        m[at + 32..at + 32 + MLDSA_PK].copy_from_slice(&keys.mldsa);
    }));
    assert_eq!(err(drive(&mut i, &mut r).0), Error::BadEd25519Signature);
}

#[test]
fn application_decides_on_verified_peers_only() {
    let (a, b) = (config(), config());
    let seen: Arc<Mutex<Vec<NodeId>>> = Arc::default();
    let log = seen.clone();
    let mut i = Handshake::initiator(a.clone(), b.node_id()).unwrap();
    let reject: Accept = Box::new(move |id, _| {
        log.lock().unwrap().push(*id);
        Decision::Reject
    });
    let mut r = Handshake::responder(b.clone(), reject).unwrap();
    let (oi, or) = drive(&mut i, &mut r);
    assert!(oi.is_none());
    assert_eq!(err(or), Error::Rejected);
    assert!(r.output().unwrap().is_empty());
    assert_eq!(*seen.lock().unwrap(), [a.node_id()]);

    let mut i = Handshake::initiator(a, b.node_id()).unwrap();
    i.tamper = Some(Box::new(xor_from_end(MLDSA_SIG)));
    let never: Accept = Box::new(|_, _| panic!("asked about an unverified peer"));
    let mut r = Handshake::responder(b, never).unwrap();
    assert_eq!(err(drive(&mut i, &mut r).1), Error::BadMlDsaSignature);
}

#[test]
fn own_identity_is_rejected() {
    let a = config();
    let e = Handshake::initiator(a.clone(), a.node_id()).err();
    assert_eq!(e, Some(Error::SelfConnection));
}

#[test]
fn application_protocols_must_match() {
    let key = Arc::new(SecretKey::generate().unwrap());
    let a = Config::new(key, Purpose::EndToEnd, b"other/1").unwrap();
    let (mut i, mut r) = pair(&a, &config());
    let e = err(drive(&mut i, &mut r).1);
    assert_eq!(e, Error::Negotiation("application protocol differs"));
}

#[test]
fn responders_can_offer_several_application_protocols() {
    let with = |alpn: &[u8]| {
        Config::new(Arc::new(SecretKey::generate().unwrap()), Purpose::EndToEnd, alpn).unwrap()
    };
    let b = with(b"b/1").accepting(vec![b"b/1".to_vec(), b"b/2".to_vec()]).unwrap();
    for alpn in [b"b/1", b"b/2"] {
        let (i, r) = establish(&with(alpn), &b);
        assert_eq!((&i.alpn[..], &r.alpn[..]), (&alpn[..], &alpn[..]));
    }
    let (mut i, mut r) = pair(&with(b"b/3"), &b);
    assert_eq!(err(drive(&mut i, &mut r).1), Error::Negotiation("application protocol differs"));
}

#[test]
fn eavesdropper_does_not_learn_identities() {
    let (a, b) = (config(), config());
    let (mut i, mut r) = pair(&a, &b);
    let mut wire = Vec::new();
    let (oi, _) = drive_with(&mut i, &mut r, |_, m| wire.extend_from_slice(m));
    ok(oi);
    for c in [&a, &b] {
        for id in [c.node_id().as_bytes(), &c.key().public().ed25519] {
            assert!(!wire.windows(32).any(|w| w == id));
        }
    }
}

// Replay and man in the middle

/// A man in the middle has a separate TLS connection with each side, so passing
/// messages on amounts to using them in another handshake.
#[test]
fn messages_are_bound_to_their_handshake() {
    let (a, b, mallory) = (config(), config(), config());
    let (from_a, from_b): (Slot, Slot) = Default::default();
    let (mut i, mut r) = pair(&a, &b);
    i.tamper = Some(capture(&from_a));
    r.tamper = Some(capture(&from_b));
    ok(drive(&mut i, &mut r).0);

    let (mut i, mut r) = pair(&mallory, &b);
    i.tamper = Some(Box::new(move |m| *m = from_a.lock().unwrap().clone()));
    assert_eq!(err(drive(&mut i, &mut r).1), Error::BadEd25519Signature);

    let mut i = Handshake::initiator(a, b.node_id()).unwrap();
    let mut r = Handshake::responder(mallory, accept_all()).unwrap();
    r.ignore_target = true;
    r.tamper = Some(Box::new(move |m| *m = from_b.lock().unwrap().clone()));
    assert_eq!(err(drive(&mut i, &mut r).0), Error::BadEd25519Signature);
}

#[test]
fn reflected_message_is_rejected() {
    for (relabel, expected) in
        [(false, Error::Decode("unexpected role")), (true, Error::WrongTarget)]
    {
        let (mut i, mut r) = pair(&config(), &config());
        let slot = Slot::default();
        i.tamper = Some(capture(&slot));
        r.tamper = Some(Box::new(move |m| {
            *m = slot.lock().unwrap().clone();
            if relabel {
                m[0] = 2;
            }
        }));
        assert_eq!(err(drive(&mut i, &mut r).0), expected);
    }
}

// Downgrade

fn flush(conn: &mut Connection) -> Vec<u8> {
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).unwrap();
    }
    out
}

fn tls_client(cfg: impl Into<Arc<ClientConfig>>) -> Connection {
    ClientConnection::new(cfg.into(), "handshake.invalid".try_into().unwrap()).unwrap().into()
}

fn classical() -> rustls::crypto::CryptoProvider {
    let mut p = default_provider();
    p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
    p
}

#[test]
fn responder_rejects_classical_and_old_clients() {
    let provider = Arc::new(default_provider());
    let tls12 = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(tls::Unauthenticated(provider)))
        .with_no_client_auth();
    for cfg in [tls::client_config(classical()).unwrap(), tls12] {
        let mut r = Handshake::responder(config(), accept_all()).unwrap();
        let hello = flush(&mut tls_client(cfg));
        assert!(matches!(r.receive(&hello, NOW), Err(Error::Tls(_))));
    }
}

#[test]
fn initiator_rejects_classical_server() {
    let cfg = Arc::new(tls::server_config(classical()).unwrap());
    let mut s = Connection::from(ServerConnection::new(cfg).unwrap());
    let mut i = Handshake::initiator(config(), NodeId::from_bytes([1; 32])).unwrap();
    s.read_tls(&mut &i.output().unwrap()[..]).unwrap();
    assert!(s.process_new_packets().is_err());
    assert!(matches!(i.receive(&flush(&mut s), NOW), Err(Error::Tls(_))));
}

/// The check after the handshake must hold even if the configuration regresses.
#[test]
fn weak_configuration_is_caught() {
    let (mut a, mut b) = (config(), config());
    a.tls_mut().client = Arc::new(tls::client_config(classical()).unwrap());
    b.tls_mut().server = Arc::new(tls::server_config(classical()).unwrap());
    let (mut i, mut r) = pair(&a, &b);
    assert_eq!(err(drive(&mut i, &mut r).0), Error::Negotiation("not post-quantum"));
}

fn resuming_client() -> Arc<ClientConfig> {
    let mut c = tls::client_config(tls::provider()).unwrap();
    c.resumption = Resumption::in_memory_sessions(8);
    Arc::new(c)
}

fn resuming_server() -> Arc<rustls::ServerConfig> {
    let mut s = tls::server_config(tls::provider()).unwrap();
    s.session_storage = ServerSessionMemoryCache::new(8);
    s.send_tls13_tickets = 2;
    Arc::new(s)
}

#[test]
fn sessions_are_never_resumed() {
    let (mut a, mut b) = (config(), config());
    a.tls_mut().client = resuming_client();
    // Our responder issues no tickets, so even this client starts afresh.
    for _ in 0..2 {
        establish(&a, &b);
    }
    // If both sides regress, the check after the handshake catches it.
    b.tls_mut().server = resuming_server();
    establish(&a, &b);
    let (mut i, mut r) = pair(&a, &b);
    assert_eq!(err(drive(&mut i, &mut r).0), Error::Negotiation("not a full handshake"));
    // Our initiator stores no tickets.
    let strict = config();
    for _ in 0..2 {
        establish(&strict, &b);
    }
}

/// Shows that the previous test fails for the right reason.
#[test]
fn resumption_fixture_really_resumes() {
    let (client, server) = (resuming_client(), resuming_server());
    let mut kinds = Vec::new();
    for _ in 0..2 {
        let mut c = tls_client(client.clone());
        let mut s = Connection::from(ServerConnection::new(server.clone()).unwrap());
        for _ in 0..4 {
            for up in [true, false] {
                let (from, to) = if up { (&mut c, &mut s) } else { (&mut s, &mut c) };
                let bytes = flush(from);
                let mut rest = &bytes[..];
                while !rest.is_empty() {
                    to.read_tls(&mut rest).unwrap();
                    to.process_new_packets().unwrap();
                }
            }
        }
        kinds.push(c.handshake_kind().unwrap());
    }
    assert_eq!(kinds, [HandshakeKind::Full, HandshakeKind::Resumed]);
}

// Malformed input

#[test]
fn size_limits_are_enforced() {
    assert_eq!(tamper_initiator(|m| m.resize(MAX_AUTH + 1, 0)), Error::TooLarge);
    assert_eq!(tamper_initiator(|m| m.push(0)), Error::Decode("trailing bytes"));
    let mut r = Handshake::responder(config(), accept_all()).unwrap();
    assert_eq!(r.receive(&[0; 16 * 1024 + 1], NOW).err(), Some(Error::TooLarge));
}

#[test]
fn failure_is_final() {
    let mut r = Handshake::responder(config(), accept_all()).unwrap();
    assert!(r.receive(&[0xff; 64], NOW).is_err());
    let mut i = Handshake::initiator(config(), NodeId::from_bytes([1; 32])).unwrap();
    assert_eq!(r.receive(&i.output().unwrap(), NOW).err(), Some(Error::Closed));
}

/// Flips bits all over the wire. If a handshake survives, it must be correct.
#[test]
fn corruption_never_yields_a_wrong_session() {
    let (a, b) = (config(), config());
    let mut lens = Vec::new();
    let (mut i, mut r) = pair(&a, &b);
    drive_with(&mut i, &mut r, |_, m| lens.push(m.len()));
    assert_eq!(lens.len(), 4);
    let mut survived = 0;
    for (flight, &len) in lens.iter().enumerate() {
        for at in (0..len).filter(|at| *at < 12 || at % 97 == 0 || at + 4 > len) {
            let (mut i, mut r) = pair(&a, &b);
            let result = drive_with(&mut i, &mut r, |f, m| {
                if f == flight && at < m.len() {
                    m[at] ^= 0x10;
                }
            });
            if let (Some(Ok(mut di)), Some(Ok(mut dr))) = result {
                assert_eq!((di.peer, dr.peer), (b.node_id(), a.node_id()));
                assert_talk(&mut di, &mut dr);
                survived += 1;
            }
        }
    }
    // Only fields TLS ignores, such as the legacy record version.
    assert!(survived <= 12, "{survived}");
}

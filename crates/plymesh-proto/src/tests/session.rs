use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::time::Duration;

use super::*;
use crate::listener::reset;
use crate::packet::DataHeader;
use crate::session::{self, Event, MAX_PAYLOAD, PathId, Session, Signal};

const MS: Duration = Duration::from_millis(1);
const HOUR: Duration = Duration::from_secs(3600);

fn sessions(cfg: session::Config) -> (Session, Session) {
    let (a, b) = (config().with_session(cfg), config().with_session(cfg));
    let (i, r) = establish(&a, &b);
    (i.session, r.session)
}

fn default_sessions() -> (Session, Session, PathId, PathId) {
    let (mut i, mut r) = sessions(session::Config::default());
    let (pi, pr) = (i.open_path().unwrap(), r.open_path().unwrap());
    (i, r, pi, pr)
}

fn data(s: &mut Session, packet: &[u8], now: Time) -> Vec<u8> {
    match s.open(packet, now).unwrap().event {
        Event::Data(d) => d,
        e => panic!("unexpected {e:?}"),
    }
}

/// Delivers control packets both ways until neither side has any.
fn settle(i: &mut Session, pi: PathId, r: &mut Session, pr: PathId, now: Time) -> Vec<Event> {
    let mut events = Vec::new();
    loop {
        let (a, b) = (i.poll(pi, now).unwrap(), r.poll(pr, now).unwrap());
        if a.is_none() && b.is_none() {
            return events;
        }
        events.extend(a.map(|p| r.open(&p, now).unwrap().event));
        events.extend(b.map(|p| i.open(&p, now).unwrap().event));
        events.retain(|e| *e != Event::None);
    }
}

#[test]
fn packets_are_authenticated() {
    let (mut i, mut r, p, _) = default_sessions();
    let packet = i.seal(p, b"data", NOW).unwrap();
    for at in 0..packet.len() {
        let mut bad = packet.clone();
        bad[at] ^= 1;
        assert!(r.open(&bad, NOW).is_err(), "byte {at}");
        assert!(r.open(&packet[..at], NOW).is_err(), "length {at}");
    }
    assert!(i.open(&packet, NOW).is_err(), "reflected");
    let (_, mut other, ..) = default_sessions();
    assert!(other.open(&packet, NOW).is_err(), "other session");
    assert_eq!(data(&mut r, &packet, NOW), b"data");
}

#[test]
fn payload_limit_fits_a_packet() {
    let (mut i, mut r, p, _) = default_sessions();
    let packet = i.seal(p, &[7; MAX_PAYLOAD], NOW).unwrap();
    assert_eq!(packet.len(), crate::MAX_PACKET);
    assert_eq!(data(&mut r, &packet, NOW), [7; MAX_PAYLOAD]);
    assert_eq!(i.seal(p, &[7; MAX_PAYLOAD + 1], NOW), Err(Error::TooLarge));
}

/// Equal plaintext must never give equal ciphertext; that would mean that both the
/// key and the nonce were the same.
#[test]
fn keystream_differs_between_directions_paths_and_numbers() {
    let (mut i, mut r, p0, q0) = default_sessions();
    let p1 = i.open_path().unwrap();
    let mut seen = HashSet::new();
    let mut check = |s: &mut Session, p| {
        let packet = s.seal(p, &[0; 32], NOW).unwrap();
        assert!(seen.insert(packet[crate::packet::DATA_HEADER..][..33].to_vec()));
    };
    for _ in 0..3 {
        check(&mut i, p0);
        check(&mut i, p1);
        check(&mut r, q0);
    }
}

#[test]
fn replays_are_rejected() {
    let (mut i, mut r, p, _) = default_sessions();
    let packets: Vec<_> = (0..50).map(|n| i.seal(p, &[n], NOW).unwrap()).collect();
    for packet in packets.iter().rev() {
        r.open(packet, NOW).unwrap();
    }
    for packet in &packets {
        assert_eq!(r.open(packet, NOW), Err(Error::Replayed));
    }
}

#[test]
fn closed_paths_cannot_be_used() {
    let (mut i, _, p, _) = default_sessions();
    i.close_path(p);
    assert_eq!(i.seal(p, b"", NOW), Err(Error::UnknownPath));
    assert_ne!(i.open_path().unwrap(), p, "path numbers must not be reused");
}

// Key updates

#[test]
fn steps_tolerate_loss_and_reordering() {
    let (mut i, mut r) = sessions(session::Config::for_test(10, HOUR));
    let p = i.open_path().unwrap();
    let packets: Vec<_> = (0..200).map(|_| i.seal(p, b"x", NOW).unwrap()).collect();
    let step = |n: usize| DataHeader::decode(&packets[n]).unwrap().0.step;
    assert_eq!((step(9), step(10), step(199)), (0, 1, 19));
    // Skips three whole steps, then receives a late packet of one of them.
    r.open(&packets[0], NOW).unwrap();
    r.open(&packets[45], NOW).unwrap();
    r.open(&packets[25], NOW).unwrap();
    // Too far ahead; and forging a step must not disturb the state.
    assert_eq!(r.open(&packets[95], NOW), Err(Error::BadPacket));
    let mut forged = packets[46].clone();
    forged[10] = 6;
    assert_eq!(r.open(&forged, NOW), Err(Error::BadPacket));
    r.open(&packets[46], NOW).unwrap();
    r.open(&packets[59], NOW).unwrap();
    // Old keys are gone after a while.
    let later = NOW + 11 * 1000 * MS;
    assert_eq!(r.open(&packets[26], later), Err(Error::BadPacket));
    r.open(&packets[58], later).unwrap();
}

#[test]
fn rekey_completes_on_an_idle_session() {
    let (mut i, mut r) = sessions(session::Config::for_test(1 << 20, HOUR));
    let (pi, pr) = (i.open_path().unwrap(), r.open_path().unwrap());
    let old = i.seal(pi, b"old", NOW).unwrap();
    // Ends when the next key exchange would come after the maximum lifetime.
    let mut last = NOW;
    while let Some(now) = i.next_wakeup() {
        assert!(now >= last + HOUR && now < NOW + 24 * HOUR);
        settle(&mut i, pi, &mut r, pr, now);
        assert_eq!(i.generation(), r.generation());
        assert!(r.next_wakeup().is_none(), "only the initiator starts key exchanges");
        last = now;
    }
    assert_eq!(i.generation(), 23);
    assert_eq!(r.open(&old, last), Err(Error::BadPacket));
}

/// It must not ask to be polled in vain while the old keys are still in use.
#[test]
fn next_rekey_waits_until_the_old_keys_are_gone() {
    let (mut i, mut r) = sessions(session::Config::for_test(1 << 20, 5 * 1000 * MS));
    let (pi, pr) = (i.open_path().unwrap(), r.open_path().unwrap());
    let start = i.next_wakeup().unwrap();
    settle(&mut i, pi, &mut r, pr, start);
    assert_eq!((i.generation(), i.next_wakeup()), (1, Some(start + 10 * 1000 * MS)));
}

/// A lossy link in both directions with constant traffic, driven only by the times
/// the sessions ask for. Every packet that arrives must decrypt.
#[test]
fn traffic_continues_during_key_updates() {
    let mut nonces = HashSet::new();
    for seed in 0..30 {
        let mut rng = Rng(seed);
        let cfg = session::Config::for_test(20, Duration::from_secs(5));
        let (i, r) = sessions(cfg);
        let mut ends = [i, r];
        let mut paths = ends.each_mut().map(|s| s.open_path().unwrap());
        let mut link = BinaryHeap::new();
        let (mut now, mut order, mut delivered) = (NOW, 0, 0);
        nonces.clear();
        while now < NOW + Duration::from_secs(150) {
            now += 20 * MS;
            for n in 0..2 {
                let mut out = vec![ends[n].seal(paths[n], b"payload", now).unwrap()];
                if ends[n].next_wakeup().is_some_and(|at| at <= now) {
                    while let Some(p) = ends[n].poll(paths[n], now).unwrap() {
                        out.push(p);
                    }
                }
                for p in out {
                    let h = DataHeader::decode(&p).unwrap().0;
                    assert!(p.len() <= crate::MAX_PACKET);
                    let key = (n, h.generation, h.step, h.path, h.number);
                    assert!(nonces.insert(key), "nonce reused: {key:?}");
                    for _ in 0..1 + u32::from(rng.chance(5)) {
                        if !rng.chance(20) {
                            order += 1;
                            let at = now + MS * (10 + rng.below(1500)) as u32;
                            link.push(Reverse((at, order, 1 - n, p.clone())));
                        }
                    }
                }
                // Move to a new path now and then.
                if rng.below(200) == 0 {
                    ends[n].close_path(paths[n]);
                    paths[n] = ends[n].open_path().unwrap();
                }
            }
            while link.peek().is_some_and(|Reverse(e)| e.0 <= now) {
                let Reverse((_, _, to, p)) = link.pop().unwrap();
                match ends[to].open(&p, now) {
                    Ok(_) => delivered += 1,
                    Err(Error::Replayed) => {}
                    Err(e) => panic!("seed {seed}: {e}"),
                }
            }
        }
        assert!(delivered > 10_000);
        let generations = ends.each_ref().map(|s| s.generation());
        assert!(generations[0] >= 5, "seed {seed}: {generations:?}");
        assert!(generations[0].abs_diff(generations[1]) <= 1);
    }
}

// Lifetime, closing and reset

#[test]
fn sessions_expire() {
    let cfg = session::Config::default().with_lifetime(HOUR / 2);
    let (mut i, mut r) = sessions(cfg);
    let p = i.open_path().unwrap();
    let packet = i.seal(p, b"", NOW).unwrap();
    let end = NOW + HOUR / 2;
    assert!(!i.is_closed(end - MS) && i.is_closed(end));
    assert_eq!(i.seal(p, b"", end), Err(Error::Expired));
    assert_eq!(r.open(&packet, end), Err(Error::Expired));
    assert_eq!(i.poll(p, end), Ok(None));
}

#[test]
fn close_reaches_the_peer_even_if_lost() {
    let (mut i, mut r, pi, pr) = default_sessions();
    i.close(42);
    assert_eq!(i.seal(pi, b"", NOW), Err(Error::Closed));
    drop(i.poll(pi, NOW).unwrap().expect("a close packet, which gets lost"));
    assert_eq!(i.poll(pi, NOW), Ok(None));
    // The unaware peer keeps sending and is told again, ever more rarely.
    let mut answers = Vec::new();
    for _ in 0..100 {
        let p = r.seal(pr, b"hello?", NOW).unwrap();
        assert_eq!(i.open(&p, NOW).unwrap().event, Event::None);
        answers.extend(i.poll(pi, NOW).unwrap());
    }
    assert_eq!(answers.len(), 7);
    assert_eq!(r.open(&answers[6], NOW).unwrap().event, Event::Closed(42));
    assert!(r.is_closed(NOW));
    assert_eq!(r.open(&answers[5], NOW), Err(Error::Closed));
    assert_eq!(r.poll(pr, NOW), Ok(None));
}

#[test]
fn crossing_closes_end_both_sides() {
    let (mut i, mut r, pi, pr) = default_sessions();
    i.close(1);
    r.close(2);
    let (a, b) = (i.poll(pi, NOW).unwrap().unwrap(), r.poll(pr, NOW).unwrap().unwrap());
    assert_eq!(i.open(&b, NOW).unwrap().event, Event::Closed(2));
    assert_eq!(r.open(&a, NOW).unwrap().event, Event::Closed(1));
}

#[test]
fn restarted_node_resets_forgotten_sessions() {
    let (a, b) = (config(), config());
    let (i, mut r) = establish(&b, &a);
    let mut s = i.session;
    let p = s.open_path().unwrap();
    let packet = s.seal(p, b"", NOW).unwrap();
    r.session.open(&packet, NOW).unwrap();
    drop(r);

    let forged = reset(&SecretKey::generate().unwrap(), &packet).unwrap();
    assert!(!s.on_reset(&forged));
    let restarted = SecretKey::from_secret_str(&a.key().to_secret_string()).unwrap();
    let genuine = reset(&restarted, &packet).unwrap();
    assert!(genuine.len() < packet.len());
    for at in 0..genuine.len() {
        let mut bad = genuine.clone();
        bad[at] ^= 1;
        assert!(!s.on_reset(&bad) && !s.on_reset(&genuine[..at]), "byte {at}");
    }
    let (mut other, _) = establish(&b, &a);
    assert!(!other.session.on_reset(&genuine), "reset of a different session");
    assert!(!s.is_closed(NOW));
    assert!(s.on_reset(&genuine));
    assert_eq!(s.seal(p, b"", NOW), Err(Error::Closed));
    assert!(reset(&restarted, &genuine).is_none(), "resets must not be answered");
}

/// The responder can send before the initiator has received the end of the handshake.
/// The initiator does not know the session then, just as if it had restarted.
#[test]
fn resets_from_an_unfinished_handshake_never_take_effect() {
    let (a, b) = (config(), config());
    let (mut i, mut r) = establish(&a, &b);
    let (p, q) = (i.session.open_path().unwrap(), r.session.open_path().unwrap());
    let early = r.session.seal(q, b"", NOW).unwrap();
    let recorded = reset(a.key(), &early).unwrap();
    assert!(!r.session.on_reset(&recorded));

    r.session.open(&i.session.seal(p, b"", NOW).unwrap(), NOW).unwrap();
    // Delayed by the network, or replayed by an attacker.
    assert!(!r.session.on_reset(&recorded));
    // A later restart is still noticed, on old and new paths.
    let late = r.session.seal(q, b"", NOW).unwrap();
    let q = r.session.open_path().unwrap();
    let new_path = r.session.seal(q, b"", NOW).unwrap();
    let (_, mut copy) = establish(&a, &b);
    assert!(!copy.session.on_reset(&reset(a.key(), &late).unwrap()));
    assert!(r.session.on_reset(&reset(a.key(), &new_path).unwrap()));
    assert!(r.session.on_reset(&reset(a.key(), &late).unwrap()));
}

#[test]
fn signals_repeat_until_acknowledged_and_are_reported_once() {
    let (mut i, mut r, pi, pr) = default_sessions();
    i.signal(Signal::Open, NOW);
    let first = i.poll(pi, NOW).unwrap().unwrap();
    assert_eq!(i.poll(pi, NOW), Ok(None));
    let later = i.next_wakeup().unwrap();
    assert!(later > NOW);
    let second = i.poll(pi, later).unwrap().unwrap();
    assert_eq!(r.open(&second, later).unwrap().event, Event::Signal(Signal::Open));
    assert_eq!(r.open(&first, later).unwrap().event, Event::None);
    let events = settle(&mut i, pi, &mut r, pr, later);
    assert!(events.is_empty());
    assert!(i.next_wakeup().unwrap() >= NOW + HOUR, "only the next key exchange is left");
}

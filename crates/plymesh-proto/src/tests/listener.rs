use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::MAX_PACKET;
use crate::attempt::{Attempt, TIMEOUT};
use crate::carrier::Remote;
use crate::identity::NodeId;
use crate::listener::{Limits, Listener};

const MS: Duration = Duration::from_millis(1);
// Offsets in a handshake packet without a cookie.
const ATTEMPT: usize = 1;
const TOKEN: usize = 9;
const ACK: usize = 17;
const NUMBER: usize = 22;

fn udp(n: u32) -> Remote {
    Remote::Udp(SocketAddr::from((n.to_be_bytes(), 4000)))
}

fn listener(config: Config, limits: Limits) -> Listener {
    let accept = Arc::new(|_, _: &NodeId| Decision::Accept(Standing::Idle));
    Listener::new(config, limits, accept).unwrap()
}

fn connect_to(target: NodeId) -> (Attempt, Vec<Vec<u8>>) {
    let mut a = Attempt::connect(config(), target, NOW).unwrap();
    let first: Vec<_> = std::iter::from_fn(|| a.poll(NOW)).collect();
    assert_eq!(first.len(), 2);
    (a, first)
}

fn connect() -> (Attempt, Vec<Vec<u8>>) {
    connect_to(NodeId::from_bytes([1; 32]))
}

fn drain(l: &mut Listener, now: Time) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| l.poll(now)).map(|(_, p)| p).collect()
}

fn bytes(packets: &[Vec<u8>]) -> usize {
    packets.iter().map(Vec::len).sum()
}

#[test]
fn spoofed_source_gets_little_traffic() {
    let mut l = listener(config(), Limits::default());
    let (_, first) = connect();
    for parts in [&first[..1], &first[..]] {
        parts.iter().for_each(|p| drop(l.receive(udp(1), p, NOW)));
        assert_eq!(l.pending(), 1);
        let (mut sent, mut now) = (0, NOW);
        while now < NOW + TIMEOUT {
            sent += bytes(&drain(&mut l, now));
            assert!(sent <= 3 * bytes(parts));
            now += 50 * MS;
        }
        assert!(drain(&mut l, now).is_empty());
        assert_eq!(l.pending(), 0);
    }
}

#[test]
fn blind_acknowledgement_does_not_verify_an_address() {
    let mut l = listener(config(), Limits::default());
    let (_, first) = connect();
    first.iter().for_each(|p| drop(l.receive(udp(1), p, NOW)));
    assert!(bytes(&drain(&mut l, NOW)) > 1400);
    // Without seeing the replies, the token can only be guessed.
    let mut forged = first[0].clone();
    forged[TOKEN..ACK].fill(0x12);
    forged[ACK..ACK + 4].fill(0xff);
    l.receive(udp(1), &forged, NOW);
    drain(&mut l, NOW);
    assert!(bytes(&drain(&mut l, NOW + 400 * MS)) > 1400, "must still retransmit");
    drain(&mut l, NOW + TIMEOUT);
    assert_eq!(l.pending(), 0);
}

#[test]
fn cookies_need_no_memory_and_are_bound_to_the_source() {
    let mut l = listener(config(), Limits { unverified: 0, ..Default::default() });
    let (mut a, first) = connect();
    assert!(l.receive(udp(1), &first[0], NOW).is_none());
    assert_eq!(l.pending(), 0);
    let reply = drain(&mut l, NOW);
    assert_eq!(reply.len(), 1);
    assert!(reply[0].len() < first[1].len());

    a.receive(&reply[0], NOW).unwrap();
    let with_cookie = a.poll(NOW).unwrap();
    let secs = Duration::from_secs;
    let altered = |at: usize| {
        let mut p = with_cookie.clone();
        p[at] ^= 1;
        p
    };
    l.receive(udp(2), &with_cookie, NOW);
    l.receive(udp(1), &altered(ATTEMPT), NOW);
    l.receive(udp(1), &altered(NUMBER), NOW); // first byte of the cookie
    assert_eq!(l.pending(), 0);
    l.receive(udp(1), &with_cookie, NOW + secs(20));
    assert_eq!(l.pending(), 0);
    l.receive(udp(1), &with_cookie, NOW + secs(9));
    assert_eq!(l.pending(), 1);
}

#[test]
fn stream_connections_need_no_cookie() {
    let mut l = listener(config(), Limits { unverified: 0, ..Default::default() });
    let remote = Remote::Stream { addr: udp(1).addr(), connection: 1 };
    l.receive(remote, &connect().1[0], NOW);
    assert_eq!(l.pending(), 1);
}

#[test]
fn flood_is_bounded_and_leaves_room_for_others() {
    let limits = Limits { unverified: 32, pending: 64, ..Default::default() };
    let b = config();
    let mut l = listener(b.clone(), limits);
    let (_, flood) = connect();
    let (mut honest, first) = connect_to(b.node_id());
    let (mut now, mut n, mut inbox, mut peak) = (NOW, 0, first, 0);
    while !honest.is_done() {
        now += MS;
        assert!(now < NOW + TIMEOUT, "locked out");
        for _ in 0..5 {
            n += 1;
            let mut p = flood[0].clone();
            p[ATTEMPT..TOKEN].copy_from_slice(&u64::from(n).to_be_bytes());
            l.receive(udp(0x0b00_0000 + n), &p, now);
        }
        // The honest peer starts once the flood has filled the quota.
        if n > 200 {
            inbox.drain(..).for_each(|p| drop(l.receive(udp(1), &p, now)));
        }
        while let Some((to, p)) = l.poll(now) {
            if to == udp(1) {
                honest.receive(&p, now).unwrap();
            }
        }
        inbox.extend(std::iter::from_fn(|| honest.poll(now)));
        peak = peak.max(l.pending());
    }
    assert!((limits.unverified..=limits.pending).contains(&peak), "{peak}");
}

#[test]
fn one_network_cannot_take_all_slots() {
    let mut l = listener(config(), Limits { pending_per_source: 4, ..Default::default() });
    for n in 1..=50 {
        let (mut a, first) = connect();
        // Moves around in its /64. It does get replies, so it obtains cookies.
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n);
        let from = Remote::Udp(SocketAddr::from((ip, 1)));
        l.receive(from, &first[0], NOW);
        drain(&mut l, NOW).iter().for_each(|p| drop(a.receive(p, NOW).unwrap()));
        while let Some(p) = a.poll(NOW) {
            l.receive(from, &p, NOW);
        }
        drain(&mut l, NOW);
    }
    assert_eq!(l.pending(), 4);
}

#[test]
fn unverified_source_cannot_store_extra_fragments() {
    let mut l = listener(config(), Limits::default());
    let (_, first) = connect();
    let mut p = first[0].clone();
    for number in 2..=255 {
        p[NUMBER] = number;
        l.receive(udp(1), &p, NOW);
        assert_eq!(l.pending(), 0, "fragment {number}");
    }
    l.receive(udp(1), &first[1], NOW);
    drain(&mut l, NOW);
    p[NUMBER] = 5;
    l.receive(udp(1), &p, NOW);
    assert!(drain(&mut l, NOW).is_empty(), "must not even be acknowledged");
}

/// The responder has used up what it may send, and the initiator has nothing left
/// to retransmit. They must not wait for each other until the timeout.
#[test]
fn no_deadlock_when_the_responder_may_not_send() {
    let b = config();
    let mut l = listener(b.clone(), Limits::default());
    let (mut a, first) = connect_to(b.node_id());
    first.iter().for_each(|p| drop(l.receive(udp(1), p, NOW)));
    // Only the second fragment arrives, which acknowledges the ClientHello. Then
    // the link is down for 1.5 seconds.
    a.receive(&drain(&mut l, NOW)[1], NOW).unwrap();
    let mut now = NOW;
    while !a.is_done() {
        now += 10 * MS;
        assert!(now < NOW + TIMEOUT, "deadlock");
        let up = now >= NOW + 1500 * MS;
        for p in drain(&mut l, now).iter().filter(|_| up) {
            a.receive(p, now).unwrap();
        }
        for p in std::iter::from_fn(|| a.poll(now)).filter(|_| up).collect::<Vec<_>>() {
            l.receive(udp(1), &p, now);
        }
    }
}

#[test]
fn garbage_is_ignored() {
    let mut l = listener(config(), Limits::default());
    let (mut a, first) = connect();
    let mut rng = Rng(5);
    for n in 0..20_000 {
        let mut p: Vec<u8> = if n % 2 == 0 {
            first[n / 2 % 2].clone()
        } else {
            (0..rng.below(MAX_PACKET as u64 + 100)).map(|_| rng.next() as u8).collect()
        };
        if n % 2 == 0 {
            p.truncate(rng.below(p.len() as u64 + 1) as usize);
            if let Some(b) = p.get_mut(rng.below(24) as usize) {
                *b = rng.next() as u8;
            }
        }
        l.receive(udp(n as u32), &p, NOW);
        if p.get(ATTEMPT..TOKEN) != Some(&a.id().to_be_bytes()) {
            assert!(a.receive(&p, NOW).unwrap().is_none());
        }
    }
    assert!(l.pending() <= Limits::default().pending);
}

#[test]
fn limits_apply_to_each_kind_of_attempt() {
    let limits = Limits { unverified_per_source: 2, pending: 5, ..Default::default() };
    let mut l = listener(config(), limits);
    for _ in 0..4 {
        l.receive(udp(1), &connect().1[0], NOW);
    }
    assert_eq!((l.pending(), drain(&mut l, NOW).len()), (2, 4), "two of them cookies");
    // Without a need for cookies, only the total counts.
    for n in 0..9 {
        let remote = Remote::Stream { addr: udp(10 + n).addr(), connection: n.into() };
        l.receive(remote, &connect().1[0], NOW);
    }
    assert_eq!(l.pending(), 5);
}

/// Counters are maintained incrementally; they must return to zero.
#[test]
fn accounting_balances() {
    let b = config();
    let mut l = listener(b.clone(), Limits::default());
    for n in 0..30 {
        let (mut a, mut inbox) = connect_to(b.node_id());
        for _ in 0..n % 5 {
            inbox.iter().for_each(|p| drop(l.receive(udp(n % 3), p, NOW)));
            for p in drain(&mut l, NOW) {
                a.receive(&p, NOW).unwrap();
            }
            inbox = std::iter::from_fn(|| a.poll(NOW)).collect();
        }
    }
    assert!(l.pending() > 0);
    drain(&mut l, NOW + TIMEOUT);
    assert_eq!(l.pending(), 0);
    assert!(l.next_wakeup().is_none());
    assert!(l.is_empty());
}

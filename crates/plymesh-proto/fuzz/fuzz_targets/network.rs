//! A hostile network that drops, repeats, reorders and damages the packets of a real
//! handshake and session. Data that gets through must be what was sent.

#![no_main]

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::handshake::{Config, Decision, Purpose, Standing};
use plymesh_proto::identity::SecretKey;
use plymesh_proto::listener::{Limits, Listener};
use plymesh_proto::session::{Event, PathId, Session};

static CONFIGS: LazyLock<[Config; 2]> = LazyLock::new(|| {
    [(), ()].map(|()| {
        let key = Arc::new(SecretKey::generate().unwrap());
        Config::new(key, Purpose::EndToEnd, b"fuzz").unwrap()
    })
});

fn seal(end: &mut Option<(Session, PathId)>, now: Duration) -> Vec<Vec<u8>> {
    let Some((s, path)) = end else { return vec![] };
    let mut out: Vec<_> = s.seal(*path, b"payload", now).into_iter().collect();
    out.extend(s.poll(*path, now).unwrap());
    out
}

fn open(end: &mut Option<(Session, PathId)>, packet: &[u8], now: Duration) {
    let Some((s, _)) = end else { return };
    s.on_reset(packet);
    match s.open(packet, now).map(|r| r.event) {
        Ok(Event::Data(d)) => assert_eq!(d, b"payload"),
        Ok(Event::None) | Err(_) => {}
        Ok(e) => panic!("nobody sent {e:?}"),
    }
}

fn add_path(mut s: Session) -> Option<(Session, PathId)> {
    let path = s.open_path().unwrap();
    Some((s, path))
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [a, b] = &*CONFIGS;
    let from = Remote::Udp(SocketAddr::from(([192, 0, 2, 1], 1)));
    let accept = Arc::new(|_, _: &_, _: &_| Decision::Accept(Standing::Idle));
    let mut listener = Listener::new(b.clone(), Limits::default(), accept).unwrap();
    let mut now = Duration::from_secs(100);
    let mut attempt = Attempt::connect(a.clone(), b.node_id(), now).unwrap();
    let (mut left, mut right) = (None, None);
    // Packets on their way to each side.
    let mut queues: [Vec<Vec<u8>>; 2] = Default::default();

    for op in data.chunks_exact(4).take(200) {
        queues[1].extend(std::iter::from_fn(|| attempt.poll(now)));
        queues[0].extend(std::iter::from_fn(|| listener.poll(now)).map(|(_, p)| p));
        let side = usize::from(op[0] & 1);
        let index = usize::from(op[1]) % queues[side].len().max(1);
        let Some(mut packet) = queues[side].get(index).cloned() else {
            now += Duration::from_millis(op[2].into());
            continue;
        };
        match op[0] >> 1 & 7 {
            // Damage a copy; the original stays in the queue.
            0 => {
                let at = usize::from(op[2]) * packet.len() / 256;
                packet[at] ^= op[3].max(1);
            }
            1 => packet.truncate(usize::from(op[2]) * packet.len() / 256),
            // Drop it.
            2 => {
                queues[side].remove(index);
                continue;
            }
            // Repeat it.
            3 => {}
            4 => {
                now += Duration::from_millis(u64::from(op[2]) * 8);
                queues[1].extend(seal(&mut left, now));
                queues[0].extend(seal(&mut right, now));
                continue;
            }
            _ => drop(queues[side].remove(index)),
        }
        if side == 0 {
            if let Ok(Some(e)) = attempt.receive(&packet, now) {
                assert_eq!(e.peer, b.node_id());
                left = add_path(e.session);
            }
            open(&mut left, &packet, now);
        } else {
            if let Some(accepted) = listener.receive(from, &packet, now) {
                assert_eq!(accepted.established.peer, a.node_id());
                right = add_path(accepted.established.session);
            }
            open(&mut right, &packet, now);
        }
    }
});

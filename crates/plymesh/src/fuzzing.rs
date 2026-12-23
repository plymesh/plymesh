//! Entry points for `fuzz/`, compiled only by `cargo fuzz`.

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::task::Waker;
use std::time::Duration;

use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::handshake::{Config, Decision, Purpose, Standing};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::listener::{Limits, Listener};
use plymesh_proto::session::Session;

use crate::addr::{NodeAddr, RelayAddr};
use crate::transport::{Connection, Settings};

static CONFIGS: LazyLock<[Config; 2]> = LazyLock::new(|| {
    [(); 2].map(|()| {
        let key = Arc::new(SecretKey::generate().unwrap());
        Config::new(key, Purpose::EndToEnd, b"fuzz").unwrap()
    })
});

fn sessions(remote: Remote, now: Duration) -> [Session; 2] {
    let [a, b] = &*CONFIGS;
    let accept = Arc::new(|_, _: &NodeId, _: &[u8]| Decision::Accept(Standing::Idle));
    let mut listener = Listener::new(b.clone(), Limits::default(), accept).unwrap();
    let mut attempt = Attempt::connect(a.clone(), b.node_id(), now).unwrap();
    let (mut ours, mut theirs) = (None, None);
    while ours.is_none() || theirs.is_none() {
        while let Some(p) = attempt.poll(now) {
            theirs = listener.receive(remote, &p, now).map(|a| a.established).or(theirs);
        }
        while let Some((_, p)) = listener.poll(now) {
            ours = attempt.receive(&p, now).unwrap().or(ours);
        }
    }
    [ours.unwrap().session, theirs.unwrap().session]
}

/// A peer that sends anything, while the application uses the connection. `data` consists
/// of steps, each with a kind, a number, and for packets that many bytes.
pub fn connection(data: &[u8]) {
    let remote = Remote::Udp(SocketAddr::from(([192, 0, 2, 1], 1)));
    let mut now = Duration::from_secs(100);
    let [mut peer, victim] = sessions(remote, now);
    let path = peer.open_path().unwrap();
    let settings = Settings {
        stream_window: 5000,
        connection_window: 9000,
        send_buffer: 9000,
        max_streams: 4,
        ..Settings::default()
    };
    let (params, w) = (settings.encode(), Waker::noop());
    let mut victim = Connection::new(victim, true, remote, &params, settings, now).unwrap();
    let mut rest = data;
    while let Some(([kind, n], tail)) = rest.split_first_chunk::<2>() {
        rest = tail;
        let id = u64::from(n % 32);
        match kind % 12 {
            0 => drop(victim.open(w)),
            1 => drop(victim.accept(w)),
            2 => drop(victim.write(id, &vec![1; usize::from(*n) * 40], w)),
            3 => drop(victim.finish(id)),
            4 => victim.reset(id, 1),
            5 => victim.stop(id, 1),
            6 => drop(victim.read(id, &mut vec![0; usize::from(*n) * 40], w)),
            7 => victim.release(id),
            8 => victim.on_interrupted(|_| true, now),
            9 => now += Duration::from_millis(1 << (n % 12)),
            _ => {
                let content;
                (content, rest) = rest.split_at(rest.len().min((*n).into()));
                let packet = peer.seal(path, content, now).unwrap();
                victim.receive(remote, &packet, now);
            }
        }
        // It must come to an end, and wait for something.
        let sent = (0..100).take_while(|_| victim.poll(now, &|_| true).is_some()).count();
        assert!(sent < 100);
        assert!(victim.next_wakeup(now).is_none_or(|at| at > now));
    }
}

pub fn addresses(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Ok(a) = text.parse::<NodeAddr>() {
        assert_eq!(a.to_string().parse(), Ok(a));
    }
    if let Ok(a) = text.parse::<RelayAddr>() {
        assert_eq!(a.to_string(), text);
    }
}

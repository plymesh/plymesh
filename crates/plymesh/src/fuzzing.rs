//! Entry points for `fuzz/`, compiled only by `cargo fuzz`.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::task::Waker;
use std::time::Duration;

use plymesh_proto::RelayAddress;
use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::handshake::{Config, Decision, Purpose, Standing};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::listener::{Limits, Listener};
use plymesh_proto::session::Session;

use crate::addr::{NodeAddr, RelayAddr};
use crate::coding::{Code, Context, ReedSolomon, Wanted};
use crate::nics::{Nic, Nics};
use crate::proxy::Proxy;
use crate::transport::{CodeId, Codes, Connection, Frame, Settings};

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
/// of steps, each with a kind, a number, and for packets that many bytes. The kind also
/// selects where packets come from.
pub fn connection(data: &[u8]) {
    let remote = Remote::Udp(SocketAddr::from(([192, 0, 2, 1], 1)));
    let address = RelayAddress(1);
    let remotes: [Remote; 8] = std::array::from_fn(|n| {
        let addr = SocketAddr::from(([192, 0, 2, 1], 1 + n as u16));
        match n {
            0..2 => Remote::Udp(addr),
            2..4 => Remote::UdpFrom { socket: n as u32, addr },
            4..6 => Remote::Stream { addr, connection: n as u64 },
            _ => Remote::Relayed { relay: n as u64, local: address, peer: address },
        }
    });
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
    let (codes, rules) = (Codes::default(), Arc::default());
    let (mut params, w) = (settings.encode(), Waker::noop());
    codes.encode(&mut params);
    let mut victim =
        Connection::new(victim, true, remote, &params, settings, codes, rules, now).unwrap();
    let mut units = 0;
    let mut rest = data;
    while let Some(([kind, n], tail)) = rest.split_first_chunk::<2>() {
        rest = tail;
        let id = u64::from(n % 32);
        let from = remotes[usize::from(kind / 16 % 8)];
        match kind % 16 {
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
            10 => victim.on_disconnected(&from, now),
            11 => victim.add_remote(from, now),
            12 => drop(victim.next_tcp(now)),
            13 => {
                // Interfaces come and go.
                let nic = |socket: u32| Nic {
                    socket,
                    name: String::new(),
                    addr: SocketAddr::from(([10, 0, 0, socket as u8], 1)),
                    networks: vec![(IpAddr::from([10, 0, 0, socket as u8]), 24)],
                    is_default: socket == 2,
                };
                let list = (2..4).filter(|i| n >> i & 1 == 1).map(nic).collect();
                let source_of = Arc::new(|_| Some(IpAddr::from([10, 0, 0, 2])));
                victim.set_nics(
                    Arc::new(Nics { list, source_of, names: Vec::new(), excluded: Vec::new() }),
                    now,
                );
            }
            kind => {
                let content;
                (content, rest) = rest.split_at(rest.len().min((*n).into()));
                let mut frames = content.to_vec();
                if kind == 14 {
                    // The same can be restored from a repair.
                    let mut encoder = ReedSolomon.encoder(&Context::default());
                    encoder.sent(units, content);
                    units += 1;
                    let repair = encoder.repair(Wanted::new(1, false)).remove(0);
                    frames.clear();
                    let code = CodeId { channel: 1, code: 0 };
                    Frame::Repair { code, data: &repair.data }.encode(&mut frames);
                }
                let packet = peer.seal(path, &frames, now).unwrap();
                victim.receive(from, &packet, now);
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
    let _ = text.parse::<Proxy>();
    if let Ok(a) = text.parse::<RelayAddr>() {
        // Without what only later versions know.
        assert_eq!(a.to_string().parse(), Ok(a));
    }
}

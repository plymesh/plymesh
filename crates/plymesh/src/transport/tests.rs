//! Two ends of a connection on a simulated link.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Waker;
use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::handshake::{Config, Decision, Purpose, Standing};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::listener::{Limits, Listener};
use plymesh_proto::session::{Session, Signal};

use super::congestion::Congestion;
use super::connection::*;
use super::frame::{Ack, CodeId, Frame};
use crate::coding::{Code, Context, ReedSolomon, Wanted};
use crate::policy::{Policy, Rules, Tier};
use plymesh_proto::control::{Candidate, Candidates, Transport};

mod coding;
mod duplicate;
mod flows;
mod multipath;
mod policy;
mod shared;

const MS: Duration = Duration::from_millis(1);
const SECOND: Duration = Duration::from_secs(1);
const START: Time = Duration::from_secs(1000);

struct Rng(u64);

impl Rng {
    /// splitmix64
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }
}

fn remote() -> Remote {
    Remote::Udp(SocketAddr::from(([10, 0, 0, 1], 1)))
}

fn sessions() -> [Session; 2] {
    let config = || {
        let key = Arc::new(SecretKey::generate().unwrap());
        Config::new(key, Purpose::EndToEnd, b"test/1").unwrap()
    };
    let (a, b) = (config(), config());
    let accept = Arc::new(|_, _: &NodeId, _: &[u8]| Decision::Accept(Standing::Idle));
    let mut listener = Listener::new(b.clone(), Limits::default(), accept).unwrap();
    let mut attempt = Attempt::connect(a, b.node_id(), START).unwrap();
    let (mut ours, mut theirs) = (None, None);
    while ours.is_none() || theirs.is_none() {
        while let Some(p) = attempt.poll(START) {
            theirs = listener.receive(remote(), &p, START).map(|a| a.established).or(theirs);
        }
        while let Some((_, p)) = listener.poll(START) {
            ours = attempt.receive(&p, START).unwrap().or(ours);
        }
    }
    [ours.unwrap().session, theirs.unwrap().session]
}

fn pair_at(remote: Remote, settings: [Settings; 2]) -> [Connection; 2] {
    pair_with_codes(remote, settings, [(); 2].map(|()| Codes::default()))
}

fn pair_with_codes(remote: Remote, settings: [Settings; 2], codes: [Codes; 2]) -> [Connection; 2] {
    let [a, b] = sessions();
    let params = [0, 1].map(|i| {
        let mut params = settings[i].encode();
        codes[i].encode(&mut params);
        params
    });
    let [first, second] = codes;
    [
        connect(a, false, remote, &params[1], settings[0], first),
        connect(b, true, remote, &params[0], settings[1], second),
    ]
}

fn connect(
    session: Session,
    side: bool,
    remote: Remote,
    params: &[u8],
    settings: Settings,
    codes: Codes,
) -> Connection {
    Connection::new(session, side, remote, params, settings, codes, Arc::default(), START).unwrap()
}

fn pair_with(settings: [Settings; 2]) -> [Connection; 2] {
    pair_at(remote(), settings)
}

fn cubic() -> Settings {
    Settings { congestion: Congestion::Cubic, ..Settings::default() }
}

fn pair() -> [Connection; 2] {
    pair_with([Settings::default(); 2])
}

#[derive(Clone, Copy)]
struct Link {
    /// Percentages.
    loss: u64,
    duplicate: u64,
    delay: Duration,
    jitter: Duration,
    /// Bytes per second, and how many may wait for being sent.
    rate: u64,
    queue: usize,
}

const CLEAN: Link = Link {
    loss: 0,
    duplicate: 0,
    delay: Duration::from_millis(20),
    jitter: Duration::ZERO,
    rate: 12_500_000,
    queue: 256 * 1024,
};

/// Arrival, order, receiver, packet.
type Travelling = (Time, u64, usize, Vec<u8>);

struct Net {
    now: Time,
    link: Link,
    rng: Rng,
    order: u64,
    on_way: BinaryHeap<Reverse<Travelling>>,
    /// When each direction has sent everything that waits.
    busy_until: [Time; 2],
    down: bool,
    dropped: u64,
}

impl Net {
    fn new(link: Link, seed: u64) -> Self {
        Self {
            now: START,
            link,
            rng: Rng(seed),
            order: 0,
            on_way: BinaryHeap::new(),
            busy_until: [START; 2],
            down: false,
            dropped: 0,
        }
    }

    fn send(&mut self, from: usize, packet: Vec<u8>) {
        let busy = &mut self.busy_until[from];
        *busy = (*busy).max(self.now);
        let waiting = (*busy - self.now).as_secs_f64() * self.link.rate as f64;
        if self.down || waiting > self.link.queue as f64 {
            self.dropped += 1;
            return;
        }
        *busy += Duration::from_secs_f64(packet.len() as f64 / self.link.rate as f64);
        let sent = *busy;
        for _ in 0..1 + u8::from(self.rng.below(100) < self.link.duplicate) {
            if self.rng.below(100) < self.link.loss {
                continue;
            }
            let jitter = self.rng.below(self.link.jitter.as_micros() as u64 + 1);
            let at = sent + self.link.delay + Duration::from_micros(jitter);
            self.order += 1;
            self.on_way.push(Reverse((at, self.order, 1 - from, packet.clone())));
        }
    }

    /// Runs until `step` returns true, and returns how long that took. `step` plays the
    /// applications and is called after every event.
    fn run(
        &mut self,
        ends: &mut [Connection; 2],
        limit: Duration,
        mut step: impl FnMut(&mut [Connection; 2], Time) -> bool,
    ) -> Option<Duration> {
        let start = self.now;
        loop {
            let done = step(ends, self.now);
            for (i, end) in ends.iter_mut().enumerate() {
                while let Some((_, p)) = end.poll(self.now, &|_| true) {
                    assert!(p.len() <= plymesh_proto::MAX_PACKET);
                    self.send(i, p);
                }
            }
            if done {
                return Some(self.now - start);
            }
            let arrival = self.on_way.peek().map(|Reverse(e)| e.0);
            let timer = ends.iter().filter_map(|e| e.next_wakeup(self.now)).min();
            // Something due now would have been sent already.
            let timer = timer.map(|t| t.max(self.now + MS / 100));
            let next = arrival.into_iter().chain(timer).min()?;
            if next > start + limit {
                self.now = start + limit;
                return None;
            }
            self.now = next;
            while let Some(Reverse((at, ..))) = self.on_way.peek()
                && *at <= self.now
            {
                let Reverse((_, _, to, packet)) = self.on_way.pop().unwrap();
                ends[to].receive(remote(), &packet, self.now);
            }
        }
    }

    fn wait(&mut self, ends: &mut [Connection; 2], time: Duration) {
        assert!(self.run(ends, time, |_, _| false).is_none());
    }
}

const W: &Waker = Waker::noop();

/// Sends `size` bytes with a recognizable pattern, and checks them on the other side.
struct Transfer {
    from: usize,
    id: u64,
    size: u64,
    written: u64,
    read: u64,
    done: bool,
}

fn pattern(id: u64, offset: u64) -> u8 {
    (offset ^ (offset >> 8) ^ (offset >> 16) ^ id) as u8
}

impl Transfer {
    fn new(from: usize, id: u64, size: u64) -> Self {
        Self { from, id, size, written: 0, read: 0, done: false }
    }

    fn write(&mut self, ends: &mut [Connection; 2]) {
        while self.written < self.size {
            let n = (self.size - self.written).min(10_000);
            let data: Vec<_> = (0..n).map(|i| pattern(self.id, self.written + i)).collect();
            match ends[self.from].write(self.id, &data, W) {
                Ok(n) => self.written += n as u64,
                Err(WriteError::Blocked) => return,
                Err(e) => panic!("{e:?}"),
            }
            if self.written == self.size {
                ends[self.from].finish(self.id).unwrap();
            }
        }
    }

    fn read(&mut self, ends: &mut [Connection; 2]) {
        let mut buf = [0; 7000];
        while !self.done {
            match ends[1 - self.from].read(self.id, &mut buf, W) {
                Ok(0) => {
                    assert_eq!(self.read, self.size);
                    self.done = true;
                }
                Ok(n) => {
                    for b in &buf[..n] {
                        assert_eq!(*b, pattern(self.id, self.read));
                        self.read += 1;
                    }
                }
                // Not known to the receiver before the first data arrives.
                Err(ReadError::Blocked | ReadError::Finished) => return,
                Err(e) => panic!("{e:?}"),
            }
        }
    }

    fn step(&mut self, ends: &mut [Connection; 2]) -> bool {
        self.write(ends);
        self.read(ends);
        self.done
    }
}

fn transfer(net: &mut Net, ends: &mut [Connection; 2], size: u64) -> Option<Duration> {
    let id = ends[0].open(W).unwrap();
    let mut t = Transfer::new(0, id, size);
    net.run(ends, Duration::from_secs(120), |ends, _| t.step(ends))
}

#[test]
fn small_messages_take_half_a_round_trip() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let took = transfer(&mut net, &mut ends, 100).unwrap();
    assert!(took < CLEAN.delay + 2 * MS, "{took:?}");
}

#[test]
fn a_clean_link_is_used_fully() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let size = 50_000_000;
    let took = transfer(&mut net, &mut ends, size).unwrap();
    let rate = size as f64 / took.as_secs_f64();
    assert!(rate > 0.88 * CLEAN.rate as f64, "{rate} {:?} {}", ends[0].stats(), net.dropped);
}

#[test]
fn random_loss_reduces_speed_but_not_much() {
    let mut net = Net::new(Link { loss: 1, rate: 2_500_000, ..CLEAN }, 1);
    let mut ends = pair_with([cubic(); 2]);
    let size = 5_000_000;
    let took = transfer(&mut net, &mut ends, size).unwrap();
    let rate = size as f64 / took.as_secs_f64();
    // What standard TCP would achieve: 1.22 packets per round trip and root of the loss.
    assert!(rate > 0.9 * 1.22 * 1200.0 / 0.041 / 0.1, "{rate} {:?}", ends[0].stats());
}

/// Packets that overtake each other are not lost.
#[test]
fn a_changing_order_costs_little() {
    // Learning about it takes some packets that are sent twice.
    for (jitter, share, most) in [(1, 0.8, 1.15), (3, 0.8, 1.15), (10, 0.7, 1.15), (30, 0.45, 1.35)]
    {
        let mut net = Net::new(Link { jitter: MS * jitter, ..CLEAN }, 1);
        let mut ends = pair();
        let size = 30_000_000;
        let took = transfer(&mut net, &mut ends, size).unwrap();
        let rate = size as f64 / took.as_secs_f64();
        let stats = ends[0].stats();
        assert!(rate > share * CLEAN.rate as f64, "{jitter} ms: {rate} {stats:?} {}", net.dropped);
        let repeated = stats.sent_bytes as f64 / size as f64;
        assert!(repeated < most, "{jitter} ms: {repeated}");
    }
    let mut net = Net::new(Link { jitter: 3 * MS, ..CLEAN }, 1);
    let took = transfer(&mut net, &mut pair_with([cubic(); 2]), 30_000_000).unwrap();
    assert!(took < 4 * SECOND, "CUBIC: {took:?}");
    // Real losses still count.
    let mut net = Net::new(Link { loss: 1, jitter: 3 * MS, rate: 2_500_000, ..CLEAN }, 1);
    let mut ends = pair_with([cubic(); 2]);
    let size = 5_000_000;
    let took = transfer(&mut net, &mut ends, size).unwrap();
    let rate = size as f64 / took.as_secs_f64();
    assert!((0.7..1.8).contains(&(rate / (1.22 * 1200.0 / 0.042 / 0.1))), "{rate}");
    assert!(ends[0].stats().lost_packets >= net.dropped * 7 / 10);
}

#[test]
fn nothing_is_lost_without_a_reason() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    // Slower than the link, so nothing should be dropped or sent twice.
    for _ in 0..50 {
        transfer(&mut net, &mut ends, 10_000).unwrap();
        net.wait(&mut ends, 10 * MS);
    }
    let s = ends[0].stats();
    assert_eq!((net.dropped, s.lost_packets), (0, 0), "{s:?}");
    assert!(s.sent_bytes < 600_000, "{s:?}");
}

/// Streams in both directions under random conditions, including interruptions.
#[test]
fn data_survives_anything() {
    for seed in 0..60 {
        let mut rng = Rng(seed);
        let link = Link {
            loss: rng.below(25),
            duplicate: rng.below(20),
            delay: MS * rng.below(80) as u32,
            jitter: MS * rng.below(60) as u32,
            rate: 100_000 << rng.below(7),
            queue: 5_000 << rng.below(6),
        };
        let small = Settings {
            stream_window: 5_000 << rng.below(6),
            connection_window: 10_000 << rng.below(6),
            send_buffer: 5_000 << rng.below(6),
            ..Settings::default()
        };
        let mut net = Net::new(link, seed);
        let mut ends = pair_with([small, Settings::default()]);
        let mut transfers = Vec::new();
        for _ in 0..1 + rng.below(6) {
            let from = rng.below(2) as usize;
            let id = ends[from].open(W).unwrap();
            // Peers learn about streams in both directions from the first data.
            transfers.push(Transfer::new(from, id, 1 + rng.below(60_000)));
        }
        let (mut change, mut changes) = (START, 0);
        let result = net.run(&mut ends, Duration::from_secs(1200), |ends, now| {
            if now >= change && changes < 6 {
                changes += 1;
                change = now + MS * rng.below(3000) as u32;
            }
            transfers.iter_mut().filter(|t| !t.done).map(|t| t.step(ends)).min().unwrap_or(true)
        });
        assert!(result.is_some(), "seed {seed} stuck: {ends:?}");
        assert_eq!((ends[0].error(), ends[1].error()), (None, None), "seed {seed}");
    }
}

#[test]
fn interruptions_are_survived() {
    for (seed, outage) in [(1, 1), (2, 10), (3, 50)] {
        let mut net = Net::new(CLEAN, seed);
        let mut ends = pair();
        let id = ends[0].open(W).unwrap();
        let mut t = Transfer::new(0, id, 20_000_000);
        assert!(net.run(&mut ends, 500 * MS, |ends, _| t.step(ends)).is_none());
        net.down = true;
        net.on_way.clear();
        assert!(net.run(&mut ends, outage * SECOND, |ends, _| t.step(ends)).is_none());
        net.down = false;
        let took = net.run(&mut ends, 60 * SECOND, |ends, _| t.step(ends)).unwrap();
        assert!(took < 8 * SECOND, "{took:?} after {outage} s");
    }
}

/// Knowing that the way is free again is faster than finding out.
#[test]
fn an_interruption_can_be_reported() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let id = ends[0].open(W).unwrap();
    let mut t = Transfer::new(0, id, 100_000);
    net.down = true;
    assert!(net.run(&mut ends, 20 * SECOND, |ends, _| t.step(ends)).is_none());
    assert!(ends[0].is_suspicious());
    net.down = false;
    ends[0].on_interrupted(|_| true, net.now);
    let took = net.run(&mut ends, 60 * SECOND, |ends, _| t.step(ends)).unwrap();
    assert!(took < 300 * MS, "{took:?}");
    assert!(!ends[0].is_suspicious());
}

#[test]
fn a_reader_that_stops_limits_the_writer() {
    let settings = Settings {
        stream_window: 100_000,
        connection_window: 150_000,
        send_buffer: 200_000,
        ..Settings::default()
    };
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair_with([settings; 2]);
    let ids = [(); 3].map(|()| ends[0].open(W).unwrap());
    let mut written = [0; 3];
    net.run(&mut ends, 5 * SECOND, |ends, _| {
        for (id, written) in ids.iter().zip(&mut written) {
            while let Ok(n) = ends[0].write(*id, &[1; 1000], W) {
                *written += n;
            }
        }
        false
    });
    let total: usize = written.iter().sum();
    assert_eq!(total, 150_000 + 200_000);
    // Once it reads again, everything continues.
    let mut read = 0;
    let done = net.run(&mut ends, 5 * SECOND, |ends, _| {
        for id in ids {
            while let Ok(n) = ends[1].read(id, &mut [0; 999], W) {
                read += n;
            }
        }
        read == total
    });
    assert!(done.is_some(), "{read} of {total}");
}

#[test]
fn the_window_does_not_grow_without_being_used() {
    let settings = Settings { stream_window: 100_000, ..Settings::default() };
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair_with([settings; 2]);
    transfer(&mut net, &mut ends, 10_000_000).unwrap();
    let window = ends[0].stats().congestion_window;
    assert!(window < 400_000, "{window}");
}

#[test]
fn sending_starts_slowly_after_an_outage() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    transfer(&mut net, &mut ends, 10_000_000).unwrap();
    assert!(ends[0].stats().congestion_window > 100_000);
    let id = ends[0].open(W).unwrap();
    ends[0].write(id, &[1; 60_000], W).unwrap();
    net.down = true;
    net.wait(&mut ends, 10 * SECOND);
    net.down = false;
    let before = ends[0].stats().received_packets;
    let answered = |ends: &mut [Connection; 2]| ends[0].stats().received_packets > before;
    net.run(&mut ends, 3 * SECOND, |ends, _| answered(ends)).unwrap();
    let window = ends[0].stats().congestion_window;
    assert!(window < 15_000, "{window}");
}

/// After an interruption, what had arrived before is not sent again.
#[test]
fn data_from_before_an_interruption_is_recognized() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    transfer(&mut net, &mut ends, 10_000_000).unwrap();
    let id = ends[0].open(W).unwrap();
    ends[0].write(id, &vec![1; 200_000], W).unwrap();
    ends[0].finish(id).unwrap();
    let all = ends[0].stats().sent_bytes + 200_000;
    net.run(&mut ends, SECOND, |ends, _| ends[0].stats().sent_bytes > all).unwrap();
    // The data still arrives, but the answers do not.
    net.wait(&mut ends, 19 * MS);
    net.down = true;
    net.wait(&mut ends, 30 * MS);
    net.on_way.clear();
    net.down = false;
    assert!(!ends[0].is_flushed());
    let before = ends[0].stats().sent_bytes;
    let now = net.now;
    ends.iter_mut().for_each(|e| e.on_interrupted(|_| true, now));
    net.wait(&mut ends, 100 * MS);
    assert!(ends[0].is_flushed());
    let repeated = ends[0].stats().sent_bytes - before;
    assert!(repeated < 40_000, "{repeated} of 200000 bytes");
}

/// Waiting gets longer without answers, but ends when the peer is there again.
#[test]
fn a_sign_of_life_ends_the_waiting() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let id = ends[0].open(W).unwrap();
    net.down = true;
    ends[0].write(id, b"data", W).unwrap();
    net.wait(&mut ends, 8 * SECOND);
    // Until just after an attempt.
    let next = ends[0].next_wakeup(net.now).unwrap() - net.now;
    net.wait(&mut ends, next + 10 * MS);
    net.down = false;
    ends[1].send_datagram(b"hello").unwrap();
    net.wait(&mut ends, 60 * MS);
    assert_eq!(ends[1].read(id, &mut [0; 10], W), Ok(4));
}

/// The end is announced alone if the data was sent before.
#[test]
fn a_lost_end_is_repeated() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let id = ends[0].open(W).unwrap();
    ends[0].write(id, b"data", W).unwrap();
    net.wait(&mut ends, SECOND);
    net.down = true;
    ends[0].finish(id).unwrap();
    net.wait(&mut ends, 10 * MS);
    net.down = false;
    net.wait(&mut ends, SECOND);
    let buf = &mut [0; 10];
    assert_eq!(ends[1].read(id, buf, W), Ok(4));
    assert_eq!(ends[1].read(id, buf, W), Ok(0));
}

/// One stream that nobody reads must not hold up others.
#[test]
fn streams_do_not_block_each_other() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let blocked = [(); 2].map(|()| ends[0].open(W).unwrap());
    net.run(&mut ends, SECOND, |ends, _| {
        for id in blocked {
            while ends[0].write(id, &[1; 1000], W).is_ok() {}
        }
        false
    });
    assert!(transfer(&mut net, &mut ends, 1_000_000).unwrap() < SECOND);
}

#[test]
fn many_streams_one_after_the_other() {
    let settings = Settings { max_streams: 10, ..Settings::default() };
    let mut net = Net::new(Link { loss: 5, ..CLEAN }, 1);
    let mut ends = pair_with([settings; 2]);
    let (mut opened, mut finished) = (0, 0);
    let mut answers = HashMap::new();
    let done = net.run(&mut ends, 60 * SECOND, |ends, _| {
        while opened < 300
            && let Ok(id) = ends[0].open(W)
        {
            opened += 1;
            ends[0].write(id, &id.to_be_bytes(), W).unwrap();
            ends[0].finish(id).unwrap();
            answers.insert(id, Vec::new());
        }
        // The other side answers with what it received.
        while let Ok(id) = ends[1].accept(W) {
            answers.insert(id | 1 << 40, Vec::new());
        }
        for (key, data) in &mut answers {
            let (id, side) = (key & !(1 << 40), usize::from(key >> 40 == 1));
            let mut buf = [0; 100];
            match ends[side].read(id, &mut buf, W) {
                Ok(0) if side == 1 => {
                    ends[1].write(id, data, W).unwrap();
                    ends[1].finish(id).unwrap();
                }
                Ok(0) => {
                    assert_eq!(*data, id.to_be_bytes());
                    finished += 1;
                }
                Ok(n) => data.extend_from_slice(&buf[..n]),
                _ => {}
            }
        }
        finished == 300
    });
    assert!(done.is_some(), "{opened} opened, {finished} finished");
    net.wait(&mut ends, SECOND);
    assert!(ends.iter().all(|e| e.open_streams() == 0), "{ends:?}");
}

#[test]
fn giving_up_a_stream_tells_the_other_side() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let [a, b] = [(); 2].map(|()| ends[0].open(W).unwrap());
    for id in [a, b] {
        ends[0].write(id, &[1; 100_000], W).unwrap();
    }
    net.wait(&mut ends, 100 * MS);
    // The writer gives up, although data is waiting to be read.
    ends[0].reset(a, 7);
    // The reader gives up.
    ends[1].stop(b, 8);
    net.wait(&mut ends, 100 * MS);
    let buf = &mut [0; 10];
    assert_eq!(ends[1].read(a, buf, W), Err(ReadError::Reset(7)));
    assert_eq!(ends[1].read(a, buf, W), Err(ReadError::Finished));
    assert_eq!(ends[0].write(a, buf, W), Err(WriteError::Finished));
    assert_eq!(ends[0].write(b, buf, W), Err(WriteError::Stopped(8)));
    assert_eq!(ends[1].read(b, buf, W), Err(ReadError::Finished));
    // The other direction still works.
    for id in [a, b] {
        ends[1].write(id, b"answer", W).unwrap();
        ends[1].finish(id).unwrap();
    }
    net.wait(&mut ends, 100 * MS);
    for id in [a, b] {
        assert_eq!(ends[0].read(id, buf, W), Ok(6));
        assert_eq!(ends[0].read(id, buf, W), Ok(0));
    }
    net.wait(&mut ends, 100 * MS);
    assert_eq!(ends[0].open_streams(), 1, "the reason can still be asked for");
    ends[0].release(b);
    net.wait(&mut ends, 100 * MS);
    assert!(ends.iter().all(|e| e.open_streams() == 0), "{ends:?}");
}

/// Data of abandoned streams must not use up the flow control of the connection.
#[test]
fn abandoned_streams_return_their_credit() {
    let settings =
        Settings { stream_window: 50_000, connection_window: 100_000, ..Settings::default() };
    let mut net = Net::new(Link { loss: 10, ..CLEAN }, 3);
    let mut ends = pair_with([settings; 2]);
    for n in 0..60 {
        let id = ends[0].open(W).unwrap();
        ends[0].write(id, &[1; 40_000], W).unwrap();
        net.wait(&mut ends, 200 * MS);
        while ends[1].accept(W).is_ok() {}
        match n % 3 {
            0 => ends[0].reset(id, 0),
            1 => ends[1].stop(id, 0),
            _ => {
                ends[0].reset(id, 0);
                ends[1].stop(id, 0);
            }
        }
    }
    net.wait(&mut ends, SECOND);
    assert!(transfer(&mut net, &mut ends, 200_000).is_some());
    assert_eq!((ends[0].error(), ends[1].error()), (None, None));
}

#[test]
fn finished_means_received() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let id = ends[0].open(W).unwrap();
    ends[0].write(id, b"data", W).unwrap();
    ends[0].finish(id).unwrap();
    assert_eq!(ends[0].finish(id), Err(WriteError::Finished));
    assert_eq!(ends[0].write(id, b"more", W), Err(WriteError::Finished));
    net.wait(&mut ends, 30 * MS);
    assert_eq!(ends[0].wait_finished(id, W), Err(WriteError::Blocked));
    net.wait(&mut ends, 60 * MS);
    assert_eq!(ends[0].wait_finished(id, W), Ok(()));
}

#[test]
fn datagrams_arrive_but_are_not_repeated() {
    let mut net = Net::new(Link { loss: 20, ..CLEAN }, 1);
    let mut ends = pair();
    let once = Policy::new().tiers([Tier::fastest(["all"])]);
    ends[0].set_policy(Arc::new(Rules::new(&once, Arc::default()).unwrap()), START);
    let mut received = 0;
    for n in 0..500_u32 {
        assert_eq!(ends[0].send_datagram(&n.to_be_bytes()), Ok(true));
        net.wait(&mut ends, 5 * MS);
        while ends[1].recv_datagram(W).is_ok() {
            received += 1;
        }
    }
    assert!((350..=450).contains(&received), "{received}");
    assert_eq!(ends[0].send_datagram(&[0; MAX_DATAGRAM + 1]), Ok(false));
    let largest = vec![5; MAX_DATAGRAM];
    let mut arrived = false;
    for _ in 0..10 {
        assert_eq!(ends[0].send_datagram(&largest), Ok(true));
        net.wait(&mut ends, 50 * MS);
        while let Ok(d) = ends[1].recv_datagram(W) {
            arrived |= d == largest;
        }
    }
    assert!(arrived);
}

#[test]
fn numbered_datagrams_arrive_once() {
    let (mut peer, mut victim) = Hostile::new(Settings::default());
    let send = |number: u32, data| Frame::Numbered { number, data };
    peer.frames(&mut victim, &[send(7, b"a"), send(8, b"b"), send(7, b"a")]);
    peer.frames(&mut victim, &[send(8, b"b"), send(6, b"c"), Frame::Datagram(b"a")]);
    let all: Vec<_> = std::iter::from_fn(|| victim.recv_datagram(W).ok()).collect();
    assert_eq!(all, [b"a", b"b", b"c", b"a"]);
}

/// The first version did not know numbered datagrams, and ends the connection if one comes.
#[test]
fn old_versions_get_datagrams_without_numbers() {
    let [a, b] = sessions();
    let settings = Settings::default();
    let new = settings.encode();
    let old = &new[..new.len() - 5];
    let connect = |session, side, params: &[u8]| {
        connect(session, side, remote(), params, settings, Codes::default())
    };
    let mut sender = connect(a, false, old);
    let mut receiver = connect(b, true, &new);
    let count = |c: &mut Connection, sender: &mut Connection, kind| {
        sender.send_datagram(b"data").unwrap();
        while let Some((_, p)) = sender.poll(START + SECOND, &|_| true) {
            c.receive(remote(), &p, START + SECOND);
        }
        let numbered = c.next_seen().is_some();
        assert_eq!((c.recv_datagram(W), numbered), (Ok(b"data".to_vec()), kind));
    };
    count(&mut receiver, &mut sender, false);
    let [a, b] = pair();
    let (mut sender, mut receiver) = (a, b);
    count(&mut receiver, &mut sender, true);
}

/// Only those whose length is known.
#[test]
fn frames_of_later_versions_are_ignored() {
    let (mut peer, mut victim) = Hostile::new(Settings::default());
    let unknown = |kind| Frame::Unknown { kind, data: b"later" };
    peer.frames(&mut victim, &[unknown(64), stream(0, 0, b"ab", false), unknown(255)]);
    assert_eq!(victim.error(), None);
    let id = victim.accept(W).unwrap();
    assert_eq!(victim.read(id, &mut [0; 9], W), Ok(2));
    peer.frames(&mut victim, &[unknown(63)]);
    assert!(matches!(victim.error(), Some(ConnectionError::Protocol(_))));
}

#[test]
fn closing_ends_both_sides() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let id = ends[0].open(W).unwrap();
    ends[0].write(id, b"last words", W).unwrap();
    net.wait(&mut ends, 50 * MS);
    ends[0].close(5);
    ends[0].close(6);
    net.wait(&mut ends, 50 * MS);
    assert_eq!(ends[0].error(), Some(ConnectionError::Closed));
    let error = ConnectionError::ClosedByPeer(5);
    assert_eq!(ends[1].error(), Some(error));
    // What arrived before can still be read.
    assert_eq!(ends[1].accept(W), Ok(id));
    assert_eq!(ends[1].read(id, &mut [0; 100], W), Ok(10));
    assert_eq!(ends[1].read(id, &mut [0; 100], W), Err(ReadError::Connection(error)));
    assert_eq!(ends[1].accept(W), Err(ReadError::Connection(error)));
    assert_eq!(ends[1].open(W), Err(WriteError::Connection(error)));
}

#[test]
fn idle_connections_stay_and_dead_ones_end() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    net.wait(&mut ends, 600 * SECOND);
    assert_eq!((ends[0].error(), ends[1].error()), (None, None));
    let packets = ends[0].stats().sent_packets;
    assert!(packets < 200, "{packets} packets while idle");
    net.down = true;
    net.wait(&mut ends, 61 * SECOND);
    for e in ends {
        assert_eq!(e.error(), Some(ConnectionError::TimedOut));
    }
}

/// The peer learns at once that a connection has ended, although an address is to be tested.
#[test]
fn nothing_comes_before_the_end() {
    let [mut c, _] = pair();
    while c.poll(START, &|_| true).is_some() {}
    let now = START + 61 * SECOND;
    c.add_remote(Remote::Udp(SocketAddr::from(([192, 0, 2, 9], 9))), now);
    assert!(c.poll(now, &|_| true).is_some());
    assert_eq!(c.error(), Some(ConnectionError::TimedOut));
    assert!(c.poll(now, &|_| true).is_none());
    assert_eq!(c.next_wakeup(now), None);
}

/// The side that only receives has nothing that would confirm its acknowledgements.
#[test]
fn acknowledgements_do_not_grow_forever() {
    let mut net = Net::new(Link { loss: 5, ..CLEAN }, 1);
    let mut ends = pair();
    transfer(&mut net, &mut ends, 5_000_000).unwrap();
    let s = ends[1].stats();
    assert!(s.sent_bytes / s.sent_packets < 100, "{s:?}");
}

#[test]
fn signals_pass_through() {
    let mut ends = pair();
    ends[0].signal(Signal::Open, START);
    let (_, packet) = ends[0].poll(START, &|_| true).unwrap();
    assert_eq!(ends[1].receive(remote(), &packet, START), Some(Signal::Open));
    assert_eq!(ends[1].receive(remote(), &packet, START), None, "a copy");
}

/// Speed is the point of all this, so notice when it becomes much slower.
#[test]
fn the_window_grows_for_long_fast_links() {
    let link = Link { delay: 50 * MS, rate: 25_000_000, queue: 1 << 20, ..CLEAN };
    let mut net = Net::new(link, 1);
    let mut ends = pair();
    let size = 100_000_000;
    let took = transfer(&mut net, &mut ends, size).unwrap();
    let rate = size as f64 / took.as_secs_f64();
    assert!(rate > 0.7 * link.rate as f64, "{rate} {:?} {}", ends[0].stats(), net.dropped);
}

/// The first window is too small for such a path if packets get lost.
#[test]
fn the_receiver_allows_more_if_it_reads_quickly() {
    let link = Link { loss: 5, delay: 100 * MS, rate: 12_500_000, queue: 1 << 20, ..CLEAN };
    let time = |stream_window| {
        let mut net = Net::new(link, 1);
        let mut ends = pair_with([Settings { stream_window, ..Settings::default() }; 2]);
        transfer(&mut net, &mut ends, 60_000_000).unwrap()
    };
    let (fixed, growing) = (time(4 << 20), time(Settings::default().stream_window));
    assert!(growing < fixed * 3 / 4, "{growing:?} {fixed:?}");
}

/// Nobody can make this side store more by sending much.
#[test]
fn an_application_that_does_not_read_needs_no_more_memory() {
    let mut net = Net::new(CLEAN, 1);
    let mut ends = pair();
    let id = ends[0].open(W).unwrap();
    let mut written = 0;
    net.run(&mut ends, 5 * SECOND, |ends, _| {
        while let Ok(n) = ends[0].write(id, &[0; 10_000], W) {
            written += n;
        }
        // Slowly.
        let _ = ends[1].read(id, &mut [0; 10], W);
        false
    });
    let arrived = ends[1].stats().received_bytes;
    assert!((4_000_000..5_000_000).contains(&arrived), "{arrived}");
}

// Hostile peers

/// A peer with a genuine session that sends whatever it likes.
struct Hostile {
    session: Session,
    path: plymesh_proto::session::PathId,
}

impl Hostile {
    fn new(settings: Settings) -> (Self, Connection) {
        Self::with_codes(settings, Codes::default())
    }

    fn with_codes(settings: Settings, codes: Codes) -> (Self, Connection) {
        let [mut session, victim] = sessions();
        let path = session.open_path().unwrap();
        let mut params = Settings::default().encode();
        Codes::default().encode(&mut params);
        let victim = connect(victim, true, remote(), &params, settings, codes);
        (Self { session, path }, victim)
    }

    fn send(&mut self, victim: &mut Connection, content: &[u8]) {
        let packet = self.session.seal(self.path, content, START).unwrap();
        victim.receive(remote(), &packet, START);
    }

    fn frames(&mut self, victim: &mut Connection, frames: &[Frame<'_>]) {
        let mut out = Vec::new();
        frames.iter().for_each(|f| f.encode(&mut out));
        self.send(victim, &out);
    }
}

fn stream(id: u64, offset: u64, data: &[u8], fin: bool) -> Frame<'_> {
    Frame::Stream { id, offset, data, fin }
}

#[test]
fn violations_end_the_connection() {
    let settings = Settings {
        stream_window: 1000,
        connection_window: 1500,
        max_streams: 3,
        ..Settings::default()
    };
    let ack = |path, r| Frame::Ack(Ack { path, delay: 0, ranges: vec![r] });
    let data = &[0; 100];
    for (frames, what) in [
        (vec![stream(0, 950, data, false)], "beyond the stream's window"),
        (vec![stream(0, 900, data, false), stream(4, 500, data, false)], "beyond the total"),
        (vec![stream(0, 0, data, true), stream(0, 100, data, false)], "after the end"),
        (vec![stream(0, 0, data, false), Frame::Reset { id: 0, code: 0, size: 99 }], "shrinks"),
        (vec![Frame::Reset { id: 0, code: 0, size: 1001 }], "reset beyond the window"),
        (vec![stream(12, 0, data, false)], "too many streams"),
        (vec![stream(1, 0, data, false)], "a stream that the victim did not open"),
        (vec![stream(2, 0, data, false)], "unknown kind of stream"),
        (vec![Frame::MaxStreamData { id: 1, max: 5 }], "window for an unknown stream"),
        (vec![ack(0, 0..1)], "acknowledges what was not sent"),
    ] {
        let (mut peer, mut victim) = Hostile::new(settings);
        peer.frames(&mut victim, &frames);
        assert!(matches!(victim.error(), Some(ConnectionError::Protocol(_))), "{what}");
        assert!(victim.poll(START, &|_| true).is_some(), "tells the peer");
    }
    // The same just within the limits.
    let (mut peer, mut victim) = Hostile::new(settings);
    peer.frames(
        &mut victim,
        &[
            stream(0, 900, data, false),
            stream(8, 400, data, true),
            Frame::Reset { id: 0, code: 0, size: 1000 },
            Frame::Reset { id: 0, code: 0, size: 1000 },
            ack(9, 0..100),
        ],
    );
    assert_eq!(victim.error(), None);
}

#[test]
fn arbitrary_frames_do_no_harm() {
    let mut rng = Rng(1);
    for _ in 0..300 {
        let settings = Settings { max_streams: 4, ..Settings::default() };
        let (mut peer, mut victim) = Hostile::new(settings);
        let ids = [(); 2].map(|()| victim.open(W).unwrap());
        for _ in 0..400 {
            let id = rng.below(16);
            let id =
                if rng.below(20) == 0 { id } else { id & !2 & if id & 1 == 1 { 5 } else { 13 } };
            let mut number = |max: u64| match rng.below(30) {
                0 => super::frame::MAX_NUMBER,
                _ => rng.below(max),
            };
            let (n, m) = (number(3000), number(5000));
            let data = vec![1; rng.below(200) as usize];
            let restored;
            let id_of = |n| CodeId { channel: n as u8 & 1, code: u8::from(n == 2999) };
            let frame = match rng.below(17) {
                0 => Frame::Ping,
                1 => Frame::Reset { id, code: n, size: m },
                2 => Frame::Stop { id, code: n },
                3 => Frame::MaxData(m),
                4 => Frame::MaxStreamData { id, max: m },
                5 => Frame::MaxStreams(n),
                6 => Frame::Datagram(&data),
                8 => Frame::Numbered { number: n as u32, data: &data },
                7 => Frame::Ack(Ack { path: 0, delay: n, ranges: vec![0..rng.below(4) + 1] }),
                // The next frame is alone, so this has no content.
                9 => Frame::Unit { code: id_of(n), number: m },
                10 => Frame::Restored { channel: 0, ranges: vec![0..rng.below(3) + 1] },
                11 | 12 => {
                    let mut e = ReedSolomon.encoder(&Context::default());
                    let mut unit = Vec::new();
                    stream(id, n, &data, false).encode(&mut unit);
                    // A single one is restored at once.
                    let others = (m % 6).saturating_sub(3);
                    (0..others).for_each(|i| e.sent(m + i, &data));
                    e.sent(m + others, &unit);
                    let repairs = e.repair(Wanted::new(6, false));
                    let repair = &repairs[rng.below(repairs.len() as u64) as usize];
                    restored = repair.data.clone();
                    Frame::Repair { code: id_of(n), data: &restored }
                }
                _ => stream(id, n, &data, rng.below(50) == 0),
            };
            if rng.below(300) == 0 {
                let garbage: Vec<_> = (0..rng.below(50)).map(|_| rng.below(256) as u8).collect();
                peer.send(&mut victim, &garbage);
            } else {
                peer.frames(&mut victim, &[frame]);
            }
            if victim.error().is_some() {
                break;
            }
            // The victim's application does something, too.
            let id = ids[rng.below(2) as usize];
            match rng.below(12) {
                0 => drop(victim.accept(W)),
                1 => drop(victim.read(rng.below(4) * 4, &mut [0; 500], W)),
                2 => drop(victim.write(id, &[0; 700], W)),
                3 => drop(victim.finish(id)),
                4 if rng.below(5) == 0 => victim.reset(id, 1),
                5 if rng.below(5) == 0 => victim.stop(rng.below(4) * 4, 1),
                _ => drop(victim.poll(START + MS * rng.below(1000) as u32, &|_| true)),
            }
        }
        while victim.poll(START + SECOND, &|_| true).is_some() {}
    }
}

// Several paths

fn way(n: u8) -> SocketAddr {
    ([10, 0, 0, n], 1).into()
}

fn relayed(n: u64) -> Remote {
    let address = plymesh_proto::RelayAddress(n);
    Remote::Relayed { relay: n, local: address, peer: address }
}

fn candidates(revision: u32, udp: &[u8]) -> Vec<u8> {
    let list = udp.iter().map(|n| Candidate { transport: Transport::Udp, addr: way(*n) });
    Candidates { revision, list: list.collect() }.encode().unwrap()
}

/// Two ends with several ways between them. Each has the same address at both.
struct Ways {
    now: Time,
    ends: [Connection; 2],
    /// How long packets take, for the ways that work.
    delays: HashMap<Remote, Duration>,
    on_way: Vec<(Time, usize, Remote, Vec<u8>)>,
    sent: HashMap<Remote, usize>,
}

impl Ways {
    /// Starts through a relay with 30 ms.
    fn new() -> Self {
        let ends = pair_at(relayed(1), [Settings::default(); 2]);
        let delays = HashMap::from([(relayed(1), 30 * MS)]);
        Self { now: START, ends, delays, on_way: Vec::new(), sent: HashMap::new() }
    }

    fn open(&mut self, n: u8, delay: u32) {
        self.delays.insert(Remote::Udp(way(n)), delay * MS);
    }

    fn run(&mut self, time: Duration, mut step: impl FnMut(&mut [Connection; 2]) -> bool) -> bool {
        let end = self.now + time;
        loop {
            let done = step(&mut self.ends);
            for (i, e) in self.ends.iter_mut().enumerate() {
                while let Some((to, p)) = e.poll(self.now, &|_| true) {
                    *self.sent.entry(to).or_default() += 1;
                    if let Some(delay) = self.delays.get(&to) {
                        self.on_way.push((self.now + *delay, 1 - i, to, p));
                    }
                }
            }
            if done {
                return true;
            }
            let timers = self.ends.iter().filter_map(|e| e.next_wakeup(self.now));
            let next = timers.chain(self.on_way.iter().map(|p| p.0)).min().unwrap();
            assert!(next > self.now, "something was forgotten");
            if next > end {
                self.now = end;
                return false;
            }
            self.now = next;
            let mut arrived: Vec<_> = self.on_way.extract_if(.., |p| p.0 <= next).collect();
            arrived.sort_by_key(|p| p.0);
            for (_, to, from, p) in arrived {
                self.ends[to].receive(from, &p, self.now);
            }
        }
    }

    fn wait(&mut self, time: Duration) {
        self.run(time, |_| false);
    }

    fn transfer(&mut self, from: usize, size: u64) -> Duration {
        let id = self.ends[from].open(W).unwrap();
        let (mut t, started) = (Transfer::new(from, id, size), self.now);
        assert!(self.run(60 * SECOND, |ends| t.step(ends)), "stalled at {}", t.read);
        self.now - started
    }

    fn uses(&self, n: u8) -> bool {
        self.ends.iter().all(|e| e.remote() == Remote::Udp(way(n)))
    }

    fn announce(&mut self, revision: u32, udp: &[u8]) {
        for e in &mut self.ends {
            e.set_candidates(&candidates(revision, udp), self.now);
        }
    }
}

#[test]
fn the_fastest_direct_path_is_used() {
    for (first, second, best) in [(5, 50, 1), (30, 8, 2), (20, 19, 1), (60, 5, 2)] {
        let mut w = Ways::new();
        w.open(1, first);
        w.open(2, second);
        w.announce(1, &[1, 2, 3]);
        w.wait(3 * SECOND);
        // One that is only a little faster is not worth changing.
        assert!(w.uses(best) || first.abs_diff(second) == 1, "{first} {second}");
        w.transfer(0, 100_000);
    }
}

#[test]
fn a_faster_path_that_is_found_later_replaces_the_first() {
    let mut w = Ways::new();
    w.open(1, 30);
    w.announce(1, &[1, 2]);
    w.wait(200 * MS);
    assert!(w.uses(1));
    w.open(2, 8);
    w.wait(2 * SECOND);
    assert!(w.uses(2));
}

#[test]
fn only_the_newest_list_of_addresses_counts() {
    let mut w = Ways::new();
    w.announce(5, &[1]);
    w.wait(SECOND);
    assert!(w.sent.contains_key(&Remote::Udp(way(1))));
    w.announce(4, &[2]);
    w.wait(20 * SECOND);
    assert!(!w.sent.contains_key(&Remote::Udp(way(2))));
    w.announce(6, &[3]);
    w.wait(2 * SECOND);
    let before = w.sent[&Remote::Udp(way(1))];
    w.wait(100 * SECOND);
    assert_eq!(w.sent[&Remote::Udp(way(1))], before, "it is no longer an address of the peer");
    w.open(3, 5);
    w.wait(61 * SECOND);
    assert!(w.uses(3));
}

#[test]
fn a_direct_path_that_was_not_used_for_long_is_not_trusted() {
    let mut w = Ways::new();
    w.open(1, 5);
    w.open(2, 5);
    w.announce(1, &[1, 2]);
    w.wait(SECOND);
    let used = if w.uses(1) { 1 } else { 2 };
    assert!(w.uses(used));
    w.wait(60 * SECOND);
    // Both are gone, but only one of them is tried.
    w.delays.remove(&Remote::Udp(way(1)));
    w.delays.remove(&Remote::Udp(way(2)));
    let took = w.transfer(0, 1000);
    assert!(took < 250 * MS, "{took:?}");
    w.wait(SECOND);
    assert_eq!(w.ends[0].remote(), relayed(1));
}

#[test]
fn a_path_starts_slowly_after_a_pause() {
    let mut w = Ways::new();
    w.transfer(0, 3_000_000);
    let window = w.ends[0].stats().congestion_window;
    assert!(window > 500_000);
    w.open(1, 5);
    w.announce(1, &[1]);
    w.wait(6 * SECOND);
    assert!(w.uses(1));
    w.delays.remove(&Remote::Udp(way(1)));
    w.transfer(0, 1000);
    w.wait(SECOND);
    assert!(w.ends[0].stats().congestion_window < 50_000);
    // Everything that was lost is counted, whatever happens to the path.
    let lost = w.ends[0].stats().lost_packets;
    assert!(lost > 0);
    w.open(1, 5);
    w.wait(20 * SECOND);
    assert!(w.uses(1));
    assert_eq!(w.ends[0].stats().lost_packets, lost);
}

/// Each address change of a peer leads to another path.
#[test]
fn paths_do_not_accumulate() {
    let mut w = Ways::new();
    for n in 1..80 {
        w.open(n, 5);
        w.announce(n.into(), &[n]);
        w.transfer(usize::from(n % 2), 10_000);
        w.wait(SECOND);
        assert!(w.uses(n), "{n}");
        assert!(w.ends[0].remotes().count() < 12);
        w.delays.remove(&Remote::Udp(way(n)));
    }
}

/// Checking addresses must not cause further packets.
#[test]
fn checks_are_not_acknowledged() {
    let mut w = Ways::new();
    w.transfer(0, 100);
    w.wait(SECOND);
    let quiet = w.sent[&relayed(1)];
    let encoded = candidates(1, &[1]);
    w.ends[0].set_candidates(&encoded, w.now);
    w.wait(4 * SECOND);
    // The list and its acknowledgement.
    assert_eq!(w.sent[&relayed(1)], quiet + 2);
    w.open(1, 5);
    w.wait(8 * SECOND);
    assert_eq!(w.ends[1].remote(), Remote::Udp(way(1)));
    // Six without an answer, then two for each side with their answers.
    assert_eq!(w.sent[&Remote::Udp(way(1))], 6 + 8);
}

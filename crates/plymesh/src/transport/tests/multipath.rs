//! Connections with several paths over links that they may share with others.

use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) struct Line {
    /// Bytes per second.
    pub rate: f64,
    /// Bytes that may wait for being sent.
    pub queue: f64,
    /// Share of the packets that get lost for no reason, in both directions.
    pub loss: f64,
    /// Nothing gets through during this time after the start.
    pub down: Option<(Duration, Duration)>,
    /// Nothing waits. What exceeds the rate is dropped, except for so much at once.
    pub burst: Option<f64>,
}

/// The queue takes what is sent in this time.
pub(super) fn line(mbit: f64, queue: Duration) -> Line {
    let rate = mbit * 1e6 / 8.0;
    Line { rate, queue: rate * queue.as_secs_f64(), loss: 0.0, down: None, burst: None }
}

/// Like a relay with a limit.
pub(super) fn limiter(mbit: f64) -> Line {
    let line = line(mbit, Duration::ZERO);
    Line { burst: Some(line.rate / 4.0), ..line }
}

/// The link a path leads over, and its round trip time.
pub(super) type Way = (usize, Duration);

/// Arrival, order, flow, receiver, path, packet.
type Travelling = (Time, u64, usize, usize, usize, Vec<u8>);

#[derive(Clone, Copy)]
pub(super) enum App {
    /// Sends as much as possible.
    Bulk,
    /// Ends after this many bytes.
    File(u64),
    /// Sends this many bytes at once, again and again after this time.
    Messages(u64, Duration),
    /// The same with datagrams, one each time.
    Datagrams(usize, Duration),
    /// Sends this many megabits per second, each from some time after the start on.
    Steady(&'static [(Duration, f64)]),
}

pub(super) struct Flow {
    pub ends: [Connection; 2],
    pub ways: Vec<Way>,
    pub remotes: Vec<Remote>,
    pub app: App,
    /// When the application begins. The paths are looked for before.
    pub start: Time,
    pub id: u64,
    pub written: u64,
    pub read: u64,
    /// Another stream of the connection that sends as much as possible.
    pub background: Option<u64>,
    /// Bytes read in the measured time.
    pub measured: u64,
    /// When the last byte of the file arrived.
    pub finished: Option<Time>,
    pub latencies: Vec<Duration>,
    /// Bytes sent on each path in the measured time, by the end with the data.
    pub used: Vec<u64>,
}

pub(super) struct World {
    pub lines: Vec<Line>,
    pub busy_until: Vec<Time>,
    pub flows: Vec<Flow>,
    pub now: Time,
    pub rng: Rng,
    pub order: u64,
    pub on_way: BinaryHeap<Reverse<Travelling>>,
    pub timers: Vec<[Option<Time>; 2]>,
    pub from: Time,
    /// Packets that did not fit into a queue or a limit.
    pub dropped: u64,
}

/// The application sends the beginning of this again and again.
static CONTENT: [u8; 64 * 1024] = {
    let mut out = [0; 64 * 1024];
    let mut i = 0;
    while i < out.len() {
        out[i] = (i % PERIOD % 251) as u8;
        i += 1;
    }
    out
};

/// Each contains its number. Returns when to send the next one.
fn use_datagrams(f: &mut Flow, size: usize, every: Duration, now: Time, from: Time) -> Time {
    while f.start + every * f.written as u32 <= now {
        let mut data = vec![0; size];
        data[..8].copy_from_slice(&f.written.to_le_bytes());
        assert_eq!(f.ends[0].send_datagram(&data), Ok(true));
        f.written += 1;
    }
    while let Ok(d) = f.ends[1].recv_datagram(W) {
        assert_eq!(d.len(), size);
        let number = u64::from_le_bytes(d[..8].try_into().unwrap());
        let sent = f.start + every * number as u32;
        f.read += 1;
        if sent >= from {
            f.latencies.push(now - sent);
        }
    }
    f.start + every * f.written as u32
}

/// No multiple of what a packet takes, or of a power of two.
const PERIOD: usize = 32_003;

pub(super) fn address(path: usize) -> Remote {
    Remote::Udp(SocketAddr::from(([10, 0, path as u8, 1], 1)))
}

impl World {
    pub fn new(lines: &[Line], seed: u64) -> Self {
        Self {
            lines: lines.to_vec(),
            busy_until: vec![START; lines.len()],
            flows: Vec::new(),
            now: START,
            rng: Rng(seed),
            order: 0,
            on_way: BinaryHeap::new(),
            timers: Vec::new(),
            from: START,
            dropped: 0,
        }
    }

    pub fn add(&mut self, ways: &[Way], app: App, settings: Settings, start: Duration) -> usize {
        let remotes: Vec<_> = (0..ways.len()).map(address).collect();
        self.add_at(&remotes, ways, app, settings, start)
    }

    pub fn add_at(
        &mut self,
        remotes: &[Remote],
        ways: &[Way],
        app: App,
        settings: Settings,
        start: Duration,
    ) -> usize {
        let mut ends = pair_at(remotes[0], [settings; 2]);
        for r in &remotes[1..] {
            ends.iter_mut().for_each(|e| e.add_remote(*r, START));
        }
        let id = ends[0].open(W).unwrap();
        let used = vec![0; ways.len()];
        let (ways, start) = (ways.to_vec(), START + start);
        let (written, read, measured, finished) = (0, 0, 0, None);
        let (latencies, remotes) = (Vec::new(), remotes.to_vec());
        self.timers.push([Some(START); 2]);
        let flow = Flow {
            ends,
            ways,
            remotes,
            app,
            start,
            id,
            background: None,
            written,
            read,
            measured,
            finished,
            latencies,
            used,
        };
        self.flows.push(flow);
        self.flows.len() - 1
    }

    /// Writes and reads what is possible. Returns when to write more.
    fn use_streams(&mut self, i: usize) -> Option<Time> {
        let f = &mut self.flows[i];
        let mut again = None;
        let wanted = match f.app {
            App::Bulk => u64::MAX,
            App::File(size) => size,
            App::Datagrams(size, every) => {
                again = Some(use_datagrams(f, size, every, self.now, self.from));
                0
            }
            App::Messages(size, every) => {
                let n = ((self.now - f.start).as_nanos() / every.as_nanos()) as u64 + 1;
                again = Some(f.start + every * n as u32);
                n * size
            }
            App::Steady(rates) => {
                again = Some(self.now + 5 * MS);
                let time = self.now - f.start;
                let ends = rates[1..].iter().map(|(from, _)| *from).chain([Duration::MAX]);
                let bytes = rates.iter().zip(ends).map(|((from, mbit), to)| {
                    time.min(to).saturating_sub(*from).as_secs_f64() * mbit * 1e6 / 8.0
                });
                bytes.sum::<f64>() as u64
            }
        };
        while f.written < wanted {
            let from = f.written as usize % PERIOD;
            let n = (wanted - f.written).min((CONTENT.len() - from) as u64) as usize;
            let Ok(n) = f.ends[0].write(f.id, &CONTENT[from..from + n], W) else { break };
            f.written += n as u64;
        }
        let mut buf = [0; 32 * 1024];
        if let Some(id) = f.background {
            while f.ends[0].write(id, &CONTENT, W).is_ok() {}
            while let Ok(1..) = f.ends[1].read(id, &mut buf, W) {}
        }
        while let Ok(n @ 1..) = f.ends[1].read(f.id, &mut buf, W) {
            let before = f.read;
            let from = before as usize % PERIOD;
            assert!(buf[..n] == CONTENT[from..from + n]);
            f.read += n as u64;
            f.measured += if self.now >= self.from { n as u64 } else { 0 };
            if let App::Messages(size, every) = f.app {
                for n in before / size..f.read / size {
                    let sent = f.start + every * n as u32;
                    if sent >= self.from {
                        f.latencies.push(self.now - sent);
                    }
                }
            }
            if matches!(f.app, App::File(size) if size == f.read) {
                f.finished = Some(self.now);
            }
        }
        again
    }

    fn send(&mut self, i: usize, end: usize, to: Remote, packet: Vec<u8>) {
        let path = self.flows[i].remotes.iter().position(|r| *r == to).unwrap();
        let (l, round_trip) = self.flows[i].ways[path];
        let line = self.lines[l];
        let since = self.now - START;
        let mut at = self.now;
        // Acknowledgements only meet the delay and the loss.
        if end == 0 {
            let unused = Duration::from_secs_f64(line.burst.unwrap_or(0.0) / line.rate);
            let busy = &mut self.busy_until[l];
            *busy = (*busy).max(self.now - unused);
            let time = Duration::from_secs_f64(packet.len() as f64 / line.rate);
            let is_full = match line.burst {
                Some(_) => *busy + time > self.now,
                None => (*busy - self.now).as_secs_f64() * line.rate > line.queue,
            };
            if is_full {
                self.dropped += 1;
                return;
            }
            *busy += time;
            at = at.max(*busy);
            if self.now >= self.from {
                self.flows[i].used[path] += packet.len() as u64;
            }
        }
        let lost = (self.rng.below(1 << 32) as f64) < line.loss * (1_u64 << 32) as f64;
        if lost || line.down.is_some_and(|(from, to)| since >= from && since < to) {
            return;
        }
        self.order += 1;
        let arrival = at + round_trip / 2;
        self.on_way.push(Reverse((arrival, self.order, i, 1 - end, path, packet)));
    }

    /// Adds a stream to a connection that sends as much as possible.
    pub fn add_background(&mut self, i: usize) {
        self.flows[i].background = Some(self.flows[i].ends[0].open(W).unwrap());
    }

    /// Continues until this time after the start, or until all files have arrived.
    pub fn run(&mut self, until: Duration) {
        while self.now < START + until {
            for i in 0..self.flows.len() {
                for end in 0..2 {
                    if self.timers[i][end].is_none_or(|at| at > self.now) {
                        continue;
                    }
                    let start = self.flows[i].start;
                    let again = if self.now < start { Some(start) } else { self.use_streams(i) };
                    while let Some((to, p)) = self.flows[i].ends[end].poll(self.now, &|_| true) {
                        self.send(i, end, to, p);
                    }
                    let next = self.flows[i].ends[end].next_wakeup(self.now);
                    let next = next.map(|at| at.max(self.now + MS / 100));
                    self.timers[i][end] = next.into_iter().chain(again).min();
                }
            }
            let is_file = |f: &Flow| matches!(f.app, App::File(_));
            if self.flows.iter().any(is_file)
                && self.flows.iter().all(|f| !is_file(f) || f.finished.is_some())
            {
                return;
            }
            let arrival = self.on_way.peek().map(|Reverse(e)| e.0);
            let timers = self.timers.iter().flatten().flatten().copied();
            self.now = arrival.into_iter().chain(timers).min().unwrap();
            while let Some(Reverse((at, ..))) = self.on_way.peek()
                && *at <= self.now
            {
                let Reverse((_, _, i, end, path, packet)) = self.on_way.pop().unwrap();
                let from = self.flows[i].remotes[path];
                self.flows[i].ends[end].receive(from, &packet, self.now);
                self.timers[i][end] = Some(self.now);
            }
        }
    }

    /// Megabits per second of each connection between these times.
    pub fn rates(&mut self, from: Duration, to: Duration) -> Vec<f64> {
        self.from = START + from;
        self.run(to);
        let time = (self.now - self.from).as_secs_f64();
        self.flows.iter().map(|f| f.measured as f64 * 8.0 / 1e6 / time).collect()
    }
}

pub(super) const NOW: Duration = Duration::ZERO;

/// Different ways over different links.
pub(super) fn ways(round_trips: &[u64]) -> Vec<Way> {
    round_trips.iter().map(|ms| *ms as u32 * MS).enumerate().collect()
}

/// The rate of one connection that uses all of these links.
fn together(lines: &[Line], round_trips: &[u64], from: Duration, to: Duration) -> f64 {
    let mut w = World::new(lines, 1);
    w.add(&ways(round_trips), App::Bulk, Settings::default(), NOW);
    w.rates(from, to)[0]
}

#[test]
fn two_paths_are_faster_than_one() {
    let rate = together(&[line(50.0, 40 * MS); 2], &[20, 80], SECOND, 6 * SECOND);
    assert!(rate > 85.0, "{rate}");
}

/// Two to four paths with random properties.
fn random_ways(rng: &mut Rng, max: f64) -> (Vec<Line>, Vec<u64>) {
    let mut any = |from: f64, to: f64| from * (to / from).powf(rng.below(1000) as f64 / 1000.0);
    let count = any(2.0, 5.0) as usize;
    let lines = (0..count).map(|_| {
        let loss = [0.0, 0.0, 0.0, 0.001, 0.01, 0.08][any(1.0, 7.0) as usize - 1];
        Line { loss, ..line(any(2.0, max), any(20.0, 200.0) as u32 * MS) }
    });
    let lines = lines.collect();
    (lines, (0..count).map(|_| any(5.0, 300.0) as u64).collect())
}

/// How good a connection with all of these paths is compared to the best one with a single
/// path: how fast it is, how soon small messages arrive, and how soon a file does.
fn compare(lines: &[Line], trips: &[u64], seed: u64, size: u64) -> [f64; 3] {
    let measure = |lines: &[Line], ways: &[Way]| {
        let start = |app, at| {
            let mut w = World::new(lines, seed);
            w.add(ways, app, Settings::default(), at);
            w
        };
        let rate = start(App::Bulk, NOW).rates(2 * SECOND, 8 * SECOND)[0];
        // The paths are known before the application starts.
        let mut w = start(App::Messages(300, 200 * MS), 3 * SECOND);
        w.run(13 * SECOND);
        let l = &w.flows[0].latencies;
        let latency = l.iter().sum::<Duration>().as_secs_f64() / l.len() as f64;
        let mut w = start(App::File(size), 3 * SECOND);
        w.run(300 * SECOND);
        let end = w.flows[0].finished.expect("the file should have arrived");
        [rate, 1.0 / latency, 1.0 / (end - START - 3 * SECOND).as_secs_f64()]
    };
    let together = measure(lines, &ways(trips));
    let alone: Vec<_> =
        lines.iter().zip(trips).map(|(l, t)| measure(&[*l], &ways(&[*t]))).collect();
    [0, 1, 2].map(|i| together[i] / alone.iter().map(|a| a[i]).fold(0.0, f64::max))
}

/// Calls `f` with all numbers up to `count`, several at the same time.
pub(super) fn for_all<T: Send>(count: u64, f: impl Fn(u64) -> T + Sync) -> Vec<T> {
    let next = std::sync::atomic::AtomicU64::new(1);
    let work = || {
        let numbers = std::iter::from_fn(|| {
            let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            (n <= count).then_some(n)
        });
        numbers.map(&f).collect::<Vec<_>>()
    };
    std::thread::scope(|s| {
        let threads: Vec<_> = (0..8).map(|_| s.spawn(work)).collect();
        threads.into_iter().flat_map(|t| t.join().unwrap()).collect()
    })
}

#[test]
fn any_combination_of_paths_is_as_good_as_the_best() {
    let all = for_all(16, |seed| {
        let mut rng = Rng(seed);
        let (lines, trips) = random_ways(&mut rng, 20.0);
        let ratios = compare(&lines, &trips, seed, 10_000 << rng.below(9));
        println!("{seed}: {ratios:.2?} {trips:?} {lines:?}");
        ratios
    });
    let mean = |i: usize| all.iter().map(|r| r[i]).sum::<f64>() / all.len() as f64;
    assert!(all.iter().all(|r| r[0] > 0.9), "slower");
    assert!(mean(0) > 1.2, "{}", mean(0));
    assert!(all.iter().all(|r| r[1] > 0.5) && mean(1) > 0.93, "{}", mean(1));
    assert!(all.iter().all(|r| r[2] > 0.25) && mean(2) > 1.0, "{}", mean(2));
}

/// The same for many, and with fast links.
#[test]
#[ignore = "for comparing by hand"]
fn table() {
    let count: u64 = std::env::var("N").map_or(200, |n| n.parse().unwrap());
    let mut all = for_all(count, |seed| {
        let mut rng = Rng(seed);
        let (lines, trips) = random_ways(&mut rng, 200.0);
        let size = 10_000 << rng.below(12);
        (compare(&lines, &trips, seed, size), format!("seed {seed} {size} {trips:?} {lines:?}"))
    });
    for (i, name) in ["rate", "latency", "file"].into_iter().enumerate() {
        all.sort_by(|a, b| a.0[i].total_cmp(&b.0[i]));
        let at = |share: usize| all[all.len() * share / 100].0[i];
        let bad = all.iter().filter(|a| a.0[i] < 0.95).count();
        println!("{name}: {bad} < 0.95, {:.2}, 5% {:.2}, median {:.2}", at(0), at(5), at(50));
        all.iter().take(8).for_each(|a| println!("    {:.2} {}", a.0[i], a.1));
    }
}

#[test]
fn a_transfer_continues_when_a_path_fails() {
    for_all(12, |seed| {
        let mut rng = Rng(seed);
        let mut lines = [line(10.0, 50 * MS), line(10.0, 50 * MS)];
        let trips = [10 + rng.below(100), 10 + rng.below(100)];
        let from = (3000 + rng.below(1500)) as u32 * MS;
        // Some come back.
        let to = if seed % 3 == 0 { from + 2 * SECOND } else { 300 * SECOND };
        lines[seed as usize % 2].down = Some((from, to));
        let mut w = World::new(&lines, seed);
        w.add(&ways(&trips), App::File(5_000_000), Settings::default(), 2 * SECOND);
        w.run(60 * SECOND);
        let end = w.flows[0].finished.expect("the file should have arrived") - START;
        println!("{seed}: {trips:?} {from:?} {to:?} {end:?}");
        // On the other path alone, everything takes 4.2 s.
        assert!(end < 7500 * MS, "{seed}: {end:?}");
    });
}

#[test]
fn messages_hardly_wait_when_a_path_fails() {
    for_all(8, |seed| {
        let mut lines = [line(10.0, 50 * MS), line(10.0, 50 * MS)];
        lines[seed as usize % 2].down = Some((4 * SECOND, 300 * SECOND));
        let mut w = World::new(&lines, seed);
        let trips = [20 + seed, 30];
        w.add(&ways(&trips), App::Messages(300, 50 * MS), Settings::default(), 2 * SECOND);
        w.run(8 * SECOND);
        let l = &w.flows[0].latencies;
        let longest = *l.iter().max().unwrap();
        println!("{seed}: {longest:?}");
        assert!(l.len() > 110 && longest < 250 * MS, "{seed}: {} {longest:?}", l.len());
    });
}

/// The rate must not depend on how little the application sent before.
#[test]
fn messages_arrive_soon_although_packets_get_lost() {
    for_all(24, |seed| {
        for trips in [&[20][..], &[80, 20]] {
            let lossy = Line { loss: 0.02, ..line(10.0, 50 * MS) };
            let mut w = World::new(&vec![lossy; trips.len()], seed);
            let messages = App::Messages(200_000, 700 * MS);
            w.add(&ways(trips), messages, Settings::default(), 2 * SECOND);
            w.run(23 * SECOND);
            let longest = *w.flows[0].latencies.iter().max().unwrap();
            println!("{seed}: {trips:?} {longest:?}");
            assert!(longest < 800 * MS, "{seed}: {trips:?} {longest:?}");
        }
    });
}

/// A slow path cannot repeat everything that got lost on a fast one.
#[test]
fn what_got_lost_takes_the_faster_path() {
    let (slow, fast) = (line(3.0, 20 * MS), line(100.0, 30 * MS));
    for (lines, trips) in [([slow, fast], [20, 80]), ([fast, slow], [80, 20])] {
        let mut w = World::new(&lines, 1);
        w.add(&ways(&trips), App::File(20_000_000), Settings::default(), 2 * SECOND);
        w.run(100 * SECOND);
        let time = w.flows[0].finished.unwrap() - START - 2 * SECOND;
        assert!(time < 3500 * MS, "{time:?}");
    }
}

/// For example because the other path led through the same link before.
#[test]
fn useless_paths_get_another_chance() {
    let mut w = World::new(&[line(10.0, 50 * MS); 2], 1);
    w.add(&[(0, 20 * MS), (0, 30 * MS)], App::Bulk, Settings::default(), SECOND);
    let before = w.rates(25 * SECOND, 35 * SECOND)[0];
    w.flows[0].ways[1].0 = 1;
    w.flows[0].measured = 0;
    let after = w.rates(120 * SECOND, 130 * SECOND)[0];
    assert!(before < 10.0 && after > 17.0, "{before} {after}");
}

/// Several paths through the same link, together with a connection that has only one and
/// starts later.
fn share(line: Line, trips: &[u64], later: Duration) -> [f64; 2] {
    let mut w = World::new(&[line], 1);
    let ways: Vec<_> = trips.iter().map(|ms| (0, *ms as u32 * MS)).collect();
    w.add(&ways, App::Bulk, Settings::default(), NOW);
    w.add(&ways[..1], App::Bulk, Settings::default(), later);
    let rates = w.rates(20 * SECOND, 50 * SECOND);
    println!("{trips:?} {line:?} {rates:.1?}");
    [rates[0], rates[1]]
}

#[test]
fn several_paths_do_not_take_more_of_a_shared_link() {
    let cases: [&[u64]; 4] = [&[30, 32], &[20, 60], &[30, 31, 32, 33], &[50, 20]];
    // It depends a lot on when the tests for more bandwidth meet.
    const STARTS: usize = 8;
    let rates = for_all(8 * STARTS as u64, |n| {
        let (n, start) = ((n as usize - 1) / STARTS, (n as u32 - 1) % STARTS as u32);
        let later = (500 + 100 * start) * MS;
        (n, share(line(10.0, [50, 150][n / 4] * MS), cases[n % 4], later))
    });
    for n in 0..8 {
        let rates: Vec<_> = rates.iter().filter(|r| r.0 == n).map(|r| r.1).collect();
        let [ours, other] = [0, 1].map(|i| rates.iter().map(|r| r[i]).sum::<f64>() / STARTS as f64);
        println!("{n}: {ours:.1} {other:.1}");
        // Two connections with one path each get between 4.6 and 4.9. Without trials, several
        // paths get up to 8.3.
        assert!(ours < 6.5 && ours + other > 9.0, "{n}: {ours} {other}");
    }
}

#[test]
fn paths_over_different_links_stay_in_use() {
    let rate = together(&[line(8.0, 50 * MS); 2], &[20, 40], 10 * SECOND, 40 * SECOND);
    assert!(rate > 14.0, "{rate}");
}

/// Two paths compared with the better one of them, while others need the same links. In half
/// of the cases, both lead through the same link.
#[test]
#[ignore = "for comparing by hand"]
fn surroundings() {
    let mut all = for_all(200, |seed| {
        let mut rng = Rng(seed);
        let (lines, trips) = random_ways(&mut rng, 100.0);
        let link = |i: usize| if seed % 2 == 0 { 0 } else { i };
        let way = |i: usize| (link(i), trips[i] as u32 * MS);
        let mut others = Vec::new();
        for l in [link(0), link(1)] {
            (0..rng.below(3)).for_each(|_| others.push((l, (10 + rng.below(100)) as u32 * MS)));
        }
        let measure = |ways: &[Way]| {
            let mut w = World::new(&lines[..2], seed);
            w.add(ways, App::Bulk, Settings::default(), NOW);
            for way in &others {
                w.add(&[*way], App::Bulk, Settings::default(), NOW);
            }
            w.rates(5 * SECOND, 65 * SECOND)[0]
        };
        let best = f64::max(measure(&[way(0)]), measure(&[way(1)]));
        (seed % 2 == 0, others.is_empty(), measure(&[way(0), way(1)]) / best)
    });
    all.sort_by(|a, b| a.2.total_cmp(&b.2));
    for (is_shared, is_alone) in [(false, false), (false, true), (true, false), (true, true)] {
        let r: Vec<_> = all.iter().filter(|a| (a.0, a.1) == (is_shared, is_alone)).collect();
        let at = |share: usize| r[(r.len() * share / 100).min(r.len() - 1)].2;
        println!(
            "shared {is_shared} alone {is_alone}: 5% {:.2}, median {:.2}, 95% {:.2}, {:.2}",
            at(5),
            at(50),
            at(95),
            at(100)
        );
    }
}

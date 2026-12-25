//! Repairs restore what gets lost.

use super::duplicate::two;
use super::multipath::*;
use super::policy::*;
use super::*;
use crate::coding::{
    Code, Context, Decoder, Encoder, Invalid, MAX_UNIT, ReedSolomon, Repair, Wanted,
};
use crate::policy::{Policy, Tier};
use std::ops::Range;

/// As much as the images of a remote desktop, in 4 packets each.
const IMAGES: App = App::Messages(4400, Duration::from_millis(33));

fn modes() -> [Policy; 2] {
    [Tier::duplicate(["all"]), Tier::protect(["all"])].map(|t| Policy::new().tiers([t]))
}

/// How often per minute an image comes more than 100 ms later than it could, and how much was
/// sent per byte.
fn stops(lines: &[Line], trips: &[u64], policy: &Policy, seed: u64) -> (f64, f64) {
    let mut w = World::new(lines, seed);
    w.add(&ways(trips), IMAGES, Settings::default(), 2 * SECOND);
    w.flows[0].ends[0].set_policy(rules(policy), START);
    w.from = START + 8 * SECOND;
    w.run(128 * SECOND);
    let f = &w.flows[0];
    let limit = trips[0] as u32 * MS / 2 + 100 * MS;
    let late = f.latencies.iter().filter(|l| **l > limit).count();
    let sent = f.used.iter().sum::<u64>() as f64 / (f.latencies.len() * 4400) as f64;
    (late as f64 / 2.0, sent)
}

fn average(all: Vec<(f64, f64)>) -> (f64, f64) {
    let n = all.len() as f64;
    let sum = all.into_iter().fold((0.0, 0.0), |s, a| (s.0 + a.0, s.1 + a.1));
    (sum.0 / n, sum.1 / n)
}

fn compare(lines: &[Line], trips: &[u64], seeds: u64) -> [(f64, f64); 2] {
    modes().map(|p| average(for_all(seeds, |seed| stops(lines, trips, &p, seed))))
}

#[test]
fn images_stop_less_often_than_if_they_are_sent_twice() {
    let lossy = |loss| Line { loss, ..line(20.0, 50 * MS) };
    let [twice, protected] = compare(&[lossy(0.05); 2], &[40, 70], 8);
    println!("two paths: {twice:?} {protected:?}");
    assert!(protected.0 < 0.5 * twice.0 && protected.1 < 1.1 * twice.1);
    let [twice, protected] = compare(&[lossy(0.065)], &[240], 8);
    println!("one path: {twice:?} {protected:?}");
    // Hardly any is left, so nothing had to wait for the congestion control either.
    assert!(protected.0 < 1.0 && twice.0 > 100.0);
}

#[test]
#[ignore = "for comparing by hand"]
fn table() {
    let lossy = |loss| Line { loss, ..line(20.0, 50 * MS) };
    for (loss, trips) in [
        (0.0, &[40, 70][..]),
        (0.01, &[40, 70]),
        (0.05, &[40, 70]),
        (0.15, &[40, 70]),
        (0.05, &[10, 200]),
        (0.0, &[30]),
        (0.02, &[30]),
        (0.065, &[240]),
        (0.0, &[240]),
        (0.0, &[100]),
        (0.0, &[60]),
        (0.0, &[200, 230]),
    ] {
        let all = compare(&vec![lossy(loss); trips.len()], trips, 16);
        println!("{loss} {trips:?}: {all:.2?}");
    }
}

/// Several packets at once, some of which are on their way when a path fails.
#[test]
fn a_failing_path_does_not_stop_images() {
    for_all(16, |seed| {
        let mut lines = [line(20.0, 50 * MS); 2];
        let at = 9 * SECOND + seed as u32 * 5 * MS;
        lines[seed as usize & 1].down = Some((at, 1000 * SECOND));
        let trips = [[20, 50], [30, 30], [20, 100], [80, 90]][seed as usize >> 1 & 3];
        let mut w = two(lines, trips, seed & 8 != 0, IMAGES, seed);
        w.from = START + 8 * SECOND;
        // After ten seconds, the window becomes smaller for a moment to measure the delay.
        w.run(10 * SECOND);
        let f = &w.flows[0];
        let longest = *f.latencies.iter().max().unwrap();
        println!("{seed}: {trips:?} {longest:?}");
        assert!(longest < trips[1] as u32 * MS / 2 + 25 * MS, "{seed}: {longest:?}");
        assert!(f.written - f.read <= 4 * 4400, "{seed}: {} {}", f.written, f.read);
    });
}

/// Datagrams are never sent again, so repairs are all there is.
#[test]
fn datagrams_are_restored_on_one_path() {
    let lost = |loss, p: &Policy| {
        let mut w = World::new(&[Line { loss, ..line(20.0, 50 * MS) }], 1);
        w.add(&ways(&[100]), App::Datagrams(200, 10 * MS), Settings::default(), SECOND);
        w.flows[0].ends[0].set_policy(rules(p), START);
        w.run(101 * SECOND);
        let f = &w.flows[0];
        (1.0 - f.read as f64 / f.written as f64, f.used[0])
    };
    let [twice, protected] = modes();
    let ((all, before), (few, after)) = (lost(0.05, &twice), lost(0.05, &protected));
    println!("{all} {few}, {before} {after}");
    assert!(all > 0.04 && few < 0.007 && after < 21 * before / 10);
    // There is no reason to send more.
    assert_eq!(lost(0.0, &twice), lost(0.0, &protected));
    // Rarely, several of so few come soon after each other.
    let ((_, before), (_, after)) = (lost(0.002, &twice), lost(0.002, &protected));
    assert!(after < before + before / 10, "{before} {after}");
}

/// Without a common code, everything is sent twice.
#[test]
fn versions_without_codes_get_everything_twice() {
    let settings = Settings::default();
    let connect = |session, side, params: &[u8], codes| {
        connect(session, side, address(0), params, settings, codes)
    };
    let params = settings.encode();
    let mut all = params.clone();
    Codes::default().encode(&mut all);
    let results = [&params, &all].map(|p| {
        let [a, b] = sessions();
        let lossy = Line { loss: 0.05, ..line(20.0, 50 * MS) };
        let mut w = two([lossy; 2], [20, 30], false, IMAGES, 1);
        let codes = Codes::default();
        w.flows[0].ends = [connect(a, false, p, codes.clone()), connect(b, true, p, codes)];
        w.flows[0].ends.iter_mut().for_each(|e| e.add_remote(address(1), START));
        w.flows[0].id = w.flows[0].ends[0].open(W).unwrap();
        let u = used(&mut w, 3 * SECOND, 13 * SECOND);
        assert!(u[0] > 1.0 && u[1] > 1.0, "{u:?}");
        w.flows[0].ends[1].stats().restored_packets
    });
    assert!(results[0] == 0 && results[1] > 0, "{results:?}");
}

/// Claims to protect everything, but nothing is ever restored.
struct Useless(&'static str);

impl Code for Useless {
    fn name(&self) -> &str {
        self.0
    }
    fn encoder(&self, _: &Context) -> Box<dyn Encoder> {
        Box::new(Nothing(0))
    }
    fn decoder(&self, _: &Context) -> Box<dyn Decoder> {
        Box::new(Nothing(0))
    }
}

struct Nothing(u64);

impl Encoder for Nothing {
    fn sent(&mut self, number: u64, _: &[u8]) {
        assert_eq!(number, self.0);
        self.0 += 1;
    }
    fn repair(&mut self, wanted: Wanted) -> Vec<Repair> {
        vec![Repair { data: vec![0; 100], covers: 0..self.0 }; wanted.max]
    }
}

impl Decoder for Nothing {
    fn unit(&mut self, _: u64, _: &[u8]) -> Vec<(u64, Vec<u8>)> {
        Vec::new()
    }
    fn repair(&mut self, data: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, Invalid> {
        assert_eq!(data, [0; 100]);
        Ok(Vec::new())
    }
}

fn with(codes: &[&'static str]) -> Codes {
    Codes::new(codes.iter().map(|name| Arc::new(Useless(name)) as Arc<dyn Code>)).unwrap()
}

#[test]
fn a_code_that_does_not_work_only_costs_time() {
    for_all(8, |seed| {
        let lossy = Line { loss: 0.05, ..line(20.0, 50 * MS) };
        let count = 1 + seed as usize % 2;
        let mut w = World::new(&vec![lossy; count], seed);
        w.add(&ways(&[20, 40][..count]), IMAGES, Settings::default(), 2 * SECOND);
        let codes = [(); 2].map(|()| with(&["useless"]));
        w.flows[0].ends = pair_with_codes(address(0), [Settings::default(); 2], codes);
        if count == 2 {
            w.flows[0].ends.iter_mut().for_each(|e| e.add_remote(address(1), START));
        }
        w.flows[0].id = w.flows[0].ends[0].open(W).unwrap();
        w.run(20 * SECOND);
        let f = &w.flows[0];
        let longest = *f.latencies.iter().max().unwrap();
        println!("{seed}: {longest:?}");
        assert!(f.written - f.read <= 8 * 4400 && longest < 400 * MS, "{seed}: {longest:?}");
        assert_eq!(f.ends[1].stats().restored_packets, 0);
    });
}

/// Each side decides for itself, but only uses what the other one has.
#[test]
fn the_first_common_code_is_used() {
    let code = |ours: &[&'static str], theirs: &[&'static str]| {
        let codes = [with(ours), with(theirs)];
        let [a, b] = pair_with_codes(remote(), [Settings::default(); 2], codes);
        [a.code().unwrap().to_owned(), b.code().unwrap().to_owned()]
    };
    assert_eq!(code(&[], &[]), ["rs", "rs"]);
    assert_eq!(code(&["a"], &["b"]), ["rs", "rs"]);
    assert_eq!(code(&["a", "b", "c"], &["c", "b"]), ["b", "c"]);
    assert_eq!(code(&["a", "b", "c"], &["b"]), ["b", "b"]);
    for bad in [&["a", "b", "c", "d"][..], &["a", "b", "a"], &["rs"]] {
        let codes = bad.iter().map(|n| Arc::new(Useless(n)) as Arc<dyn Code>);
        assert!(Codes::new(codes).is_err(), "{bad:?}");
    }
}

/// Restores more than was asked for, or something larger than a unit.
struct Greedy(usize, usize);

impl Code for Greedy {
    fn name(&self) -> &str {
        "greedy"
    }
    fn encoder(&self, _: &Context) -> Box<dyn Encoder> {
        Box::new(Nothing(0))
    }
    fn decoder(&self, _: &Context) -> Box<dyn Decoder> {
        Box::new(Self(self.0, self.1))
    }
}

impl Decoder for Greedy {
    fn unit(&mut self, _: u64, _: &[u8]) -> Vec<(u64, Vec<u8>)> {
        Vec::new()
    }
    fn repair(&mut self, _: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, Invalid> {
        // Consists of frames without data, for one stream.
        let data = encode(&[stream(0, 0, &vec![0; self.1 - 5], false)]);
        assert_eq!(data.len(), self.1);
        Ok((0..self.0 as u64).map(|n| (n, data.clone())).collect())
    }
}

#[test]
fn a_decoder_cannot_return_too_much() {
    for (count, len, is_allowed) in
        [(128, MAX_UNIT, true), (129, 100, false), (1, MAX_UNIT + 1, false)]
    {
        let codes = Codes::new([Arc::new(Greedy(count, len)) as Arc<dyn Code>]).unwrap();
        let (mut peer, mut victim) = Hostile::with_codes(Settings::default(), codes);
        peer.frames(&mut victim, &[Frame::Repair { code: code(0), data: b"any" }]);
        assert_eq!(victim.error().is_none(), is_allowed, "{count} of {len}");
    }
}

/// All kinds of traffic at the same time, with little memory for the connection.
#[test]
fn all_streams_are_complete() {
    for_all(12, |seed| {
        let lossy = Line { loss: 0.15, ..line(20.0, 50 * MS) };
        let count = 1 + seed as usize % 3;
        let max = [0.3, 2.0, 50.0][seed as usize / 3 % 3];
        let p = Policy::new().tiers([Tier::protect(["all"]).max_extra_mbit(max)]);
        let settings =
            Settings { connection_window: 100_000, stream_window: 30_000, ..Settings::default() };
        let mut w = World::new(&vec![lossy; count], seed);
        w.add(&ways(&[20, 30, 90][..count]), IMAGES, settings, SECOND);
        w.flows[0].ends.iter_mut().for_each(|e| e.set_policy(rules(&p), START));
        let ids = [0, 1].map(|end| [(); 3].map(|()| (end, w.flows[0].ends[end].open(W).unwrap())));
        let mut all: Vec<_> =
            ids.into_iter().flatten().map(|(e, id)| Transfer::new(e, id, 300_000)).collect();
        let mut time = 2 * SECOND;
        let mut done = 0;
        while done < all.len() {
            done = all.iter_mut().map(|t| usize::from(t.step(&mut w.flows[0].ends))).sum();
            w.timers[0] = [Some(w.now); 2];
            time += 5 * MS;
            // The policy changes now and then.
            if time.as_millis().is_multiple_of(700) {
                w.flows[0].ends.iter_mut().for_each(|e| e.set_policy(rules(&p), START + time));
            }
            w.run(time);
            assert!(time < 90 * SECOND, "{seed}: {:?}", w.flows[0].ends);
        }
        println!("{seed}: {time:?}");
        for e in &w.flows[0].ends {
            assert!(e.stats().restored_packets > 0 && e.error().is_none(), "{seed}");
        }
    });
}

fn code(channel: u8) -> CodeId {
    CodeId { channel, code: 0 }
}

/// Repairs for units with this content.
fn repairs(units: &[Vec<u8>]) -> Vec<Repair> {
    let mut e = ReedSolomon.encoder(&Context::default());
    units.iter().zip(0..).for_each(|(u, n)| e.sent(n, u));
    e.repair(Wanted::new(units.len(), false))
}

fn encode(frames: &[Frame<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    frames.iter().for_each(|f| f.encode(&mut out));
    out
}

#[test]
fn restored_units_are_used_and_reported() {
    let (mut peer, mut victim) = Hostile::new(Settings::default());
    let units = [encode(&[stream(0, 0, b"ab", false)]), encode(&[stream(0, 2, b"cd", true)])];
    let all = repairs(&units);
    peer.frames(&mut victim, &[Frame::Repair { code: code(3), data: &all[1].data }]);
    assert!(victim.accept(W).is_err());
    let unit = Frame::Unit { code: code(3), number: 1 };
    peer.send(&mut victim, &[encode(&[unit]), units[1].clone()].concat());
    let id = victim.accept(W).unwrap();
    let mut buf = [0; 9];
    assert_eq!(victim.read(id, &mut buf, W), Ok(4));
    assert_eq!(&buf[..4], b"abcd");
    // At once.
    let mut reported = false;
    while let Some((_, p)) = victim.poll(START, &|_| true) {
        let Ok(received) = peer.session.open(&p, START) else { continue };
        let plymesh_proto::session::Event::Data(data) = received.event else { continue };
        let mut r = super::super::frame::Reader(&data);
        while !r.0.is_empty() {
            let frame = Frame::decode(&mut r).unwrap();
            reported |= frame == Frame::Restored { channel: 3, ranges: vec![0..1] };
        }
    }
    assert!(reported);
}

#[test]
fn hostile_units_end_the_connection() {
    let data = stream(0, 0, b"ab", false);
    let bad = &repairs(&[encode(&[Frame::MaxData(9)])])[0].data;
    let good = &repairs(&[encode(&[stream(0, 0, b"ab", false)])])[0].data;
    let unit = |code, number| Frame::Unit { code, number };
    let other = CodeId { channel: 1, code: 1 };
    let ranges = |r: Range<u64>| vec![r];
    for (frames, what) in [
        (vec![unit(other, 0)], "unknown code"),
        (vec![unit(code(0), 0), Frame::Ping], "something else in a unit"),
        (vec![unit(code(0), 0), unit(code(0), 1)], "a unit in a unit"),
        (vec![Frame::Repair { code: code(0), data: b"nonsense" }], "invalid repair"),
        (vec![Frame::Repair { code: code(0), data: bad }], "something else was restored"),
        (vec![Frame::Restored { channel: 0, ranges: ranges(0..1) }], "was never sent"),
        (vec![unit(code(0), 0), stream(0, 0, &[0; MAX_UNIT], false)], "too large"),
    ] {
        let (mut peer, mut victim) = Hostile::new(Settings::default());
        peer.frames(&mut victim, &frames);
        assert!(matches!(victim.error(), Some(ConnectionError::Protocol(_))), "{what}");
    }
    let (mut peer, mut victim) = Hostile::new(Settings::default());
    let repair = Frame::Repair { code: code(0), data: good };
    peer.frames(&mut victim, &[repair, unit(code(0), 0), data]);
    assert_eq!(victim.error(), None);
}

/// An application that sends little, but regularly, has to wait for nothing. The window neither
/// becomes smaller to measure the delay, nor because the path always loses something.
#[test]
fn images_are_not_delayed_on_a_long_path() {
    let once = Policy::new().tiers([Tier::fastest(["all"])]);
    for (trip, loss, p) in [(100, 0.0, &once), (240, 0.0, &once), (240, 0.065, &modes()[1])] {
        let line = Line { loss, ..line(20.0, 50 * MS) };
        let (stops, _) = average(for_all(8, |seed| stops(&[line], &[trip], p, seed)));
        println!("{trip} ms, {loss}: {stops}");
        assert!(stops < if loss == 0.0 { 0.01 } else { 40.0 });
    }
}

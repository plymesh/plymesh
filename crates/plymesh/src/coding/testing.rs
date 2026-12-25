//! For authors of codes: finds out whether one does what a connection expects.

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use super::{Code, Context, Decoder, Encoder, MAX_REPAIR, MAX_UNIT, Wanted, are_allowed};

/// Most time for one call. It is much more than a good code needs, for slow computers.
const MAX_TIME: Duration = Duration::from_millis(50);
/// Calls that take longer, because the computer does something else.
const MAX_SLOW: u32 = 20;
/// A unit is lost for good after this many later ones.
const AGE: u64 = 64;

/// What became of the units in one of the tests.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct Report {
    /// Units and repairs that were lost, of 100.
    pub loss: u32,
    /// All repairs were sent on another path than the units.
    pub two_paths: bool,
    pub units: usize,
    pub repairs: usize,
    /// Units that did not arrive themselves.
    pub lost: usize,
    /// How many of these were restored.
    pub restored: usize,
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Default)]
struct Clock {
    slow: Cell<u32>,
}

impl Clock {
    fn time<T>(&self, what: &str, f: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let out = f();
        if start.elapsed() > MAX_TIME {
            self.slow.set(self.slow.get() + 1);
            assert!(self.slow.get() <= MAX_SLOW, "{what} takes too long: {:?}", start.elapsed());
        }
        out
    }
}

struct Unit {
    data: Vec<u8>,
    /// The decoder has it.
    known: bool,
    lost: bool,
}

type Units = BTreeMap<u64, Unit>;

enum Packet {
    Unit(u64),
    Repair(Vec<u8>),
}

/// Sends units of any size in groups of 1 to 40. Packets get lost, and arrive in another order
/// or twice.
///
/// # Panics
///
/// If the code computes something wrong, does more than it was asked for, or takes much too
/// long. Also if it accepts so much from a hostile peer that it takes too long.
pub fn check(code: &dyn Code) -> Vec<Report> {
    assert!(!code.name().is_empty(), "a code needs a name");
    let clock = Clock::default();
    let mut out = Vec::new();
    for loss in [0, 1, 5, 20, 50] {
        for two_paths in [false, true] {
            out.push(run(code, &clock, loss, two_paths));
        }
    }
    hostile(code, &clock);
    out
}

fn run(code: &dyn Code, clock: &Clock, loss: u32, two_paths: bool) -> Report {
    let mut random = Random(0x1234_5678_9abc_def1 + u64::from(loss));
    let context = Context::default();
    let (mut encoder, mut decoder) = (code.encoder(&context), code.decoder(&context));
    let mut units = Units::new();
    let mut way: VecDeque<(u64, Packet)> = VecDeque::new();
    let mut report = Report { loss, two_paths, units: 0, repairs: 0, lost: 0, restored: 0 };
    let (mut next, mut time) = (0, 0);
    while next < 3000 {
        let count = if random.below(4) == 0 { 1 + random.below(40) } else { 1 + random.below(8) };
        let first = next;
        for number in first..first + count {
            let len = match random.below(4) {
                0 => random.below(20),
                1 => MAX_UNIT as u64,
                _ => random.below(MAX_UNIT as u64 + 1),
            };
            let data: Vec<_> = (0..len).map(|_| random.next() as u8).collect();
            clock.time("Encoder::sent", || encoder.sent(number, &data));
            units.insert(number, Unit { data, known: false, lost: false });
            report.units += 1;
            way.push_back((time + random.below(5), Packet::Unit(number)));
            time += 1;
        }
        next += count;
        let wanted = Wanted::new(count as usize, !two_paths);
        let repairs = clock.time("Encoder::repair", || encoder.repair(wanted));
        assert!(repairs.len() <= wanted.max, "more repairs than wanted");
        for r in repairs {
            assert!(r.data.len() <= MAX_REPAIR, "a repair is too large");
            assert!(!r.covers.is_empty() && r.covers.end <= next, "a repair covers nothing");
            report.repairs += 1;
            way.push_back((time + random.below(5), Packet::Repair(r.data)));
            time += u64::from(!two_paths);
        }
        time += 10;
        way.make_contiguous().sort_by_key(|(at, _)| *at);
        while way.front().is_some_and(|(at, _)| *at <= time) {
            let Some((_, packet)) = way.pop_front() else { break };
            let is_lost = random.below(100) < loss.into();
            if is_lost {
                if let Packet::Unit(n) = packet
                    && let Some(u) = units.get_mut(&n)
                {
                    u.lost = true;
                    report.lost += 1;
                    report.restored += usize::from(u.known);
                }
                continue;
            }
            for _ in 0..1 + u8::from(random.below(10) == 0) {
                receive(&mut *decoder, clock, &packet, &mut units, &mut report);
            }
        }
        // The peer says what it has, and the rest is not worth waiting for.
        for (number, u) in &units {
            match u.known {
                true => encoder.received(*number..number + 1),
                false if number + AGE < next => encoder.expired(*number..number + 1),
                false => {}
            }
        }
        units.retain(|n, u| n + 4 * AGE > next && !(u.known && n + AGE < next));
    }
    report
}

fn receive(
    decoder: &mut dyn Decoder,
    clock: &Clock,
    packet: &Packet,
    units: &mut Units,
    report: &mut Report,
) {
    let new = match packet {
        Packet::Unit(n) => {
            let Some(u) = units.get_mut(n) else { return };
            u.known = true;
            clock.time("Decoder::unit", || decoder.unit(*n, &u.data))
        }
        Packet::Repair(data) => clock
            .time("Decoder::repair", || decoder.repair(data))
            .expect("the decoder rejects a repair of its encoder"),
    };
    for (n, data) in new {
        let Some(u) = units.get_mut(&n) else { continue };
        assert!(data == u.data, "unit {n} was restored with wrong content");
        assert!(!u.known, "unit {n} was restored, but it is known");
        u.known = true;
        report.restored += usize::from(u.lost);
    }
}

/// Units and repairs that no encoder made. The result does not matter, but it must come soon.
fn hostile(code: &dyn Code, clock: &Clock) {
    let mut random = Random(0xfedc_ba98_7654_3211);
    let context = Context::default();
    let make = |encoder: &mut dyn Encoder, first: u64, count: u64| {
        (first..first + count).for_each(|n| encoder.sent(n, &[n as u8; MAX_UNIT]));
        encoder.repair(Wanted::new(count as usize, false))
    };
    for _ in 0..20 {
        let (mut encoder, mut decoder) = (code.encoder(&context), code.decoder(&context));
        let mut first = 0;
        for _ in 0..200 {
            let count = 1 + random.below(40);
            let mut repairs = make(&mut *encoder, first, count);
            first += count;
            for r in &mut repairs {
                match random.below(4) {
                    // Changed, of any length, or made up.
                    0 => (0..1 + random.below(4)).for_each(|_| {
                        // Mostly the header.
                        let i = random.below(16) as usize;
                        if let Some(b) = r.data.get_mut(i) {
                            *b = random.next() as u8;
                        }
                    }),
                    1 => r.data.truncate(random.below(30) as usize),
                    2 => r.data = (0..random.below(1000)).map(|_| random.next() as u8).collect(),
                    _ => {}
                }
                if let Ok(restored) = clock.time("Decoder::repair", || decoder.repair(&r.data)) {
                    assert!(are_allowed(&restored, &context), "too much was restored at once");
                }
            }
            let number = match random.below(4) {
                0 => random.next() << 14,
                _ => random.below(first + 50),
            };
            let data = vec![1; random.below(MAX_UNIT as u64 + 1) as usize];
            let restored = clock.time("Decoder::unit", || decoder.unit(number, &data));
            assert!(are_allowed(&restored, &context), "too much was restored at once");
        }
    }
}

#[test]
fn reed_solomon_does_what_is_expected() {
    let reports = check(&super::ReedSolomon);
    for r in reports {
        assert_eq!(r.repairs, r.units);
        let left = (r.lost - r.restored) as f64 / r.units as f64;
        let limit = [(0, 0.0), (1, 0.001), (5, 0.005), (20, 0.06), (50, 0.4)];
        let limit = limit.iter().find(|(loss, _)| *loss == r.loss).unwrap().1;
        assert!(left <= limit, "{r:?}");
    }
}

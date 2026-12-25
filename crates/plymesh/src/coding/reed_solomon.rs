//! Repairs for units that were sent together, for example one image of a remote desktop. As
//! many of them can be missing as there are repairs. A single one is simply sent twice.
//!
//! Every byte of a repair is a sum in GF(256) of the bytes at the same place in all units, each
//! multiplied with an element of a Cauchy matrix. Any square part of such a matrix can be
//! inverted.

use std::collections::BTreeMap;
use std::ops::Range;

use super::{Code, Context, Decoder, Encoder, Invalid, MAX_REPAIR, Repair, Wanted};

/// Most units in one group.
const MAX_GROUP: usize = 32;
/// First unit, number of units less one, and number of the repair.
const HEADER: usize = 8 + 1 + 1;
/// Every unit starts with its length, and ends with zeros.
const LENGTH: usize = 2;

/// Reed-Solomon codes over all units that are sent together, up to 32.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReedSolomon;

impl Code for ReedSolomon {
    fn name(&self) -> &str {
        "rs"
    }

    fn encoder(&self, _: &Context) -> Box<dyn Encoder> {
        Box::<Sender>::default()
    }

    fn decoder(&self, context: &Context) -> Box<dyn Decoder> {
        Box::new(Receiver::new(context.clone()))
    }
}

/// Powers of 2, and the exponent of every number but zero.
struct Tables {
    exp: [u8; 510],
    log: [u8; 256],
}

static TABLES: Tables = tables();

const fn tables() -> Tables {
    let mut t = Tables { exp: [0; 510], log: [0; 256] };
    let (mut x, mut i) = (1u16, 0);
    while i < 255 {
        (t.exp[i], t.exp[i + 255]) = (x as u8, x as u8);
        t.log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            // x^8 + x^4 + x^3 + x^2 + 1
            x ^= 0x11d;
        }
        i += 1;
    }
    t
}

fn multiply(a: u8, b: u8) -> u8 {
    let log = |n: u8| usize::from(TABLES.log[usize::from(n)]);
    if a == 0 || b == 0 { 0 } else { TABLES.exp[log(a) + log(b)] }
}

/// Not for zero.
fn inverse(a: u8) -> u8 {
    TABLES.exp[255 - usize::from(TABLES.log[usize::from(a)])]
}

/// Adds `factor * from` to the start of `to`.
fn add(to: &mut [u8], from: &[u8], factor: u8) {
    if factor == 0 {
        return;
    }
    let products: [u8; 256] = std::array::from_fn(|n| multiply(n as u8, factor));
    to.iter_mut().zip(from).for_each(|(t, f)| *t ^= products[usize::from(*f)]);
}

/// What a unit is multiplied with in a repair.
fn factor(repair: u8, unit: usize) -> u8 {
    // Units are below 32, and repairs from 128 on.
    inverse((repair | 0x80) ^ unit as u8)
}

/// Adds a unit with its length to a repair, which is long enough.
fn add_unit(to: &mut [u8], unit: &[u8], factor: u8) {
    add(to, &(unit.len() as u16).to_be_bytes(), factor);
    add(&mut to[LENGTH..], unit, factor);
}

#[derive(Default)]
struct Sender {
    /// Since the last repairs.
    first: u64,
    units: Vec<Vec<u8>>,
}

impl Encoder for Sender {
    fn sent(&mut self, number: u64, data: &[u8]) {
        if self.first + self.units.len() as u64 != number {
            (self.first, self.units) = (number, Vec::new());
        }
        self.units.push(data.to_vec());
    }

    fn expired(&mut self, numbers: Range<u64>) {
        // Those between others stay, because a group has no gaps.
        if numbers.start <= self.first && numbers.end > self.first {
            let old = ((numbers.end - self.first) as usize).min(self.units.len());
            self.units.drain(..old);
            self.first += old as u64;
        }
    }

    fn repair(&mut self, wanted: Wanted) -> Vec<Repair> {
        let units = std::mem::take(&mut self.units);
        let mut out = Vec::new();
        for group in units.chunks(MAX_GROUP) {
            let first = self.first;
            self.first += group.len() as u64;
            let size = LENGTH + group.iter().map(Vec::len).max().unwrap_or(0);
            for n in 0..group.len().min(wanted.max - out.len()) as u8 {
                let mut data = Vec::with_capacity(HEADER + size);
                data.extend_from_slice(&first.to_be_bytes());
                data.extend_from_slice(&[group.len() as u8 - 1, n]);
                data.resize(HEADER + size, 0);
                for (i, unit) in group.iter().enumerate() {
                    add_unit(&mut data[HEADER..], unit, factor(n, i));
                }
                out.push(Repair::new(data, first..self.first));
            }
        }
        out
    }
}

/// Waits for more of its group.
struct Waiting {
    group: Range<u64>,
    number: u8,
    data: Vec<u8>,
}

struct Receiver {
    context: Context,
    units: BTreeMap<u64, Vec<u8>>,
    /// Follows on the newest unit that is known to exist.
    next: u64,
    repairs: Vec<Waiting>,
}

impl Receiver {
    fn new(context: Context) -> Self {
        Self { context, units: BTreeMap::new(), next: 0, repairs: Vec::new() }
    }

    fn oldest(&self) -> u64 {
        self.next.saturating_sub(self.context.kept_units as u64)
    }

    fn insert(&mut self, number: u64, data: Vec<u8>) {
        self.units.insert(number, data);
        while self.units.len() > self.context.kept_units {
            self.units.pop_first();
        }
    }

    fn forget_old(&mut self) {
        let oldest = self.oldest();
        self.units = self.units.split_off(&oldest);
        self.repairs.retain(|r| r.group.start >= oldest);
    }

    /// Computes what is missing in a group, if there is enough for that.
    fn solve(&mut self, group: Range<u64>) -> Result<Vec<(u64, Vec<u8>)>, Invalid> {
        let missing: Vec<u64> = group.clone().filter(|n| !self.units.contains_key(n)).collect();
        let is_of = |r: &Waiting| r.group == group;
        if missing.len() > self.repairs.iter().filter(|r| is_of(r)).count() {
            return Ok(Vec::new());
        }
        // Even if this fails, they are of no use any more.
        let repairs: Vec<_> = self.repairs.extract_if(.., |r| is_of(r)).collect();
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for r in repairs.into_iter().take(missing.len()) {
            let mut sum = r.data;
            for (n, unit) in self.units.range(group.clone()) {
                if LENGTH + unit.len() > sum.len() {
                    return Err(Invalid);
                }
                add_unit(&mut sum, unit, factor(r.number, (n - group.start) as usize));
            }
            let of = |n: &u64| factor(r.number, (n - group.start) as usize);
            rows.push((missing.iter().map(of).collect(), sum));
        }
        // Every column in turn gets a single 1.
        for i in 0..rows.len() {
            let pivot = (i..rows.len()).find(|r| rows[*r].0[i] != 0).ok_or(Invalid)?;
            rows.swap(i, pivot);
            let by = inverse(rows[i].0[i]);
            let (mut factors, mut sum) = std::mem::take(&mut rows[i]);
            factors.iter_mut().chain(&mut sum).for_each(|b| *b = multiply(*b, by));
            for (other, s) in rows.iter_mut().filter(|(f, _)| !f.is_empty()) {
                let by = other[i];
                add(other, &factors, by);
                add(s, &sum, by);
            }
            rows[i] = (factors, sum);
        }
        let mut out = Vec::new();
        for (n, (_, mut unit)) in missing.into_iter().zip(rows) {
            let len = usize::from(u16::from_be_bytes([unit[0], unit[1]]));
            if LENGTH + len > unit.len() {
                return Err(Invalid);
            }
            unit.truncate(LENGTH + len);
            unit.drain(..LENGTH);
            self.insert(n, unit.clone());
            out.push((n, unit));
        }
        Ok(out)
    }
}

impl Decoder for Receiver {
    fn unit(&mut self, number: u64, data: &[u8]) -> Vec<(u64, Vec<u8>)> {
        self.next = self.next.max(number + 1);
        if number < self.oldest() || self.units.contains_key(&number) {
            return Vec::new();
        }
        self.insert(number, data.to_vec());
        self.forget_old();
        let mut groups: Vec<_> = self.repairs.iter().map(|r| r.group.clone()).collect();
        groups.retain(|g| g.contains(&number));
        groups.dedup();
        // If units do not fit to a repair, one of them was wrong, but not necessarily this one.
        groups.into_iter().flat_map(|g| self.solve(g).unwrap_or_default()).collect()
    }

    fn repair(&mut self, data: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, Invalid> {
        let (header, data) = data.split_first_chunk::<HEADER>().ok_or(Invalid)?;
        let (first, rest) = header.split_first_chunk::<8>().ok_or(Invalid)?;
        let first = u64::from_be_bytes(*first);
        let (last, number) = (usize::from(rest[0]), rest[1]);
        let fits = (LENGTH..=MAX_REPAIR - HEADER).contains(&data.len());
        if last >= MAX_GROUP || usize::from(number) > last || first >> 62 != 0 || !fits {
            return Err(Invalid);
        }
        let group = first..first + last as u64 + 1;
        self.next = self.next.max(group.end);
        self.forget_old();
        let is_known = self.repairs.iter().any(|r| r.group == group && r.number == number);
        if group.start < self.oldest() || is_known {
            return Ok(Vec::new());
        }
        if self.repairs.len() >= self.context.kept_repairs {
            self.repairs.remove(0);
        }
        self.repairs.push(Waiting { group: group.clone(), number, data: data.to_vec() });
        self.solve(group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_have_inverses() {
        for a in 1..=255 {
            assert_eq!(multiply(a, inverse(a)), 1);
            assert_eq!(multiply(a, 0), 0);
        }
        // Zeros come first, because nothing is multiplied with them.
        assert!((0..32).all(|r| (0..32).all(|u| factor(r, u) != 0)));
    }

    fn unit(n: u64) -> Vec<u8> {
        (0..n * 37 % 900).map(|i| (i * n + n) as u8).collect()
    }

    fn group(first: u64, count: u64) -> Vec<Repair> {
        let mut e = ReedSolomon.encoder(&Context::default());
        (first..first + count).for_each(|n| e.sent(n, &unit(n)));
        let out = e.repair(Wanted::new(count as usize, false));
        assert_eq!(out.len(), count as usize);
        assert!(out.iter().all(|r| r.covers == (first..first + count)));
        assert!(e.repair(Wanted::new(9, false)).is_empty());
        out
    }

    #[test]
    fn any_part_of_a_group_is_enough() {
        for count in [1, 2, 5, 32] {
            for seed in 0..60_u64 {
                let repairs = group(1000, count);
                let mut d = ReedSolomon.decoder(&Context::default());
                let mut order: Vec<_> = (0..2 * count).collect();
                let factor = 0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(2 * seed + 1);
                order.sort_by_key(|n| (n + 1).wrapping_mul(factor));
                let mut have = Vec::new();
                for (i, n) in order.into_iter().enumerate() {
                    assert_eq!(have.len() == count as usize, i >= count as usize);
                    let new = match n.checked_sub(count) {
                        Some(r) => d.repair(&repairs[r as usize].data).unwrap(),
                        None => {
                            if !have.contains(&(1000 + n)) {
                                have.push(1000 + n);
                            }
                            d.unit(1000 + n, &unit(1000 + n))
                        }
                    };
                    for (n, data) in new {
                        assert_eq!(data, unit(n));
                        assert!(!have.contains(&n));
                        have.push(n);
                    }
                }
            }
        }
    }

    #[test]
    fn long_groups_are_divided() {
        let mut e = ReedSolomon.encoder(&Context::default());
        (0..70).for_each(|n| e.sent(n, &unit(n)));
        let out = e.repair(Wanted::new(40, false));
        let covers: Vec<_> = out.iter().map(|r| r.covers.clone()).collect();
        assert_eq!((covers.len(), &covers[31], &covers[32]), (40, &(0..32), &(32..64)));
    }

    #[test]
    fn what_expired_is_left_out() {
        let mut e = ReedSolomon.encoder(&Context::default());
        (0..5).for_each(|n| e.sent(n, &unit(n)));
        e.expired(0..2);
        e.expired(3..4);
        assert_eq!(e.repair(Wanted::new(9, false))[0].covers, 2..5);
        e.sent(5, &unit(5));
        e.expired(0..9);
        e.sent(6, &unit(6));
        assert_eq!(e.repair(Wanted::new(9, false))[0].covers, 6..7);
    }

    #[test]
    fn memory_is_limited() {
        let mut d =
            Receiver::new(Context { kept_units: 10, kept_repairs: 5, ..Context::default() });
        for n in 0..100 {
            assert!(d.unit(n * 3, &[1]).is_empty());
            assert_eq!(d.repair(&group(n * 40, 3)[0].data), Ok(Vec::new()));
            assert!(d.units.len() <= 10 && d.repairs.len() <= 5);
        }
        // Too old, or known already.
        let units = d.units.len();
        assert!(d.unit(0, &[1]).is_empty() && d.unit(3960, &[1]).is_empty());
        assert_eq!(d.units.len(), units + 1);
        assert_eq!(d.repair(&group(0, 1)[0].data), Ok(Vec::new()));
    }

    #[test]
    fn nonsense_is_rejected() {
        let good = &group(5, 3)[2].data;
        let mut d = ReedSolomon.decoder(&Context::default());
        for (at, value) in [(0, 0x40), (8, 32), (8, 1), (9, 3)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert_eq!(d.repair(&bad), Err(Invalid), "{at}");
        }
        assert_eq!(d.repair(&good[..HEADER + 1]), Err(Invalid));
        assert_eq!(d.repair(&[good.clone(), vec![0; MAX_REPAIR]].concat()), Err(Invalid));
        // A unit that is longer than the sum of all, and one with an impossible length.
        d.unit(5, &[1; 1000]);
        d.unit(6, &unit(6));
        assert_eq!(d.repair(good), Err(Invalid));
        assert_eq!(d.repair(&[0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 255, 255]), Err(Invalid));
    }
}

//! Sets of numbers, stored as ranges.

use std::collections::BTreeMap;
use std::ops::Range;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RangeSet {
    /// Start and end of each.
    ranges: BTreeMap<u64, u64>,
    total: u64,
}

impl RangeSet {
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// How many numbers there are in all ranges.
    pub fn total(&self) -> u64 {
        self.total
    }

    fn put(&mut self, start: u64, end: u64) {
        self.total += end - start;
        self.ranges.insert(start, end);
    }

    fn take(&mut self, start: u64, end: u64) {
        self.total -= end - start;
        self.ranges.remove(&start);
    }

    /// Ranges in ascending order. The next one can be taken from either end.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Range<u64>> + '_ {
        self.ranges.iter().map(|(start, end)| *start..*end)
    }

    pub fn first(&self) -> Option<Range<u64>> {
        self.iter().next()
    }

    #[cfg(test)]
    pub fn contains(&self, n: u64) -> bool {
        self.ranges.range(..=n).next_back().is_some_and(|(_, end)| n < *end)
    }

    pub fn insert(&mut self, r: Range<u64>) {
        if r.is_empty() {
            return;
        }
        let (mut start, mut end) = (r.start, r.end);
        // Merge with everything that overlaps or touches.
        while let Some((s, e)) = self.ranges.range(..=end).next_back().map(|(s, e)| (*s, *e))
            && e >= start
        {
            self.take(s, e);
            start = start.min(s);
            end = end.max(e);
        }
        self.put(start, end);
    }

    pub fn remove(&mut self, r: Range<u64>) {
        if r.is_empty() {
            return;
        }
        while let Some((s, e)) = self.ranges.range(..r.end).next_back().map(|(s, e)| (*s, *e))
            && e > r.start
        {
            self.take(s, e);
            if s < r.start {
                self.put(s, r.start);
            }
            if e > r.end {
                self.put(r.end, e);
            }
        }
    }

    pub fn pop_first(&mut self) -> Option<Range<u64>> {
        let first = self.first()?;
        self.take(first.start, first.end);
        Some(first)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn behaves_like_a_set_of_numbers() {
        let mut seed = 1_u64;
        let mut below = |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) % n
        };
        for _ in 0..200 {
            let (mut set, mut model) = (RangeSet::default(), BTreeSet::new());
            for _ in 0..60 {
                let start = below(50);
                let r = start..start + below(12);
                if below(3) > 0 {
                    set.insert(r.clone());
                    model.extend(r);
                } else {
                    set.remove(r.clone());
                    model.retain(|n| !r.contains(n));
                }
                assert!(set.iter().flatten().eq(model.iter().copied()));
                assert_eq!(set.total(), model.len() as u64);
                assert!((0..70).all(|n| set.contains(n) == model.contains(&n)));
                // Ranges are never empty and never touch.
                let ranges: Vec<_> = set.iter().collect();
                assert!(ranges.iter().all(|r| !r.is_empty()));
                assert!(ranges.windows(2).all(|w| w[0].end < w[1].start));
            }
        }
    }
}

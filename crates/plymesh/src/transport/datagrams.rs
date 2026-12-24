//! Which datagrams have arrived already, because they may be sent on two paths.

/// How many of the newest ones are remembered. Paths may differ by this much.
const WINDOW: u32 = 8192;

#[derive(Debug)]
pub struct Seen {
    newest: Option<u32>,
    /// Whether each of the last numbers has arrived, at its remainder.
    bits: Box<[u64; WINDOW as usize / 64]>,
}

impl Default for Seen {
    fn default() -> Self {
        Self { newest: None, bits: Box::new([0; WINDOW as usize / 64]) }
    }
}

impl Seen {
    /// Whether it arrives for the first time. Numbers start again from zero after the last.
    pub fn is_new(&mut self, number: u32) -> bool {
        let newest = *self.newest.get_or_insert(number.wrapping_sub(1));
        let ahead = number.wrapping_sub(newest);
        if ahead == 0 || ahead > u32::MAX / 2 {
            return newest.wrapping_sub(number) < WINDOW && !self.replace(number, true);
        }
        for i in 1..ahead.min(WINDOW) {
            self.replace(number.wrapping_sub(i), false);
        }
        self.newest = Some(number);
        self.replace(number, true);
        true
    }

    #[cfg(test)]
    pub fn newest(&self) -> Option<u32> {
        self.newest
    }

    fn replace(&mut self, number: u32, value: bool) -> bool {
        let i = number % WINDOW;
        let (word, bit) = (&mut self.bits[i as usize / 64], 1 << (i % 64));
        let old = *word & bit != 0;
        *word = if value { *word | bit } else { *word & !bit };
        old
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_number_is_new_once() {
        for start in [0, 5, u32::MAX - 100] {
            let mut seen = Seen::default();
            let n = |i: u32| start.wrapping_add(i);
            assert!(seen.is_new(n(3)) && !seen.is_new(n(3)));
            assert!(seen.is_new(n(1)) && !seen.is_new(n(1)));
            assert!(seen.is_new(n(200)) && !seen.is_new(n(3)) && seen.is_new(n(2)));
            // Too old to be sure, and what was there before is forgotten.
            assert!(seen.is_new(n(WINDOW + 2)));
            assert!(!seen.is_new(n(2)) && !seen.is_new(n(3)) && seen.is_new(n(4)));
            assert!(seen.is_new(n(3 * WINDOW)) && !seen.is_new(n(WINDOW + 2)));
            assert!(seen.is_new(n(3 * WINDOW - 1)) && seen.is_new(n(2 * WINDOW + 200)));
        }
    }
}

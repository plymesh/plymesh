//! Replay protection for packets that are numbered separately on each path.

use std::collections::HashMap;

use crate::Error;

const WORDS: u64 = 128;
/// How far behind the newest packet of its path a packet may arrive. One word
/// less than the bitmap, because words are cleared as a whole.
pub(crate) const WINDOW: u64 = (WORDS - 1) * 64;
/// Paths tracked at a time. The least recently used one is forgotten first.
pub(crate) const MAX_PATHS: usize = 64;

struct Window {
    bits: Box<[u64; WORDS as usize]>,
    newest: Option<u64>,
    last_used: u64,
}

impl Window {
    fn new() -> Self {
        Self { bits: Box::new([0; WORDS as usize]), newest: None, last_used: 0 }
    }

    fn is_fresh(&self, number: u64) -> bool {
        match self.newest {
            Some(newest) if number <= newest => {
                newest - number < WINDOW && self.bits[slot(number)] & bit(number) == 0
            }
            _ => true,
        }
    }

    fn insert(&mut self, number: u64) {
        let newest = self.newest.unwrap_or(0);
        if number > newest {
            let (from, to) = (newest / 64, number / 64);
            for word in (from + 1..=to).take(WORDS as usize) {
                self.bits[(word % WORDS) as usize] = 0;
            }
        }
        self.newest = Some(newest.max(number));
        self.bits[slot(number)] |= bit(number);
    }
}

fn slot(number: u64) -> usize {
    (number / 64 % WORDS) as usize
}

fn bit(number: u64) -> u64 {
    1 << (number % 64)
}

/// Peers number paths consecutively and never reuse a number, so a path that is
/// neither tracked nor newer than all others must have been forgotten.
#[derive(Default)]
pub(crate) struct Filter {
    paths: HashMap<u32, Window>,
    /// One more than the newest path.
    next_path: u64,
    clock: u64,
}

impl Filter {
    /// Cheap check before decrypting. Changes nothing, since the header is not yet
    /// known to be authentic.
    pub fn check(&self, path: u32, number: u64) -> Result<(), Error> {
        let fresh = match self.paths.get(&path) {
            Some(w) => w.is_fresh(number),
            None => u64::from(path) >= self.next_path,
        };
        if fresh { Ok(()) } else { Err(Error::Replayed) }
    }

    /// Records a packet that passed [`check`](Self::check) and was authenticated.
    pub fn insert(&mut self, path: u32, number: u64) {
        // Also track the paths skipped here, since their first packets may be on the
        // way, but no more than could be remembered anyway.
        self.next_path = self.next_path.max((u64::from(path) + 1).saturating_sub(MAX_PATHS as u64));
        while self.next_path <= path.into() {
            self.paths.insert(self.next_path as u32, Window::new());
            self.next_path += 1;
        }
        self.clock += 1;
        if let Some(w) = self.paths.get_mut(&path) {
            w.insert(number);
            w.last_used = self.clock;
        }
        while self.paths.len() > MAX_PATHS {
            let oldest = self.paths.iter().min_by_key(|(id, w)| (w.last_used, **id));
            let Some(id) = oldest.map(|(id, _)| *id) else { break };
            self.paths.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// Compares the bitmap with a plain set over pseudorandom reordering.
    #[test]
    fn matches_reference_model() {
        let mut f = Filter::default();
        let (mut seen, mut newest, mut x) = (HashSet::new(), 0u64, 1u64);
        for _ in 0..200_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let n = match x % 100 {
                0 => newest + x / 100 % (3 * WINDOW),
                1..50 => newest + 1,
                _ => newest.saturating_sub(x / 100 % (WINDOW + 200)),
            };
            let expected = !seen.contains(&n) && (n > newest || newest - n < WINDOW);
            assert_eq!(f.check(0, n).is_ok(), expected, "{n}, newest {newest}");
            if expected {
                f.insert(0, n);
                seen.insert(n);
                newest = newest.max(n);
            }
        }
    }

    #[test]
    fn forgotten_paths_stay_unusable() {
        let mut f = Filter::default();
        for path in 0..200 {
            f.check(path, 0).unwrap();
            f.insert(path, 0);
            assert!(f.paths.len() <= MAX_PATHS);
        }
        for path in 0..200 {
            assert_eq!(f.check(path, 0), Err(Error::Replayed));
        }
        assert_eq!(f.check(0, 1), Err(Error::Replayed));
        assert!(f.check(199, 1).is_ok());
    }

    #[test]
    fn new_paths_may_arrive_out_of_order() {
        let mut f = Filter::default();
        f.insert(5, 0);
        assert!(f.check(3, 0).is_ok());
    }

    /// Many paths may have come and gone while no packet got through.
    #[test]
    fn path_numbers_may_jump() {
        let mut f = Filter::default();
        f.insert(0, 0);
        for path in [1000, u32::MAX] {
            f.check(path, 0).unwrap();
            f.insert(path, 0);
            assert!(f.paths.len() <= MAX_PATHS);
            assert_eq!(f.check(path, 0), Err(Error::Replayed));
            assert!(f.check(path - 10, 0).is_ok());
            assert_eq!(f.check(path - 500, 0), Err(Error::Replayed));
        }
        assert!(f.check(0, 1).is_ok(), "recently used");
    }
}

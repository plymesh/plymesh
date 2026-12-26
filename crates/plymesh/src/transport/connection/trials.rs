//! Whether a path that helps is worth it.
//!
//! Several paths often lead through the same bottleneck, for example the line of a home. Then
//! another path adds nothing, but the connection takes more from others that need the same
//! line, as if it were several connections. Whether this is the case can be found out: if a
//! path pauses, and the others become faster at once, they have the same bottleneck.

use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::session::PathId;

use super::super::path::Path;
use super::Connection;
use super::traffic::Carriers;

/// How long to measure, in round trips. A path that gets more room needs some to use it.
const LENGTH: u32 = 6;
/// Trials take at least this long, so that a few packets make no difference.
const MIN_LENGTH: Duration = Duration::from_millis(100);
/// Shorter transfers are not worth the effort.
const START: Duration = Duration::from_secs(10);
/// Time between trials of the same path, so that others are as fast as usual again.
const REST: Duration = Duration::from_secs(2);
/// When to check again whether the result is still true.
const VALID: Duration = Duration::from_secs(60);
/// At least this many times as long as the path had to pause.
const EFFORT: u32 = 40;
/// Comparisons that are enough if the result is clear, and otherwise. The last result counts
/// as one.
const PAIRS: std::ops::RangeInclusive<u32> = 2..=5;
/// The share of what a path had that others gain without it. Below, it has a bottleneck of its
/// own, and above it does not. If it stays in between, the middle decides.
const CLEAR: std::ops::RangeInclusive<f64> = 0.1..=0.5;
/// Trials say nothing about paths that are much slower than this compared to the others.
/// They do not take much from anybody either.
const NOTABLE: f64 = 0.1;

/// What is known about one path.
#[derive(Debug, Clone, Default)]
pub struct Merit {
    /// Without this path the others were as fast as all together.
    pub useless: bool,
    /// When the next trial may start.
    next: Option<Time>,
    /// What the others and this path had together, in bytes per second.
    before: Option<(f64, f64)>,
    pairs: u32,
    /// Sum of what others gained without this path, and of what it had. Older ones count
    /// less.
    gained: f64,
    had: f64,
}

impl Merit {
    /// The path has paused for `time`.
    fn add(&mut self, gained: f64, had: f64, time: Duration, now: Time) {
        self.pairs += 1;
        self.gained += gained;
        self.had += had;
        let share = self.gained / self.had.max(1.0);
        let is_clear = !CLEAR.contains(&share);
        if self.pairs < *PAIRS.start() || !is_clear && self.pairs < *PAIRS.end() {
            self.next = Some(now + REST);
            return;
        }
        self.useless = share > (CLEAR.start() + CLEAR.end()) / 2.0;
        self.next = Some(now + VALID.max(EFFORT * time));
        self.pairs = 1;
        self.gained /= 2.0;
        self.had /= 2.0;
    }
}

/// All paths test how much they can get, with or without one of them.
#[derive(Debug)]
pub struct Trial {
    /// The last class that has something to send. It gets what others leave.
    class: usize,
    path: PathId,
    is_paused: bool,
    /// Measured from then on. What was sent before has arrived.
    from: Time,
    until: Time,
    /// Bytes that had arrived at `from`, on other paths and on this one.
    counted: Option<(u64, u64)>,
}

impl Connection {
    /// Whether the path must not take a part of the data.
    pub(super) fn is_paused(&self, p: &Path) -> bool {
        p.merit.useless || self.trial.as_ref().is_some_and(|t| t.is_paused && t.path == p.id)
    }

    /// Something has changed, so nothing is known any more.
    pub(super) fn forget_trials(&mut self) {
        self.trial = None;
        self.paths.iter_mut().for_each(|p| p.merit = Merit::default());
    }

    /// Trials only say something as long as there is more to send than all paths can take.
    pub(super) fn cancel_trial(&mut self, now: Time) {
        if let Some(t) = self.trial.take()
            && let Some(p) = self.paths.iter_mut().find(|p| p.id == t.path)
        {
            (p.merit.before, p.merit.next) = (None, Some(now + REST));
        }
    }

    /// Bytes that have arrived on other paths and on this one.
    fn arrived(&self, path: PathId) -> (u64, u64) {
        let sum = |own: bool| {
            self.paths.iter().filter(|p| (p.id == path) == own).map(|p| p.acked_bytes).sum()
        };
        (sum(false), sum(true))
    }

    /// Continues the trial, or starts one if it is time.
    pub(super) fn on_trials(&mut self, class: usize, carriers: &Carriers, now: Time) {
        if self.paths.len() < 2 {
            return;
        }
        for p in &mut self.paths {
            if p.merit.useless && p.merit.next.is_none_or(|at| now >= at) {
                p.merit.useless = false;
            }
        }
        let Some(t) = &self.trial else { return self.start_trial(class, carriers, now) };
        if t.class != class {
            return self.cancel_trial(now);
        }
        let (path, from, until, counted, is_paused) =
            (t.path, t.from, t.until, t.counted, t.is_paused);
        if now < from {
            return;
        }
        let Some(before) = counted else {
            let arrived = self.arrived(path);
            self.trial.as_mut().expect("known from above").counted = Some(arrived);
            return;
        };
        if now < until {
            return;
        }
        let after = self.arrived(path);
        self.trial = None;
        let Some(p) = self.paths.iter_mut().find(|p| p.id == path) else { return };
        let time = now.saturating_sub(from).as_secs_f64();
        let rate = |before: u64, after: u64| after.saturating_sub(before) as f64 / time;
        let (others, own) = (rate(before.0, after.0), rate(before.1, after.1));
        if !is_paused {
            p.merit.before = Some((others, own));
            return self.start_trial(class, carriers, now);
        }
        let Some((with, own)) = p.merit.before.take() else { return };
        p.merit.add(others - with, own, now.saturating_sub(from), now);
    }

    fn start_trial(&mut self, class: usize, carriers: &Carriers, now: Time) {
        let waits = |p: &Path| {
            let m = &p.merit;
            m.useless || m.before.is_none() && m.next.is_some_and(|at| now < at)
        };
        let mut helping = carriers.paths.iter().skip(1).map(|(i, _)| &self.paths[*i]);
        if carriers.twice || helping.all(waits) || self.is_idle(class) {
            return;
        }
        // Usually nothing is due, and this happens for each packet.
        let paths = &self.paths;
        let active = carriers.paths.iter().map(|(i, _)| *i).filter(|i| !paths[*i].merit.useless);
        let is_ready = |p: &Path| !p.is_probing() && p.knows_speed();
        if active.clone().count() < 2 || !active.clone().all(|i| is_ready(&paths[i])) {
            return;
        }
        let first = carriers.paths.first().map(|(i, _)| *i);
        let all: f64 = active.map(|i| paths[i].bandwidth()).sum();
        let mut due = None;
        for i in carriers.paths.iter().map(|(i, _)| *i).filter(|i| Some(*i) != first) {
            let p = &mut self.paths[i];
            if p.merit.useless {
                continue;
            }
            let next = *p.merit.next.get_or_insert(now + START);
            let is_second = p.merit.before.is_some();
            if is_second || now >= next && p.bandwidth() > NOTABLE * all {
                let this = (!is_second, next, i);
                due = Some(due.map_or(this, |d: (bool, Time, usize)| d.min(this)));
            }
        }
        let Some((is_first, _, i)) = due else { return };
        let takes_part = |i: &usize| !self.paths[*i].merit.useless;
        let active: Vec<_> = carriers.paths.iter().map(|(i, _)| *i).filter(takes_part).collect();
        let trip = active.iter().map(|i| self.paths[*i].rtt.get()).max().unwrap_or_default();
        for other in active.into_iter().filter(|other| *other != i) {
            self.paths[other].probe_speed();
        }
        if !is_first {
            self.paths[i].on_nothing_to_send();
        }
        let from = now + trip;
        let until = from + (LENGTH * trip).max(MIN_LENGTH);
        let path = self.paths[i].id;
        self.trial = Some(Trial { class, path, is_paused: !is_first, from, until, counted: None });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Time = Duration::from_secs(100);
    const TIME: Duration = Duration::from_secs(1);

    /// Compares until there is a result. Returns how often, too.
    fn compare(m: &mut Merit, gained: &[f64]) -> (bool, usize) {
        let mut count = 0;
        for g in gained {
            m.add(*g, 1e6, TIME, NOW);
            count += 1;
            if m.next != Some(NOW + REST) {
                break;
            }
        }
        (m.useless, count)
    }

    #[test]
    fn unclear_results_need_more_comparisons() {
        let new = |gained: &[f64]| compare(&mut Merit::default(), gained);
        assert_eq!(new(&[9e5, 9e5, 9e5]), (true, 2));
        assert_eq!(new(&[0.0, 0.0, 0.0]), (false, 2));
        assert_eq!(new(&[-5e6, 2e5, 0.0]), (false, 2));
        assert_eq!(new(&[9e5, 0.0, 8e5]), (true, 3));
        assert_eq!(new(&[4e5; 8]), (true, 5));
        assert_eq!(new(&[2e5; 8]), (false, 5));
    }

    #[test]
    fn one_comparison_does_not_change_a_result() {
        let mut m = Merit::default();
        assert_eq!(compare(&mut m, &[0.0; 5]), (false, 2));
        assert_eq!(m.next, Some(NOW + VALID));
        // Confirms it.
        assert_eq!(compare(&mut m, &[0.0; 5]), (false, 1));
        assert_eq!(compare(&mut m, &[1e6]), (false, 1));
        assert_eq!(m.next, Some(NOW + REST));
        assert_eq!(compare(&mut m, &[1e6; 5]), (true, 1));
    }

    #[test]
    fn long_pauses_are_rare() {
        let mut m = Merit::default();
        (0..2).for_each(|_| m.add(0.0, 1e6, 3 * TIME, NOW));
        assert_eq!(m.next, Some(NOW + 120 * TIME));
    }
}

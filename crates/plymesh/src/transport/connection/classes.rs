//! Classes of traffic: small amounts come first and are sent twice, large ones are not.
//!
//! What a stream is used for is not known, only how much is sent on it. The datagrams of each
//! flow are treated like a stream.

use std::time::Duration;

use plymesh_proto::Time;

use super::Connection;
use crate::policy::Rules;
use crate::transport::path::Path;

/// More than this waiting for being sent is a large amount, however slow the path is.
const WAITING: u64 = 64 * 1024;
/// So is this many bytes per second, 2 Mbit/s, during [`PERIOD`].
pub(super) const HIGH: f64 = 250_000.0;
/// Less than this for some time, 1.4 Mbit/s, is a small amount again.
const LOW: f64 = 175_000.0;
const DELAY: Duration = Duration::from_millis(2500);
/// Time over which rates are measured.
pub(super) const PERIOD: Duration = Duration::from_millis(100);

/// How much the application sends on one stream, or as datagrams.
#[derive(Debug, Default)]
pub(super) struct Load {
    /// Index of the class.
    pub class: usize,
    /// The class the application has chosen.
    name: Option<Box<str>>,
    is_bulk: bool,
    /// New data sent in this period, and per second in the last one.
    bytes: u64,
    pub rate: f64,
    /// Since when the rate is low.
    low: Option<Time>,
    /// For how long nothing was sent.
    quiet: Duration,
}

impl Load {
    /// The name is what the application has chosen, if it has.
    pub fn new(rules: &Rules, name: Option<Box<str>>) -> Self {
        Self { class: rules.class_of(name.as_deref(), false), name, ..Self::default() }
    }

    pub fn is_bulk(&self) -> bool {
        self.is_bulk
    }

    /// Whether nothing was sent for some time.
    pub fn is_over(&self) -> bool {
        !self.is_bulk && self.quiet >= DELAY
    }

    /// Returns whether the class changes.
    pub fn choose(&mut self, rules: &Rules) -> bool {
        let new = rules.class_of(self.name.as_deref(), self.is_bulk);
        std::mem::replace(&mut self.class, new) != new
    }

    /// This much is written but was never sent. Returns whether this makes it a large amount.
    pub fn on_waiting(&mut self, bytes: u64) -> bool {
        bytes >= WAITING && !std::mem::replace(&mut self.is_bulk, true)
    }

    /// New data was sent. Returns the same.
    pub fn count(&mut self, bytes: u64) -> bool {
        self.bytes += bytes;
        let is_large = self.bytes as f64 >= HIGH * PERIOD.as_secs_f64();
        is_large && !std::mem::replace(&mut self.is_bulk, true)
    }

    /// A period of this length is over.
    pub fn on_period(&mut self, waiting: u64, time: Duration, now: Time) {
        self.quiet = if self.bytes == 0 { self.quiet + time } else { Duration::ZERO };
        self.rate = std::mem::take(&mut self.bytes) as f64 / time.as_secs_f64();
        if !self.is_bulk {
            return;
        }
        if self.rate >= LOW || waiting >= WAITING {
            self.low = None;
        } else {
            // There may have been nothing at all for long.
            let since = *self.low.get_or_insert(now - time + PERIOD);
            if now >= since + DELAY {
                (self.is_bulk, self.low) = (false, None);
            }
        }
    }
}

impl Connection {
    /// Chooses the class of a stream, or of all datagrams, instead of finding out what it is.
    pub fn set_class(&mut self, id: Option<u64>, name: &str) {
        if let Some(id) = id {
            if let Some(s) = self.streams.get_mut(&id) {
                s.load.name = Some(name.into());
                self.classify(id);
            }
            return;
        }
        self.datagram_class = Some(name.into());
        for q in self.datagrams.values_mut() {
            q.load.name = Some(name.into());
        }
        let flows: Vec<_> = self.datagrams.keys().copied().collect();
        flows.into_iter().for_each(|id| self.classify_datagrams(id));
    }

    /// Moves a stream to another class if necessary.
    pub(super) fn classify(&mut self, id: u64) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        let old = s.load.class;
        if s.load.choose(&self.selection.rules) {
            if s.queued {
                self.flows[old].ready.retain(|r| *r != id);
                self.flows[s.load.class].ready.push_back(id);
            }
            self.paths.iter_mut().for_each(Path::on_classes_changed);
        }
    }

    /// The policy is another one.
    pub(super) fn classify_all(&mut self) {
        let rules = &self.selection.rules;
        for q in self.datagrams.values_mut() {
            q.load.choose(rules);
        }
        for s in self.streams.values_mut() {
            s.load.choose(rules);
        }
        self.paths.iter_mut().for_each(Path::on_classes_changed);
    }

    /// Measures how much is sent, and finds out which streams have become large or small.
    pub(super) fn measure_loads(&mut self, time: Duration, now: Time) {
        self.measure_datagrams(time, now);
        let mut changed = Vec::new();
        for (id, s) in &mut self.streams {
            let was_bulk = s.load.is_bulk;
            s.load.on_period(s.send.buffer.unsent(u64::MAX), time, now);
            if s.load.is_bulk != was_bulk {
                changed.push(*id);
            }
        }
        changed.into_iter().for_each(|id| self.classify(id));
    }

    /// Whether the class has something to send, unless the peer does not allow it.
    pub(super) fn has_work(&self, class: usize) -> bool {
        !self.flows[class].ready.is_empty() || self.has_datagrams(class)
    }

    /// Whether the class has nothing that can be sent for the first time or once more.
    pub(super) fn is_idle(&self, class: usize) -> bool {
        self.controls.is_empty() && !self.has_datagrams(class) && self.waiting(class, 0) == (0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Time = Duration::from_secs(100);

    /// Sends this many megabits per second for some time.
    fn run(load: &mut Load, mbit: f64, waiting: u64, time: Duration, now: &mut Time) {
        for _ in 0..time.as_millis() / PERIOD.as_millis() {
            *now += PERIOD;
            load.count((mbit * 1e6 / 8.0 * PERIOD.as_secs_f64()) as u64);
            load.on_waiting(waiting);
            load.on_period(waiting, PERIOD, *now);
        }
    }

    #[test]
    fn large_amounts_are_recognized() {
        let after = |mbit, waiting| {
            let (mut load, mut now) = (Load::default(), NOW);
            run(&mut load, mbit, waiting, PERIOD, &mut now);
            load.is_bulk
        };
        assert!(!after(1.9, 0) && after(2.0, 0));
        // On a slow path.
        assert!(!after(0.5, WAITING - 1) && after(0.5, WAITING));
    }

    #[test]
    fn small_amounts_are_recognized_after_some_time() {
        let (mut load, mut now) = (Load::default(), NOW);
        let second = Duration::from_secs(1);
        run(&mut load, 5.0, 0, second, &mut now);
        // Not low enough, or not for long enough.
        run(&mut load, 1.5, 0, 10 * second, &mut now);
        run(&mut load, 0.0, WAITING, 10 * second, &mut now);
        run(&mut load, 1.0, 0, 2 * second, &mut now);
        run(&mut load, 1.5, 0, second, &mut now);
        run(&mut load, 1.0, 0, 2 * second, &mut now);
        assert!(load.is_bulk);
        run(&mut load, 1.0, 0, second, &mut now);
        assert!(!load.is_bulk);
        // Nothing happens for longer.
        run(&mut load, 5.0, 0, second, &mut now);
        load.on_period(0, 3 * second, now + 3 * second);
        assert!(!load.is_bulk);
    }
}

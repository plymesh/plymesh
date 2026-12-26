//! Datagrams, which may get lost.
//!
//! The application can tell which ones belong together. Each of these flows has a queue and is
//! large or small on its own. The peer does not learn about flows. All datagrams of a class
//! take the same path, so that they usually arrive in order.

use std::collections::VecDeque;
use std::task::Waker;
use std::time::Duration;

use plymesh_proto::Time;

use super::super::frame::{Frame, number_len};
use super::super::path::Content;
use super::classes::Load;
use super::{Connection, ConnectionError, MAX_DATAGRAM, ReadError};

/// Datagrams without a flow that wait for being sent. The oldest are dropped.
const MAX_WAITING: usize = 1024;
/// Those of all flows together. The oldest of the longest queue are dropped.
const MAX_IN_FLOWS: usize = 4096;
/// Those that wait for being read. The oldest are dropped.
const MAX_UNREAD: usize = 4096;
/// Beyond that, new flows share a queue.
const MAX_FLOWS: usize = 1024;

/// Waiting for less than this is no reason to drop anything.
const TARGET: Duration = Duration::from_millis(5);
/// More than that may last this long. A sender learns from a loss within about this time.
const INTERVAL: Duration = Duration::from_millis(100);

/// `None` is for datagrams of which nothing is known.
pub(super) type FlowId = Option<u64>;

/// The datagrams of a flow that wait for being sent.
#[derive(Debug, Default)]
pub(super) struct Queue {
    /// Each with the time when it was added.
    waiting: VecDeque<(Time, Vec<u8>)>,
    bytes: usize,
    pub load: Load,
    delay: Delay,
}

/// One that may be sent a second time.
#[derive(Debug)]
pub(super) struct Sent {
    pub number: u32,
    pub data: Vec<u8>,
    /// Data rate of its flow.
    pub rate: f64,
}

/// Drops a datagram now and then while a queue does not get short, more and more often until
/// the sender slows down. This is CoDel, see RFC 8289.
#[derive(Debug, Default)]
struct Delay {
    /// When the queue has been too long for an interval.
    late_at: Option<Time>,
    is_dropping: bool,
    /// When to drop the next one.
    next: Time,
    /// How many were dropped since the queue became too long, and at the start of that.
    count: u32,
    first: u32,
}

impl Delay {
    /// Whether to drop the first one, which waited for this long.
    fn is_over(&mut self, waited: Duration, is_short: bool, now: Time) -> bool {
        let is_late = if waited < TARGET || is_short {
            self.late_at = None;
            false
        } else {
            now >= *self.late_at.get_or_insert(now + INTERVAL)
        };
        if !is_late {
            self.is_dropping = false;
            return false;
        }
        if !self.is_dropping {
            // Goes on where it ended if that was not long ago.
            let is_recent = now < self.next + 16 * INTERVAL;
            let count = self.count - self.first;
            self.count = if count > 1 && is_recent { count } else { 1 };
            (self.is_dropping, self.first) = (true, self.count);
            self.next = now + self.pause();
            return true;
        }
        let is_due = now >= self.next;
        if is_due {
            self.count = self.count.saturating_add(1);
            self.next += self.pause();
        }
        is_due
    }

    fn pause(&self) -> Duration {
        INTERVAL.div_f64(f64::from(self.count).sqrt())
    }
}

impl Queue {
    pub fn new(load: Load) -> Self {
        Self { load, ..Self::default() }
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    pub fn bytes(&self) -> u64 {
        self.bytes as u64
    }

    fn push(&mut self, data: Vec<u8>, now: Time) {
        self.bytes += data.len();
        self.waiting.push_back((now, data));
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let (_, data) = self.waiting.pop_front()?;
        self.bytes -= data.len();
        Some(data)
    }

    /// Drops what has been waiting for too long. The last one always stays.
    fn shorten(&mut self, now: Time) {
        while let Some((since, _)) = self.waiting.front()
            && let (waited, is_short) = (now.saturating_sub(*since), self.bytes <= MAX_DATAGRAM)
            && self.waiting.len() > 1
            && self.delay.is_over(waited, is_short, now)
        {
            self.pop();
        }
    }
}

impl Connection {
    /// Queues a datagram. If too many are waiting, the oldest is dropped. Returns `false` if
    /// it is too large.
    pub fn send_datagram(&mut self, data: &[u8]) -> Result<bool, ConnectionError> {
        self.error.map_or(Ok(()), Err)?;
        if data.len() > MAX_DATAGRAM {
            return Ok(false);
        }
        // How long it waits does not matter.
        self.push_datagram(None, data.to_vec(), Time::ZERO);
        Ok(true)
    }

    /// Queues datagrams, each with the number of its flow. If they have to wait for too long,
    /// some are dropped. Returns `false` if some are too large, which are left out.
    pub fn send_datagrams(
        &mut self,
        datagrams: impl IntoIterator<Item = (u64, Vec<u8>)>,
        now: Time,
    ) -> Result<bool, ConnectionError> {
        self.error.map_or(Ok(()), Err)?;
        let mut all_fit = true;
        for (flow, data) in datagrams {
            match data.len() <= MAX_DATAGRAM {
                true => self.push_datagram(Some(flow), data, now),
                false => all_fit = false,
            }
        }
        Ok(all_fit)
    }

    fn push_datagram(&mut self, mut id: FlowId, data: Vec<u8>, now: Time) {
        if id.is_some() && !self.datagrams.contains_key(&id) && self.datagrams.len() >= MAX_FLOWS {
            id = Some(u64::MAX);
        }
        let rules = &self.selection.rules;
        let name = &self.datagram_class;
        let q =
            self.datagrams.entry(id).or_insert_with(|| Queue::new(Load::new(rules, name.clone())));
        if q.is_empty() {
            self.flows[q.load.class].datagrams.push_back(id);
        }
        q.push(data, now);
        if id.is_none() {
            if q.waiting.len() > MAX_WAITING {
                q.pop();
            }
            return;
        }
        if q.load.on_waiting(q.bytes()) {
            self.classify_datagrams(id);
        }
        self.waiting_in_flows += 1;
        if self.waiting_in_flows > MAX_IN_FLOWS {
            let flows = self.datagrams.iter_mut().filter(|(id, _)| id.is_some());
            if let Some((_, longest)) = flows.max_by_key(|(_, q)| q.waiting.len()) {
                // It has several, because there are fewer flows than this.
                longest.pop();
                self.waiting_in_flows -= 1;
            }
        }
    }

    /// Moves a flow to another class if necessary.
    pub(super) fn classify_datagrams(&mut self, id: FlowId) {
        let Some(q) = self.datagrams.get_mut(&id) else { return };
        let old = q.load.class;
        if q.load.choose(&self.selection.rules) && !q.is_empty() {
            self.flows[old].datagrams.retain(|r| *r != id);
            self.flows[q.load.class].datagrams.push_back(id);
        }
    }

    /// Measures how much is sent in each flow. `time` has passed since the last call.
    pub(super) fn measure_datagrams(&mut self, time: Duration, now: Time) {
        let mut changed = Vec::new();
        self.datagrams.retain(|id, q| {
            let was_bulk = q.load.is_bulk();
            q.load.on_period(q.bytes(), time, now);
            if q.load.is_bulk() != was_bulk {
                changed.push(*id);
            }
            !q.is_empty() || !q.load.is_over()
        });
        changed.into_iter().for_each(|id| self.classify_datagrams(id));
    }

    /// Whether the class has datagrams to send.
    pub(super) fn has_datagrams(&self, class: usize) -> bool {
        !self.flows[class].datagrams.is_empty()
    }

    /// The size of the next datagram of a class, and the data rate of its flow.
    pub(super) fn next_datagram(&self, class: usize) -> Option<(usize, f64)> {
        let q = self.datagrams.get(self.flows[class].datagrams.front()?)?;
        q.waiting.front().map(|(_, d)| (d.len(), q.load.rate))
    }

    /// The flows take turns.
    pub(super) fn put_datagrams(
        &mut self,
        class: usize,
        out: &mut Vec<u8>,
        content: &mut Vec<Content>,
        now: Time,
    ) {
        let twice = self.sends_twice(class);
        let end = self.end_of_packet();
        while let Some(id) = self.flows[class].datagrams.front().copied()
            && let Some(q) = self.datagrams.get_mut(&id)
        {
            if id.is_some() {
                let before = q.waiting.len();
                q.shorten(now);
                self.waiting_in_flows -= before - q.waiting.len();
            }
            let fits = |d: &Vec<u8>| out.len() + 5 + number_len(d.len() as u64) + d.len() <= end;
            if !q.waiting.front().is_some_and(|(_, d)| fits(d)) {
                break;
            }
            let Some(data) = q.pop() else { break };
            let flow = &mut self.flows[class];
            flow.datagrams.pop_front();
            if !q.is_empty() {
                flow.datagrams.push_back(id);
            }
            if id.is_some() {
                self.waiting_in_flows -= 1;
            }
            flow.bytes += data.len() as u64;
            let is_large = q.load.count(data.len() as u64);
            match &mut self.next_number {
                Some(number) => {
                    Frame::Numbered { number: *number, data: &data }.encode(out);
                    if twice {
                        self.copied.push(Sent { number: *number, data, rate: q.load.rate });
                    }
                    *number = number.wrapping_add(1);
                }
                None => Frame::Datagram(&data).encode(out),
            }
            content.push(Content::Datagram);
            if is_large {
                self.classify_datagrams(id);
            }
        }
    }

    /// The oldest datagram that arrived.
    pub fn recv_datagram(&mut self, waker: &Waker) -> Result<Vec<u8>, ReadError> {
        match self.datagrams_in.pop_front() {
            Some(d) => Ok(d),
            None => Err(self.wait_for_datagrams(waker)),
        }
    }

    /// All datagrams that arrived. There is at least one.
    pub fn recv_datagrams(&mut self, waker: &Waker) -> Result<VecDeque<Vec<u8>>, ReadError> {
        match self.datagrams_in.is_empty() {
            false => Ok(std::mem::take(&mut self.datagrams_in)),
            true => Err(self.wait_for_datagrams(waker)),
        }
    }

    fn wait_for_datagrams(&mut self, waker: &Waker) -> ReadError {
        if let Some(e) = self.error {
            return ReadError::Connection(e);
        }
        self.reading_datagrams.add(waker);
        ReadError::Blocked
    }

    pub(super) fn on_datagram(&mut self, data: &[u8], now: Time) {
        self.last_data = now;
        if self.datagrams_in.len() == MAX_UNREAD {
            self.datagrams_in.pop_front();
        }
        self.datagrams_in.push_back(data.to_vec());
        self.reading_datagrams.wake();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    /// Takes one per millisecond, each of which has waited for this long. Returns when some
    /// were dropped.
    fn run(delay: &mut Delay, waited: Duration, from: u32, count: u32) -> Vec<u32> {
        (from..from + count).filter(|i| delay.is_over(waited, false, *i * MS)).collect()
    }

    #[test]
    fn long_queues_lose_more_and_more() {
        let mut d = Delay::default();
        assert_eq!(run(&mut d, 4 * MS, 0, 1000), []);
        // Not at once, because it may be only a burst.
        assert_eq!(run(&mut d, 6 * MS, 1000, 500), [1100, 1200, 1271, 1329, 1379, 1424, 1464]);
        // It gets short, and long again soon.
        assert_eq!(run(&mut d, MS, 1500, 10), []);
        assert_eq!(run(&mut d, 6 * MS, 1510, 200), [1610, 1651, 1689]);
        // The last one is never dropped.
        assert!(!d.is_over(1000 * MS, true, 1800 * MS));
    }
}

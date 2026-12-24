//! Buffers of the two directions of a stream.

use std::collections::VecDeque;
use std::ops::Range;

use super::frame::Violation;
use super::ranges::RangeSet;

/// Gaps in received data. Honest peers cause at most one for every other packet that
/// fits the window.
const MAX_GAPS: usize = 8192;

fn copy_out(data: &VecDeque<u8>, at: usize, out: &mut [u8]) {
    let (a, b) = data.as_slices();
    let from_a = a.get(at..).unwrap_or_default();
    let n = from_a.len().min(out.len());
    out[..n].copy_from_slice(&from_a[..n]);
    let rest = &mut out[n..];
    if !rest.is_empty() {
        let at = (at + n) - a.len();
        rest.copy_from_slice(&b[at..at + rest.len()]);
    }
}

fn copy_in(data: &mut VecDeque<u8>, at: usize, input: &[u8]) {
    let (a, b) = data.as_mut_slices();
    let split = a.len();
    let n = split.saturating_sub(at).min(input.len());
    if n > 0 {
        a[at..at + n].copy_from_slice(&input[..n]);
    }
    let rest = &input[n..];
    if !rest.is_empty() {
        let at = at + n - split;
        b[at..at + rest.len()].copy_from_slice(rest);
    }
}

/// Data until the peer has acknowledged it.
#[derive(Debug, Default)]
pub struct SendBuffer {
    data: VecDeque<u8>,
    /// Offset of the first byte in `data`.
    start: u64,
    /// Acknowledged beyond `start`.
    acked: RangeSet,
    /// Everything below was sent at least once.
    sent: u64,
    /// To be sent again.
    lost: RangeSet,
}

impl SendBuffer {
    /// Total bytes written.
    pub fn end(&self) -> u64 {
        self.start + self.data.len() as u64
    }

    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// Bytes held in memory.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn write(&mut self, data: &[u8]) {
        self.data.extend(data);
    }

    /// Where [`next`](Self::next) would start, if there is anything below `limit`.
    pub fn next_offset(&self, limit: u64) -> Option<u64> {
        self.lost.first().map(|r| r.start).or(self.next_new_offset(limit))
    }

    /// The same for data that was never sent.
    pub fn next_new_offset(&self, limit: u64) -> Option<u64> {
        (self.sent < self.end().min(limit)).then_some(self.sent)
    }

    /// Bytes to be sent again.
    pub fn lost(&self) -> u64 {
        self.lost.total()
    }

    /// Bytes to be sent for the first time, below offset `limit`.
    pub fn unsent(&self, limit: u64) -> u64 {
        self.end().min(limit).saturating_sub(self.sent)
    }

    /// What to send next: lost data first, then new data up to offset `limit`.
    pub fn next(&mut self, max_len: usize, limit: u64) -> Option<Range<u64>> {
        if max_len == 0 {
            return None;
        }
        let max_len = max_len as u64;
        if let Some(r) = self.lost.pop_first() {
            let end = r.end.min(r.start + max_len);
            self.lost.insert(end..r.end);
            return Some(r.start..end);
        }
        self.next_new(max_len as usize, limit)
    }

    /// The same for data that was never sent.
    pub fn next_new(&mut self, max_len: usize, limit: u64) -> Option<Range<u64>> {
        let max_len = max_len as u64;
        let end = self.end().min(limit).min(self.sent + max_len);
        (end > self.sent).then(|| {
            let r = self.sent..end;
            self.sent = end;
            r
        })
    }

    /// Appends data returned by [`next`](Self::next) to a packet.
    pub fn copy(&self, r: Range<u64>, out: &mut Vec<u8>) {
        let old = out.len();
        out.resize(old + (r.end - r.start) as usize, 0);
        copy_out(&self.data, (r.start - self.start) as usize, &mut out[old..]);
    }

    /// The part of a range that the peer may not have. It may have something in the middle.
    pub fn unacked(&self, r: Range<u64>) -> Range<u64> {
        let mut r = r.start.max(self.start)..r.end;
        for a in self.acked.iter().filter(|a| a.end > a.start) {
            if a.start <= r.start {
                r.start = r.start.max(a.end);
            } else if a.start < r.end && a.end >= r.end {
                r.end = a.start;
            }
        }
        r.start.min(r.end)..r.end
    }

    /// Returns how many bytes of memory this freed.
    pub fn ack(&mut self, r: Range<u64>) -> usize {
        let r = r.start.max(self.start)..r.end;
        self.lost.remove(r.clone());
        self.acked.insert(r);
        let Some(first) = self.acked.first().filter(|f| f.start <= self.start) else { return 0 };
        self.acked.pop_first();
        let freed = (first.end - self.start) as usize;
        self.data.drain(..freed);
        self.start = first.end;
        if self.data.capacity() > 4 * self.data.len() + 65_536 {
            self.data.shrink_to(2 * self.data.len());
        }
        freed
    }

    pub fn lose(&mut self, r: Range<u64>) {
        let r = r.start.max(self.start)..r.end;
        if r.is_empty() {
            return;
        }
        self.lost.insert(r.clone());
        let acked: Vec<_> = self.acked.iter().filter(|a| a.start < r.end).collect();
        acked.into_iter().for_each(|a| self.lost.remove(a));
    }

    /// Forgets everything. Returns how many bytes of memory this freed.
    pub fn clear(&mut self) -> usize {
        let freed = self.data.len();
        *self = Self { start: self.end(), sent: self.sent, ..Self::default() };
        freed
    }
}

/// Puts received data in order.
#[derive(Debug, Default)]
pub struct RecvBuffer {
    /// From `start` to `highest`, with undefined content where nothing arrived.
    data: VecDeque<u8>,
    /// Everything below was read by the application.
    start: u64,
    received: RangeSet,
    highest: u64,
    /// Total length, once known.
    size: Option<u64>,
}

impl RecvBuffer {
    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }

    pub fn size(&self) -> Option<u64> {
        self.size
    }

    /// Whether the application has read everything.
    pub fn is_complete(&self) -> bool {
        self.size == Some(self.start)
    }

    /// Stores data below offset `limit`.
    pub fn insert(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
        limit: u64,
    ) -> Result<(), Violation> {
        let end = offset + data.len() as u64;
        if end > limit {
            return Err(Violation("flow control exceeded"));
        }
        if fin {
            self.set_size(end)?;
        }
        if self.size.is_some_and(|size| end > size) {
            return Err(Violation("data after the end"));
        }
        self.highest = self.highest.max(end);
        if end <= self.start || data.is_empty() {
            return Ok(());
        }
        let skip = self.start.saturating_sub(offset);
        let (offset, data) = (offset + skip, &data[skip as usize..]);
        let at = (offset - self.start) as usize;
        if self.data.len() < at + data.len() {
            self.data.resize(at + data.len(), 0);
        }
        // Different data for the same place would only hurt the peer's own stream.
        copy_in(&mut self.data, at, data);
        self.received.insert(offset..end);
        if self.received.len() > MAX_GAPS {
            return Err(Violation("too many gaps"));
        }
        Ok(())
    }

    pub fn set_size(&mut self, size: u64) -> Result<(), Violation> {
        if size < self.highest || self.size.is_some_and(|old| old != size) {
            return Err(Violation("contradictory length"));
        }
        self.size = Some(size);
        Ok(())
    }

    /// The peer gave up the stream after `size` bytes. Returns how many bytes that frees
    /// for flow control.
    pub fn abandon(&mut self, size: u64) -> Result<u64, Violation> {
        self.set_size(size)?;
        self.highest = size;
        Ok(self.discard())
    }

    fn available(&self) -> usize {
        let first = self.received.first().filter(|r| r.start == self.start);
        first.map_or(0, |r| (r.end - r.start) as usize)
    }

    /// Copies out the next bytes in order.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let n = self.available().min(out.len());
        if n > 0 {
            copy_out(&self.data, 0, &mut out[..n]);
            self.data.drain(..n);
            self.received.remove(self.start..self.start + n as u64);
            self.start += n as u64;
            if self.data.capacity() > 4 * self.data.len() + 65_536 {
                self.data.shrink_to(2 * self.data.len());
            }
        }
        n
    }

    /// Throws away what has arrived. Returns how many bytes that frees for flow
    /// control.
    pub fn discard(&mut self) -> u64 {
        let freed = self.highest - self.start;
        self.start = self.highest;
        self.data = VecDeque::new();
        self.received = RangeSet::default();
        freed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn below(seed: &mut u64, n: u64) -> u64 {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (*seed >> 33) % n
    }

    #[test]
    fn only_what_the_peer_has_is_left_out() {
        let mut b = SendBuffer::default();
        b.write(&[0; 100]);
        assert_eq!(b.unacked(0..100), 0..100);
        b.ack(0..10);
        b.ack(20..30);
        b.ack(60..100);
        assert_eq!(b.unacked(0..100), 10..60);
        assert_eq!(b.unacked(20..50), 30..50);
        assert!(b.unacked(0..5).is_empty() && b.unacked(22..28).is_empty());
        assert!(b.unacked(20..30).is_empty() && b.unacked(70..80).is_empty());
    }

    /// Sends a stream in random pieces, some of which get lost or arrive twice.
    #[test]
    fn data_arrives_in_order() {
        for seed in 1..100 {
            let rng = &mut (seed * 7919);
            let input: Vec<u8> = (0..20_000).map(|_| below(rng, 256) as u8).collect();
            let (mut send, mut recv) = (SendBuffer::default(), RecvBuffer::default());
            let (mut output, mut on_way) = (Vec::new(), Vec::new());
            let mut written = 0;
            while output.len() < input.len() {
                let n = (below(rng, 3000) as usize).min(input.len() - written);
                send.write(&input[written..written + n]);
                written += n;
                while let Some(r) = send.next(1 + below(rng, 1200) as usize, recv.start() + 5000) {
                    let mut data = Vec::new();
                    send.copy(r.clone(), &mut data);
                    on_way.push((r, data));
                }
                for _ in 0..on_way.len() {
                    let i = below(rng, on_way.len() as u64) as usize;
                    let (r, data) = on_way[i].clone();
                    match below(rng, 4) {
                        0 => {
                            on_way.swap_remove(i);
                            send.lose(r);
                        }
                        1 => recv.insert(r.start, &data, false, u64::MAX).unwrap(),
                        _ => {
                            on_way.swap_remove(i);
                            recv.insert(r.start, &data, false, u64::MAX).unwrap();
                            send.ack(r);
                        }
                    }
                }
                let mut buf = [0; 700];
                while let n @ 1.. = recv.read(&mut buf) {
                    output.extend_from_slice(&buf[..n]);
                }
            }
            assert!(output == input, "seed {seed}");
            for (r, _) in on_way {
                send.ack(r);
            }
        }
    }

    #[test]
    fn acknowledged_data_frees_memory() {
        let mut b = SendBuffer::default();
        b.write(&[0; 1000]);
        while b.next(100, 1000).is_some() {}
        assert_eq!(b.ack(100..200), 0, "the beginning is missing");
        assert_eq!(b.ack(0..100), 200);
        b.lose(0..300);
        assert_eq!(b.next(1000, 1000), Some(200..300), "not what arrived already");
        assert_eq!(b.ack(0..1000), 800);
        assert_eq!((b.len(), b.end()), (0, 1000));
    }

    #[test]
    fn contradictions_are_noticed() {
        let mut b = RecvBuffer::default();
        b.insert(10, b"xyz", false, 100).unwrap();
        assert!(b.insert(99, b"xy", false, 100).is_err(), "beyond the limit");
        assert!(b.insert(0, b"ab", true, 100).is_err(), "ends before existing data");
        b.insert(13, b"", true, 100).unwrap();
        assert!(b.insert(13, b"x", false, 100).is_err(), "after the end");
        assert!(b.insert(12, b"", true, 100).is_err(), "another end");
        assert_eq!(b.read(&mut [0; 10]), 0);
        b.insert(0, &[1; 10], false, 100).unwrap();
        assert_eq!(b.read(&mut [0; 100]), 13);
        assert!(b.is_complete());
    }

    #[test]
    fn gaps_are_limited() {
        let mut b = RecvBuffer::default();
        let e = (0..100_000).find_map(|n| b.insert(n * 2, b"x", false, u64::MAX).err());
        assert_eq!(e, Some(Violation("too many gaps")));
    }
}

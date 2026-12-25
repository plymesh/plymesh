//! What the application data of a session packet consists of.
//!
//! A packet holds any number of frames, one after the other. Numbers are encoded in
//! 1, 2, 4 or 8 bytes, whose length is given by the first two bits, as in QUIC.
//!
//! Unknown kinds below 64 are an error, because nobody knows where they end. The others can be
//! ignored.

use std::ops::Range;

use super::ranges::RangeSet;

/// Largest number that can be encoded.
pub const MAX_NUMBER: u64 = (1 << 62) - 1;
/// Most ranges in one acknowledgement. Older ones are left out.
pub const MAX_ACK_RANGES: usize = 32;

/// The peer sent something it must not send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Violation(pub &'static str);

#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// Only asks for an acknowledgement.
    Ping,
    Ack(Ack),
    Stream {
        id: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
    /// The sender gives up the stream, of which it sent `size` bytes.
    Reset {
        id: u64,
        code: u64,
        size: u64,
    },
    /// The receiver no longer reads the stream.
    Stop {
        id: u64,
        code: u64,
    },
    /// Total bytes the peer may send on all streams.
    MaxData(u64),
    MaxStreamData {
        id: u64,
        max: u64,
    },
    /// Total number of streams the peer may open.
    MaxStreams(u64),
    Datagram(&'a [u8]),
    /// The same with a number, so that it can be sent more than once. Zero follows on the
    /// largest.
    Numbered {
        number: u32,
        data: &'a [u8],
    },
    /// Addresses of the sender, as encoded by [`control`](plymesh_proto::control).
    Candidates(&'a [u8]),
    /// Asks for an answer over the same route. `padding` more bytes show whether packets
    /// of this size arrive.
    Challenge {
        token: u64,
        padding: usize,
    },
    Answer(u64),
    /// What follows in this packet is a unit with this number, which the peer may be able to
    /// restore if the packet gets lost.
    Unit {
        code: CodeId,
        number: u64,
    },
    /// Helps to restore units of the same channel.
    Repair {
        code: CodeId,
        data: &'a [u8],
    },
    /// Units that did not arrive, but were restored.
    Restored {
        channel: u8,
        /// Newest first.
        ranges: Vec<Range<u64>>,
    },
    /// Not from this version, but its length is known, so that the rest can be read.
    Unknown {
        kind: u8,
        data: &'a [u8],
    },
}

/// Units with the same channel are numbered together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeId {
    pub channel: u8,
    /// Place in the list of the receiver.
    pub code: u8,
}

/// Channels of one direction.
pub const MAX_CHANNELS: u8 = 16;

impl CodeId {
    fn encode(self) -> u8 {
        self.code << 4 | self.channel
    }

    fn decode(byte: u8) -> Self {
        Self { channel: byte & 0xf, code: byte >> 4 }
    }
}

/// Packets received on one path of the peer.
#[derive(Debug, PartialEq, Eq)]
pub struct Ack {
    pub path: u64,
    /// Microseconds between receiving the newest packet and sending this.
    pub delay: u64,
    /// Newest first.
    pub ranges: Vec<Range<u64>>,
}

mod kind {
    pub const PING: u8 = 1;
    pub const ACK: u8 = 2;
    pub const STREAM: u8 = 3;
    pub const STREAM_FIN: u8 = 4;
    pub const RESET: u8 = 5;
    pub const STOP: u8 = 6;
    pub const MAX_DATA: u8 = 7;
    pub const MAX_STREAM_DATA: u8 = 8;
    pub const MAX_STREAMS: u8 = 9;
    pub const DATAGRAM: u8 = 10;
    pub const CANDIDATES: u8 = 11;
    pub const CHALLENGE: u8 = 12;
    pub const ANSWER: u8 = 13;
    pub const NUMBERED: u8 = 14;
    pub const UNIT: u8 = 15;
    pub const REPAIR: u8 = 16;
    pub const RESTORED: u8 = 17;
    /// From here on, all kinds have a length and then data.
    pub const SIZED: u8 = 64;
}

pub fn put_number(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0x3f => out.push(n as u8),
        0x40..=0x3fff => out.extend_from_slice(&(n as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&(n as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(n.min(MAX_NUMBER) | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

pub fn number_len(n: u64) -> usize {
    match n {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

const TRUNCATED: Violation = Violation("truncated frame");

pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, Violation> {
        let (first, rest) = self.0.split_first().ok_or(TRUNCATED)?;
        self.0 = rest;
        Ok(*first)
    }

    pub fn number(&mut self) -> Result<u64, Violation> {
        let first = self.byte()?;
        let more = (1 << (first >> 6)) - 1;
        let start = u64::from(first & 0x3f);
        Ok(self.bytes(more)?.iter().fold(start, |n, b| n << 8 | u64::from(*b)))
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], Violation> {
        let (head, rest) = self.0.split_at_checked(len).ok_or(TRUNCATED)?;
        self.0 = rest;
        Ok(head)
    }

    fn token(&mut self) -> Result<u64, Violation> {
        let bytes = self.bytes(8)?;
        Ok(u64::from_be_bytes(bytes.try_into().expect("8 bytes")))
    }

    fn sized(&mut self) -> Result<&'a [u8], Violation> {
        let len = self.number()?;
        self.bytes(usize::try_from(len).map_err(|_| TRUNCATED)?)
    }
}

/// Bytes a stream frame needs in addition to its data.
pub fn stream_overhead(id: u64, offset: u64, len: usize) -> usize {
    1 + number_len(id) + number_len(offset) + number_len(len as u64)
}

/// Starts a stream frame. The caller appends `len` bytes of data.
pub fn put_stream_header(out: &mut Vec<u8>, id: u64, offset: u64, len: usize, fin: bool) {
    out.push(if fin { kind::STREAM_FIN } else { kind::STREAM });
    for n in [id, offset, len as u64] {
        put_number(out, n);
    }
}

/// Encodes the newest of the received `ranges`, which must not be empty.
pub fn put_ack(out: &mut Vec<u8>, path: u32, ranges: &RangeSet, delay: u64) {
    if ranges.len() > 0 {
        out.push(kind::ACK);
        put_number(out, path.into());
        put_number(out, delay);
        put_ranges(out, ranges);
    }
}

/// The same for units that were restored.
pub fn put_restored(out: &mut Vec<u8>, channel: u8, ranges: &RangeSet) {
    if ranges.len() > 0 {
        out.extend_from_slice(&[kind::RESTORED, channel]);
        put_ranges(out, ranges);
    }
}

fn put_ranges(out: &mut Vec<u8>, ranges: &RangeSet) {
    let mut newest = ranges.iter().rev().take(MAX_ACK_RANGES);
    let Some(first) = newest.next() else { return };
    let count = ranges.len().min(MAX_ACK_RANGES) as u64 - 1;
    for n in [first.end - 1, first.end - 1 - first.start, count] {
        put_number(out, n);
    }
    let mut above = first.start;
    for r in newest {
        // There is at least one missing number between two ranges.
        put_number(out, above - r.end - 1);
        put_number(out, r.end - 1 - r.start);
        above = r.start;
    }
}

impl Ack {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Violation> {
        let (path, delay) = (r.number()?, r.number()?);
        Ok(Self { path, delay, ranges: decode_ranges(r)? })
    }
}

fn decode_ranges(r: &mut Reader<'_>) -> Result<Vec<Range<u64>>, Violation> {
    const BAD: Violation = Violation("impossible acknowledgement");
    let (newest, len, count) = (r.number()?, r.number()?, r.number()?);
    if count >= MAX_ACK_RANGES as u64 {
        return Err(Violation("too many ranges"));
    }
    let mut ranges = vec![newest.checked_sub(len).ok_or(BAD)?..newest + 1];
    for _ in 0..count {
        let above = ranges.last().map_or(0, |r| r.start);
        let end = above.checked_sub(r.number()? + 1).ok_or(BAD)?;
        let start = end.checked_sub(r.number()? + 1).ok_or(BAD)?;
        ranges.push(start..end);
    }
    Ok(ranges)
}

impl<'a> Frame<'a> {
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut put = |kind, numbers: &[u64]| {
            out.push(kind);
            numbers.iter().for_each(|n| put_number(out, *n));
        };
        match self {
            Frame::Ping => put(kind::PING, &[]),
            Frame::Ack(a) => {
                let mut ranges = RangeSet::default();
                a.ranges.iter().for_each(|r| ranges.insert(r.clone()));
                put_ack(out, a.path as u32, &ranges, a.delay);
            }
            Frame::Stream { id, offset, data, fin } => {
                put_stream_header(out, *id, *offset, data.len(), *fin);
                out.extend_from_slice(data);
            }
            Frame::Reset { id, code, size } => put(kind::RESET, &[*id, *code, *size]),
            Frame::Stop { id, code } => put(kind::STOP, &[*id, *code]),
            Frame::MaxData(max) => put(kind::MAX_DATA, &[*max]),
            Frame::MaxStreamData { id, max } => put(kind::MAX_STREAM_DATA, &[*id, *max]),
            Frame::MaxStreams(max) => put(kind::MAX_STREAMS, &[*max]),
            Frame::Datagram(data) => {
                put(kind::DATAGRAM, &[data.len() as u64]);
                out.extend_from_slice(data);
            }
            Frame::Numbered { number, data } => {
                out.push(kind::NUMBERED);
                out.extend_from_slice(&number.to_be_bytes());
                put_number(out, data.len() as u64);
                out.extend_from_slice(data);
            }
            Frame::Candidates(data) => {
                put(kind::CANDIDATES, &[data.len() as u64]);
                out.extend_from_slice(data);
            }
            Frame::Challenge { token, padding } => {
                out.push(kind::CHALLENGE);
                out.extend_from_slice(&token.to_be_bytes());
                put_number(out, *padding as u64);
                out.resize(out.len() + padding, 0);
            }
            Frame::Answer(token) => {
                out.push(kind::ANSWER);
                out.extend_from_slice(&token.to_be_bytes());
            }
            Frame::Unit { code, number } => {
                out.extend_from_slice(&[kind::UNIT, code.encode()]);
                put_number(out, *number);
            }
            Frame::Repair { code, data } => {
                out.extend_from_slice(&[kind::REPAIR, code.encode()]);
                put_number(out, data.len() as u64);
                out.extend_from_slice(data);
            }
            Frame::Restored { channel, ranges } => {
                let mut set = RangeSet::default();
                ranges.iter().for_each(|r| set.insert(r.clone()));
                put_restored(out, *channel, &set);
            }
            Frame::Unknown { kind, data } => {
                put(*kind, &[data.len() as u64]);
                out.extend_from_slice(data);
            }
        }
    }

    /// Takes the next frame out of `r`, which must not be empty.
    pub fn decode(r: &mut Reader<'a>) -> Result<Self, Violation> {
        Ok(match r.byte()? {
            kind::PING => Frame::Ping,
            kind::ACK => Frame::Ack(Ack::decode(r)?),
            k @ (kind::STREAM | kind::STREAM_FIN) => {
                let (id, offset, data) = (r.number()?, r.number()?, r.sized()?);
                if offset + data.len() as u64 > MAX_NUMBER {
                    return Err(Violation("stream too long"));
                }
                Frame::Stream { id, offset, data, fin: k == kind::STREAM_FIN }
            }
            kind::RESET => Frame::Reset { id: r.number()?, code: r.number()?, size: r.number()? },
            kind::STOP => Frame::Stop { id: r.number()?, code: r.number()? },
            kind::MAX_DATA => Frame::MaxData(r.number()?),
            kind::MAX_STREAM_DATA => Frame::MaxStreamData { id: r.number()?, max: r.number()? },
            kind::MAX_STREAMS => Frame::MaxStreams(r.number()?),
            kind::DATAGRAM => Frame::Datagram(r.sized()?),
            kind::NUMBERED => {
                let number = r.bytes(4)?.try_into().expect("4 bytes");
                Frame::Numbered { number: u32::from_be_bytes(number), data: r.sized()? }
            }
            kind::CANDIDATES => Frame::Candidates(r.sized()?),
            kind::CHALLENGE => Frame::Challenge { token: r.token()?, padding: r.sized()?.len() },
            kind::ANSWER => Frame::Answer(r.token()?),
            kind::UNIT => Frame::Unit { code: CodeId::decode(r.byte()?), number: r.number()? },
            kind::REPAIR => Frame::Repair { code: CodeId::decode(r.byte()?), data: r.sized()? },
            kind::RESTORED => Frame::Restored { channel: r.byte()?, ranges: decode_ranges(r)? },
            kind @ kind::SIZED.. => Frame::Unknown { kind, data: r.sized()? },
            _ => return Err(Violation("unknown frame")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_survive_encoding() {
        let big = [0, 0x3f, 0x40, 0x3fff, 0x4000, 0x3fff_ffff, 0x4000_0000, MAX_NUMBER];
        let mut frames = vec![
            Frame::Ping,
            Frame::Ack(Ack { path: 3, delay: 25_000, ranges: vec![9..12, 5..8, 0..1] }),
            Frame::Ack(Ack { path: 0, delay: 0, ranges: vec![0..1] }),
            Frame::Stream { id: 7, offset: 70_000, data: b"data", fin: false },
            Frame::Stream { id: 0, offset: 0, data: b"", fin: true },
            Frame::Datagram(&[1; 100]),
            Frame::Datagram(b""),
            Frame::Numbered { number: u32::MAX, data: b"abc" },
            Frame::Candidates(b"addresses"),
            Frame::Challenge { token: u64::MAX, padding: 0 },
            Frame::Challenge { token: 1, padding: 700 },
            Frame::Answer(0x0102_0304_0506_0708),
            Frame::Unit { code: CodeId { channel: 15, code: 3 }, number: 70_000 },
            Frame::Repair { code: CodeId { channel: 2, code: 0 }, data: &[7; 300] },
            Frame::Restored { channel: 4, ranges: vec![9..12, 5..8, 0..1] },
            Frame::Unknown { kind: 64, data: b"later" },
            Frame::Unknown { kind: 255, data: b"" },
        ];
        for n in big {
            frames.push(Frame::Reset { id: n, code: n, size: n });
            frames.push(Frame::Stop { id: n, code: n });
            frames.push(Frame::MaxData(n));
            frames.push(Frame::MaxStreamData { id: n, max: n });
            frames.push(Frame::MaxStreams(n));
        }
        let mut bytes = Vec::new();
        frames.iter().for_each(|f| f.encode(&mut bytes));
        let mut r = Reader(&bytes);
        for f in &frames {
            assert_eq!(Frame::decode(&mut r).as_ref(), Ok(f));
        }
        assert!(r.0.is_empty());
        // Cut anywhere, it is an error or an earlier end, but nothing else.
        for end in 0..bytes.len() {
            let mut r = Reader(&bytes[..end]);
            while !r.0.is_empty() && Frame::decode(&mut r).is_ok() {}
        }
    }

    #[test]
    fn overhead_is_exact() {
        for (id, offset, len) in [(0, 0, 0), (64, 20_000, 63), (1 << 20, 1 << 40, 1100)] {
            let mut out = Vec::new();
            put_stream_header(&mut out, id, offset, len, false);
            assert_eq!(out.len(), stream_overhead(id, offset, len));
        }
    }

    #[test]
    fn long_acknowledgements_keep_the_newest_ranges() {
        let mut set = RangeSet::default();
        (0..100).for_each(|n| set.insert(n * 10..n * 10 + 5));
        let mut out = Vec::new();
        put_ack(&mut out, 1, &set, 0);
        let Ok(Frame::Ack(a)) = Frame::decode(&mut Reader(&out)) else { panic!() };
        assert_eq!(a.ranges.len(), MAX_ACK_RANGES);
        assert_eq!(a.ranges[..2], [990..995, 980..985]);
    }

    #[test]
    fn impossible_acknowledgements_are_rejected() {
        let encode = |numbers: &[u64]| {
            let mut out = vec![kind::ACK];
            numbers.iter().for_each(|n| put_number(&mut out, *n));
            out
        };
        for bad in [
            &[0, 0, 5, 6, 0][..],   // starts below zero
            &[0, 0, 5, 1, 1, 9, 0], // gap below zero
            &[0, 0, 5, 1, 1, 1, 9], // second range below zero
            &[0, 0, 5, 1, 32],      // too many
            &[0, 0, MAX_NUMBER, 0, 1, MAX_NUMBER, MAX_NUMBER],
        ] {
            assert!(Frame::decode(&mut Reader(&encode(bad))).is_err(), "{bad:?}");
        }
    }
}

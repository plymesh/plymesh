//! Putting IP packets into datagrams.
//!
//! A datagram has less space than the largest packet needs. So packets of one flow come one
//! after the other, and one that does not fit any more continues in the next datagram. What
//! gets lost affects two packets at most.
//!
//! A datagram starts with its kind. With [`BEGINS`], the end of a packet comes first, and with
//! [`ENDS`] it ends with the beginning of one. Between them there are whole packets, which
//! know their size.

use crate::MTU;
use crate::packet;

/// Size of the largest datagram.
pub const MAX_DATAGRAM: usize = 1149;

const KIND: u8 = 0x80;
/// The number of the split packet (`u16`) and the size of the part (`u16`) follow.
const BEGINS: u8 = 1;
/// The number of the split packet (`u16`) follows, after those of [`BEGINS`].
const ENDS: u8 = 2;
/// Kind and all numbers.
const MAX_HEADER: usize = 1 + 4 + 2;
/// Beginnings and ends of packets that wait for the other part.
const MAX_PARTS: usize = 256;

/// Whether a datagram contains packets. Others may start with any smaller number.
pub fn is_packed(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|kind| kind & !(BEGINS | ENDS) == KIND)
}

/// Puts packets into datagrams for one peer.
#[derive(Debug, Default)]
pub struct Packer {
    /// Number of the next packet that is split.
    next: u16,
    /// Datagrams that still have space.
    open: Vec<(u64, Open)>,
}

#[derive(Debug, Default)]
struct Open {
    begins: Option<(u16, u16)>,
    content: Vec<u8>,
}

impl Open {
    fn space(&self) -> usize {
        MAX_DATAGRAM - 1 - if self.begins.is_some() { 4 } else { 0 } - self.content.len()
    }

    fn close(&mut self, ends: Option<u16>) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_HEADER + self.content.len());
        out.push(KIND);
        if let Some((number, len)) = self.begins.take() {
            out[0] |= BEGINS;
            out.extend_from_slice(&number.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
        }
        if let Some(number) = ends {
            out[0] |= ENDS;
            out.extend_from_slice(&number.to_be_bytes());
        }
        out.append(&mut self.content);
        out
    }
}

impl Packer {
    /// Size of the largest packet that is never split.
    pub const MAX_WHOLE: usize = MAX_DATAGRAM - 1;

    /// Adds a packet, and passes on the datagrams that are full. Packets that are larger than
    /// [`MTU`] are dropped.
    pub fn push(&mut self, flow: u64, packet: &[u8], mut send: impl FnMut(u64, Vec<u8>)) {
        debug_assert_eq!(packet::len(packet), Some(packet.len()));
        if packet.len() > MTU {
            return;
        }
        let i = self.open.iter().position(|(f, _)| *f == flow).unwrap_or_else(|| {
            self.open.push((flow, Open::default()));
            self.open.len() - 1
        });
        let open = &mut self.open[i].1;
        if packet.len() <= open.space() {
            return open.content.extend_from_slice(packet);
        }
        if packet.len() <= Self::MAX_WHOLE {
            send(flow, open.close(None));
            return open.content.extend_from_slice(packet);
        }
        // The rest has to fit into the next one.
        let least = packet.len() - (MAX_DATAGRAM - MAX_HEADER);
        if open.space() < least + 2 {
            send(flow, open.close(None));
        }
        let (start, end) = packet.split_at((open.space() - 2).min(packet.len()));
        open.content.extend_from_slice(start);
        let number = self.next;
        self.next = number.wrapping_add(1);
        send(flow, open.close(Some(number)));
        open.begins = Some((number, end.len() as u16));
        open.content.extend_from_slice(end);
    }

    /// Passes on what is left, because no more packets come for now.
    pub fn flush(&mut self, mut send: impl FnMut(u64, Vec<u8>)) {
        for (flow, mut open) in self.open.drain(..) {
            if !open.content.is_empty() {
                send(flow, open.close(None));
            }
        }
    }
}

/// Takes the packets out of the datagrams of one peer. They may arrive in any order.
#[derive(Debug, Default)]
pub struct Unpacker {
    /// Parts of packets, each at the remainder of its number.
    parts: Vec<Option<Part>>,
}

#[derive(Debug)]
struct Part {
    number: u16,
    is_end: bool,
    content: Vec<u8>,
}

impl Unpacker {
    /// Passes on all packets that are complete now. Their beginnings and sizes are right, but
    /// nothing else was checked. Ignores what makes no sense.
    pub fn push(&mut self, datagram: &[u8], mut receive: impl FnMut(&[u8])) {
        if is_packed(datagram) {
            // What is not there cannot be used.
            let _ = self.read(datagram, &mut receive);
        }
    }

    fn read(&mut self, datagram: &[u8], receive: &mut impl FnMut(&[u8])) -> Option<()> {
        let (kind, mut rest) = datagram.split_first()?;
        let mut number = || {
            let (n, others) = rest.split_first_chunk()?;
            rest = others;
            Some(u16::from_be_bytes(*n))
        };
        let begins = if kind & BEGINS != 0 { Some((number()?, number()?)) } else { None };
        let ends = if kind & ENDS != 0 { Some(number()?) } else { None };
        if let Some((number, len)) = begins {
            let (end, others) = rest.split_at_checked(len.into())?;
            rest = others;
            self.join(Part { number, is_end: true, content: end.to_vec() }, receive);
        }
        while let Some(packet) = packet::len(rest).and_then(|n| rest.get(..n)) {
            receive(packet);
            rest = &rest[packet.len()..];
        }
        if let Some(number) = ends {
            self.join(Part { number, is_end: false, content: rest.to_vec() }, receive);
        }
        Some(())
    }

    /// Uses a part if the other one is there, or keeps it.
    fn join(&mut self, new: Part, receive: &mut impl FnMut(&[u8])) {
        if self.parts.is_empty() {
            self.parts.resize_with(MAX_PARTS, || None);
        }
        let place = &mut self.parts[usize::from(new.number) % MAX_PARTS];
        let fits = |old: &mut Part| old.number == new.number && old.is_end != new.is_end;
        let Some(old) = place.take_if(fits) else {
            *place = Some(new);
            return;
        };
        let (mut packet, end) = if new.is_end { (old, new) } else { (new, old) };
        packet.content.extend_from_slice(&end.content);
        if packet::len(&packet.content) == Some(packet.content.len()) {
            receive(&packet.content);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UDP;
    use crate::packet::tests::ip;

    /// Numbers that look random.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize % n
        }
    }

    fn packet(size: usize, mark: usize) -> Vec<u8> {
        let content: Vec<_> = (0..size - 20).map(|i| (i * 7 + mark) as u8).collect();
        ip("10.0.0.1", "10.0.0.2", UDP, &content)
    }

    fn pack(packer: &mut Packer, packets: &[(u64, Vec<u8>)]) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        packets.iter().for_each(|(flow, p)| packer.push(*flow, p, |f, d| out.push((f, d))));
        packer.flush(|f, d| out.push((f, d)));
        assert!(out.iter().all(|(_, d)| d.len() <= MAX_DATAGRAM && is_packed(d)));
        out
    }

    fn unpack<'a>(u: &mut Unpacker, all: impl IntoIterator<Item = &'a [u8]>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        all.into_iter().for_each(|d| u.push(d, |p| out.push(p.to_vec())));
        out
    }

    #[test]
    fn all_packets_come_out_again() {
        let (mut packer, mut unpacker, mut rng) = (Packer::default(), Unpacker::default(), Rng(1));
        for round in 0..2000 {
            let sizes = [[20, 1281], [1149, 1281], [20, 100], [1280, 1281]][round % 4];
            let packets: Vec<_> = (0..rng.below(40))
                .map(|i| (i as u64 % 3, packet(sizes[0] + rng.below(sizes[1] - sizes[0]), i)))
                .collect();
            let mut datagrams = pack(&mut packer, &packets);
            // Packets of a flow stay in order.
            let of = |flow: u64| {
                let own = |(f, p): &(u64, Vec<u8>)| (*f == flow).then(|| p.clone());
                packets.iter().filter_map(own).collect::<Vec<_>>()
            };
            for flow in 0..3 {
                let own = datagrams.iter().filter(|(f, _)| *f == flow).map(|(_, d)| &d[..]);
                assert_eq!(unpack(&mut Unpacker::default(), own), of(flow));
            }
            // Any order is possible.
            for i in (1..datagrams.len()).rev() {
                datagrams.swap(i, rng.below(i + 1));
            }
            let mut received = unpack(&mut unpacker, datagrams.iter().map(|(_, d)| &d[..]));
            let mut sent: Vec<_> = packets.into_iter().map(|(_, p)| p).collect();
            received.sort();
            sent.sort();
            assert_eq!(received, sent);
        }
    }

    #[test]
    fn datagrams_are_full() {
        let count =
            |size: usize| pack(&mut Packer::default(), &vec![(1, packet(size, 0)); 1000]).len();
        assert!(count(1280) < 1150, "{}", count(1280));
        assert!(count(1228) < 1110, "{}", count(1228));
        // They fit one by one.
        assert_eq!((count(Packer::MAX_WHOLE), count(900), count(52)), (1000, 1000, 46));
        let too_large = pack(&mut Packer::default(), &[(1, packet(MTU + 1, 0))]);
        assert!(too_large.is_empty());
    }

    #[test]
    fn a_loss_affects_two_packets_at_most() {
        let packets: Vec<_> = (0..100).map(|i| (1, packet(1280, i))).collect();
        let datagrams = pack(&mut Packer::default(), &packets);
        for lost in 0..datagrams.len() {
            let rest = datagrams.iter().enumerate().filter(|(i, _)| *i != lost);
            let received = unpack(&mut Unpacker::default(), rest.map(|(_, (_, d))| &d[..]));
            assert!(received.len() >= 98, "{lost}: {}", received.len());
            assert!(received.iter().all(|r| packets.iter().any(|(_, p)| p == r)));
        }
    }

    #[test]
    fn nonsense_is_ignored() {
        let whole = packet(100, 1);
        let mut u = Unpacker::default();
        let mut check = |d: &[&[u8]], count| {
            assert_eq!(unpack(&mut u, [&d.concat()[..]]).len(), count, "{d:?}");
        };
        check(&[], 0);
        check(&[&[0], &whole], 0);
        check(&[&[0x84], &whole], 0);
        check(&[&[0x80], &whole, &whole, b"rest"], 2);
        check(&[&[0x80], &whole[..99]], 0);
        // Headers that end too early.
        (0..4).for_each(|n| check(&[&[0x83], &[0; 4][..n]], 0));
        // More than there is.
        check(&[&[0x81, 0, 1, 0, 101], &whole], 0);
        // Together they are no packet.
        check(&[&[0x82, 0, 2], &whole[..50]], 0);
        check(&[&[0x81, 0, 2, 0, 9], &[0; 9]], 0);
        // The other part comes twice.
        check(&[&[0x82, 0, 3], &whole[..50]], 0);
        check(&[&[0x82, 0, 3], &whole[..50]], 0);
        check(&[&[0x81, 0, 3, 0, 50], &whole[50..]], 1);
        check(&[&[0x81, 0, 3, 0, 50], &whole[50..]], 0);
    }
}

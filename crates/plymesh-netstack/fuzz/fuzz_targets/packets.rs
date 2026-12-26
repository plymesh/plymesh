#![no_main]

use std::hash::{BuildHasherDefault, DefaultHasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use plymesh_netstack::dns::{self, Name};
use plymesh_netstack::{
    Datagram, Echo, Filter, MAX_DATAGRAM, MTU, Packer, Packet, Parts, Unpacker, Unreachable,
    limit_segments, refusal, split, unreachable,
};

fn look_at(bytes: &[u8]) {
    let Ok(p) = Packet::parse(bytes) else { return };
    p.flow(&BuildHasherDefault::<DefaultHasher>::default());
    let filter = Filter::new(vec!["tcp:22".parse().expect("valid")]);
    filter.lets_in(&p, Instant::now());
    filter.sent(&p, Instant::now());
    let find = |name: &str| match name.len() % 4 {
        0 => Name::Is(vec![p.source(), p.destination()]),
        1 => Name::Is(Vec::new()),
        2 => Name::Unknown,
        _ => Name::Foreign,
    };
    if let Some(reply) = dns::answer(&p, find) {
        let reply = Packet::parse(&reply).expect("answers are valid");
        assert!(reply.bytes().len() <= bytes.len() + 80 && reply.destination() == p.source());
        assert!(dns::answer(&reply, find).is_none());
    }
    let from = match p.source() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    if let Some(answer) = unreachable(&p, Unreachable::Host, from) {
        let answer = Packet::parse(&answer).expect("answers are valid");
        assert!(answer.bytes().len() <= MTU && answer.destination() == p.source());
        assert!(unreachable(&answer, Unreachable::Host, from).is_none());
    }
    if let Some(answer) = refusal(&p) {
        let answer = Packet::parse(&answer).expect("answers are valid");
        assert!(answer.destination() == p.source() && refusal(&answer).is_none());
    }
    if let Some(d) = Datagram::of(&p) {
        let again = d.packet().expect("it was a packet before");
        assert_eq!(Datagram::of(&Packet::parse(&again).expect("valid")), Some(d));
    }
    if let Some(e) = Echo::of(&p) {
        let answer = e.answer_from(p.destination(), p.source()).expect("it was a packet before");
        assert_eq!(Echo::answer(&answer), Some(e));
    }
    let _ = Echo::answer(bytes);
    let mut limited = bytes.to_vec();
    limit_segments(&mut limited, Packer::MAX_WHOLE);
    assert_eq!(limited.len(), bytes.len());
    let once = limited.clone();
    limit_segments(&mut limited, Packer::MAX_WHOLE);
    assert_eq!(once, limited);
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    look_at(data);
    // Parts with their size in front.
    let (mut rest, mut parts) = (data, Vec::new());
    while let Some((len, others)) = rest.split_first_chunk() {
        let n = usize::from(u16::from_be_bytes(*len)) % (MTU + 10);
        let (part, others) = others.split_at(n.min(others.len()));
        parts.push(part);
        rest = others;
    }
    let mut unpacker = Unpacker::default();
    for p in &parts {
        unpacker.push(p, look_at);
    }
    // Parts of packets, which may not fit to each other.
    let (mut incomplete, now) = (Parts::default(), Instant::now());
    for p in parts.iter().filter_map(|p| Packet::parse(p).ok()) {
        if let Some(whole) = incomplete.add(&p, now) {
            let valid = Packet::parse(&whole).expect("a packet");
            assert!(incomplete.add(&valid, now).is_none());
            let (mut again, mut last) = (Parts::default(), None);
            split(whole.clone(), 7, |part| {
                last = again.add(&Packet::parse(&part).expect("a part"), now);
            });
            assert!(whole.len() <= MTU || last == Some(whole));
        }
    }
    // What is valid arrives.
    let valid = |p: &&&[u8]| Packet::parse(p).is_ok() && p.len() <= MTU;
    let packets: Vec<_> = parts.iter().filter(valid).collect();
    let (mut packer, mut unpacker) = (Packer::default(), Unpacker::default());
    let (mut datagrams, mut received) = (Vec::new(), Vec::new());
    packets.iter().for_each(|p| packer.push(0, p, |_, d| datagrams.push(d)));
    packer.flush(|_, d| datagrams.push(d));
    assert!(datagrams.iter().all(|d| d.len() <= MAX_DATAGRAM));
    datagrams.iter().for_each(|d| unpacker.push(d, |p| received.push(p.to_vec())));
    assert!(received.iter().eq(packets.into_iter()));
});

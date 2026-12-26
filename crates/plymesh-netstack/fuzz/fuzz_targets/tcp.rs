#![no_main]

use std::cell::Cell;
use std::time::{Duration, Instant};

use plymesh_netstack::{MTU, Packet, Progress, Segment, Tcp, refusal};

const HERE: [u8; 4] = [10, 0, 0, 2];
const SYSTEM: [u8; 4] = [10, 0, 0, 1];

fn packet(content: &[u8]) -> Vec<u8> {
    let len = (20 + content.len() as u16).to_be_bytes();
    let mut out = vec![0x45, 0, len[0], len[1], 0, 0, 0, 0, 64, 6, 0, 0];
    out.extend(SYSTEM.iter().chain(&HERE));
    out.extend(content);
    out
}

// A system that does not follow the rules cannot do any harm.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut now = Instant::now();
    let Some((&kind, mut rest)) = data.split_first() else { return };
    let check = |p: &[u8]| {
        let p = Packet::parse(p).expect("packets are valid");
        assert!(p.bytes().len() <= MTU && Segment::of(&p).is_some());
    };
    // The numbers that a real system would answer.
    let last = Cell::new([0; 8]);
    let mut remember = |p: &[u8]| {
        check(p);
        last.set(*p[24..].first_chunk().expect("long enough"));
    };
    let tcp = if kind & 1 == 0 {
        let from = (HERE, 5000).into();
        Some(Tcp::connect(from, (SYSTEM, 80).into(), now))
    } else {
        let len = rest.len().min(40);
        let mut content = vec![0x13, 0x88, 0, 80];
        content.extend(&rest[..len]);
        let first = packet(&content);
        let first = Packet::parse(&first).expect("valid");
        if let Some(answer) = refusal(&first) {
            Packet::parse(&answer).expect("valid");
        }
        Tcp::accept(&first, now)
    };
    let Some(mut tcp) = tcp else { return };
    tcp.poll(now, [], &mut remember);
    while let Some((step, others)) = rest.split_first_chunk::<4>() {
        rest = others;
        match step[0] % 8 {
            0..=3 => {
                let len = usize::from(step[1]).min(rest.len());
                let (extra, others) = rest.split_at(len);
                rest = others;
                let mut content = vec![0; 20];
                let ports = if kind & 1 == 0 { [0, 80, 0x13, 0x88] } else { [0x13, 0x88, 0, 80] };
                content[..4].copy_from_slice(&ports);
                // Near to what is expected.
                let number = |b: &[u8], n: u8| {
                    let n = i32::from(n as i8);
                    u32::from_be_bytes([b[0], b[1], b[2], b[3]]).wrapping_add_signed(n)
                };
                content[4..8].copy_from_slice(&number(&last.get()[4..], step[2]).to_be_bytes());
                content[8..12].copy_from_slice(&number(&last.get()[..4], step[0] >> 3).to_be_bytes());
                content[12] = if step[3] & 0x80 == 0 { 0x50 } else { step[2] };
                content[13] = step[3] & 0x3f;
                content[14] = step[1];
                content.extend(extra);
                tcp.poll(now, [&packet(&content)[..]], &mut remember);
            }
            4 => {
                tcp.write(&vec![step[1]; usize::from(step[2]) * 100]);
            }
            5 => tcp.read(|data| data.len().min(usize::from(step[1]))),
            6 if step[1] == 0 => tcp.finish(),
            6 if step[1] == 1 => tcp.reset(),
            _ => now += Duration::from_millis(u64::from(step[1]) * u64::from(step[2])),
        }
        let mut turns = 0;
        while tcp.poll(now, [], &mut remember) {
            turns += 1;
            assert!(turns < 100, "it never stops sending");
        }
        tcp.next();
        let is_over = matches!(tcp.progress(), Progress::Done | Progress::Reset);
        assert!(!is_over || tcp.room() == 0);
        tcp.is_at_end();
    }
});

//! Tests that need access to internals. See `tests/` for those that use only the
//! public interface.

mod handshake;
mod listener;
mod session;
mod vectors;

use std::sync::Arc;

use crate::handshake::{Accept, Config, Decision, Established, Handshake, Purpose, Standing};
use crate::identity::SecretKey;
use crate::{Error, Time};

const NOW: Time = Time::from_secs(1000);
/// One with the key 1.
const PARAMS: &[u8] = b"\0\x01\0\x06params";

fn config() -> Config {
    let key = Arc::new(SecretKey::generate().unwrap());
    Config::new(key, Purpose::EndToEnd, b"test/1").unwrap().with_params(PARAMS).unwrap()
}

fn accept_all() -> Accept {
    Box::new(|_, _| Decision::Accept(Standing::Idle))
}

fn pair(a: &Config, b: &Config) -> (Handshake, Handshake) {
    (
        Handshake::initiator(a.clone(), b.node_id()).unwrap(),
        Handshake::responder(b.clone(), accept_all()).unwrap(),
    )
}

type Outcome = Option<Result<Established, Error>>;

/// Runs a handshake in memory. `mutate(flight, bytes)` plays the network.
fn drive_with(
    i: &mut Handshake,
    r: &mut Handshake,
    mut mutate: impl FnMut(usize, &mut Vec<u8>),
) -> (Outcome, Outcome) {
    let (mut oi, mut or): (Outcome, Outcome) = (None, None);
    for flight in 0.. {
        let (from, to, outcome) = match flight % 2 {
            0 => (&mut *i, &mut *r, &mut or),
            _ => (&mut *r, &mut *i, &mut oi),
        };
        let mut bytes = from.output().unwrap();
        if bytes.is_empty() {
            break;
        }
        mutate(flight, &mut bytes);
        match to.receive(&bytes, NOW) {
            Ok(None) => {}
            Ok(Some(done)) => *outcome = Some(Ok(done)),
            Err(e) => {
                *outcome = Some(Err(e));
                break;
            }
        }
    }
    (oi, or)
}

fn drive(i: &mut Handshake, r: &mut Handshake) -> (Outcome, Outcome) {
    drive_with(i, r, |_, _| {})
}

fn err(o: Outcome) -> Error {
    match o {
        Some(Err(e)) => e,
        Some(Ok(_)) => panic!("handshake unexpectedly succeeded"),
        None => panic!("handshake did not finish"),
    }
}

fn ok(o: Outcome) -> Established {
    o.expect("handshake did not finish").expect("handshake failed")
}

fn establish(a: &Config, b: &Config) -> (Established, Established) {
    let (mut i, mut r) = pair(a, b);
    let (oi, or) = drive(&mut i, &mut r);
    (ok(oi), ok(or))
}

struct Rng(u64);

impl Rng {
    /// splitmix64
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

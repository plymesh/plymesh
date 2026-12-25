//! Values with a key, so that later versions can add more of them. The handshake carries some,
//! and certificates and revocation lists end with some.
//!
//! Each is `u16` key and `u16` length, followed by the value. The keys increase. Two bits of a
//! key say what to do with one that is not known:
//!
//! - Without [`REQUIRED`], it is ignored. With it, everything has to be refused.
//! - With [`PRIVATE`], it will never get a meaning in this protocol, so that applications can
//!   use it for their own purposes.

use crate::Error;
use crate::wire::{Reader, Writer};

/// Whoever does not know this key must refuse.
pub const REQUIRED: u16 = 0x8000;
/// Not assigned by the protocol.
pub const PRIVATE: u16 = 0x4000;

/// Appends a value.
///
/// # Panics
///
/// If it is longer than 65535 bytes.
pub fn put(out: &mut Vec<u8>, key: u16, value: &[u8]) {
    *out = Writer::from(std::mem::take(out)).u16(key).var(value).finish();
}

/// The value with this key, among those that passed [`check`].
pub fn get(params: &[u8], key: u16) -> Option<&[u8]> {
    let found = read(params).map_while(Result::ok).find(|(k, _)| *k == key);
    found.map(|(_, value)| value)
}

/// Whether the format is right, and nothing is required that this version does not know.
pub fn check(params: &[u8]) -> Result<(), Error> {
    let mut last = None;
    for param in read(params) {
        let (key, _) = param?;
        if last >= Some(key) {
            return Err(Error::Decode("parameters are not sorted"));
        }
        // None has a meaning so far.
        if key & REQUIRED != 0 {
            return Err(Error::Decode("unknown required parameter"));
        }
        last = Some(key);
    }
    Ok(())
}

fn read(params: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), Error>> {
    let mut rest = params;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let mut r = Reader::new(std::mem::take(&mut rest));
        let param = r.u16().and_then(|key| Ok((key, r.var(u16::MAX.into())?)));
        // Nothing follows on an error.
        rest = if param.is_ok() { r.rest() } else { &[] };
        Some(param)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(all: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        all.iter().for_each(|(key, value)| put(&mut out, *key, value));
        out
    }

    #[test]
    fn unknown_values_are_ignored_unless_they_are_required() {
        let all = params(&[(1, b"one"), (7, b""), (PRIVATE | 3, &[9; 300])]);
        assert_eq!(check(&all), Ok(()));
        assert_eq!(get(&all, 1), Some(&b"one"[..]));
        assert_eq!(get(&all, 7), Some(&b""[..]));
        assert_eq!(get(&all, 2), None);
        assert_eq!(check(&[]), Ok(()));
        for key in [REQUIRED, REQUIRED | 1, REQUIRED | PRIVATE, u16::MAX] {
            assert!(check(&params(&[(1, b"one"), (key, b"")])).is_err(), "{key}");
        }
    }

    #[test]
    fn mistakes_are_noticed() {
        for keys in [[1, 1], [2, 1]] {
            assert!(check(&params(&keys.map(|k| (k, &b"x"[..])))).is_err(), "{keys:?}");
        }
        let all = params(&[(1, b"one"), (2, b"two")]);
        for len in (0..all.len()).filter(|len| ![0, all.len() / 2].contains(len)) {
            assert!(check(&all[..len]).is_err(), "{len}");
        }
    }
}

//! The checksum of IP, TCP and ICMP, see RFC 1071.

use std::net::IpAddr;

/// Adds up the 16-bit words of all parts. Only the last one may have an odd length.
pub fn sum(parts: &[&[u8]]) -> u32 {
    parts.iter().map(|p| u32::from(sum_of(p))).sum()
}

/// The order of the bytes does not matter for the sum, as long as the result has the same, and
/// neither does the size of the words. This way, the compiler makes it fast.
fn sum_of(part: &[u8]) -> u16 {
    let (words, rest) = part.as_chunks::<4>();
    let words: u64 = words.iter().map(|w| u64::from(u32::from_ne_bytes(*w))).sum();
    let mut last = [0; 4];
    last[..rest.len()].copy_from_slice(rest);
    let mut sum = words + u64::from(u32::from_ne_bytes(last));
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    u16::from_be(sum as u16)
}

pub fn finish(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Addresses and protocol are part of the sum of TCP and ICMPv6.
pub fn pseudo(source: IpAddr, destination: IpAddr, protocol: u8, len: usize) -> u32 {
    let address = |a: IpAddr| match a {
        IpAddr::V4(a) => sum(&[&a.octets()]),
        IpAddr::V6(a) => sum(&[&a.octets()]),
    };
    address(source) + address(destination) + u32::from(protocol) + len as u32
}

/// The sum after one word was replaced, see RFC 1624.
pub fn replace(checksum: u16, old: u16, new: u16) -> u16 {
    finish(u32::from(!checksum) + u32::from(!old) + u32::from(new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_are_those_of_words() {
        let data: Vec<u8> = (0..5000_u32).map(|i| (i * i / 7) as u8).collect();
        for part in (0..100).map(|n| &data[n..5 * n]).chain([&data[..], &[0xff; 4999]]) {
            let word = |c: &[u8]| u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)]);
            let slow = part.chunks(2).map(|c| u32::from(word(c))).sum();
            assert_eq!(finish(sum(&[part])), finish(slow));
        }
    }
}

//! The checksum of IP, TCP and ICMP, see RFC 1071.

use std::net::IpAddr;

/// Adds up the 16-bit words of all parts. Only the last one may have an odd length.
pub fn sum(parts: &[&[u8]]) -> u32 {
    let word = |c: &[u8]| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)]));
    // Packets are far too short for an overflow.
    parts.iter().flat_map(|p| p.chunks(2)).map(word).sum()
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

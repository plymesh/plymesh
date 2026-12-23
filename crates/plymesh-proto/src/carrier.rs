//! How packets travel between two addresses.
//!
//! Everything above this layer deals in packets that may be lost, duplicated or
//! reordered, because a relay can join carriers of different kinds on one path.
//! There are two kinds of carrier:
//!
//! - **Datagram** carriers (UDP) transport each packet as it is.
//! - **Stream** carriers (TCP, WebSocket) prefix each packet with its length as a
//!   `u16`. Use [`encode_frame`] and [`FrameDecoder`].

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::{Error, MAX_DATAGRAM, RelayAddress};

/// Where a packet came from or goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Remote {
    /// From the usual socket, over whichever network interface the system chooses.
    Udp(SocketAddr),
    /// From a socket that uses one network interface, numbered by the caller. Numbers must
    /// not be reused.
    UdpFrom { socket: u32, addr: SocketAddr },
    /// A connection, numbered by the caller. Numbers must not be reused.
    Stream { addr: SocketAddr, connection: u64 },
    /// Another node, reached through a relay. Packets travel inside
    /// [`Relayed`](crate::Relayed).
    Relayed {
        /// The relay, numbered by the caller.
        relay: u64,
        /// This node's own address there.
        local: RelayAddress,
        peer: RelayAddress,
    },
}

impl fmt::Display for Remote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Remote::Udp(addr) => write!(f, "udp {addr}"),
            Remote::UdpFrom { socket, addr } => write!(f, "udp {addr} from socket {socket}"),
            Remote::Stream { addr, .. } => write!(f, "tcp {addr}"),
            Remote::Relayed { relay, peer, .. } => write!(f, "relay {relay} {:016x}", peer.0),
        }
    }
}

impl Remote {
    /// The network address, unless it is only known to a relay.
    pub fn addr(&self) -> Option<SocketAddr> {
        match self {
            Remote::Udp(addr) | Remote::UdpFrom { addr, .. } | Remote::Stream { addr, .. } => {
                Some(*addr)
            }
            Remote::Relayed { .. } => None,
        }
    }

    pub fn is_udp(&self) -> bool {
        matches!(self, Remote::Udp(_) | Remote::UdpFrom { .. })
    }

    /// The socket, if it belongs to one network interface.
    pub fn socket(&self) -> Option<u32> {
        match self {
            Remote::UdpFrom { socket, .. } => Some(*socket),
            _ => None,
        }
    }

    /// Whether the address is known to be genuine. Anyone can put a false source
    /// address on a datagram, but not complete a TCP connection with it.
    pub(crate) fn is_verified(&self) -> bool {
        matches!(self, Remote::Stream { .. })
    }

    /// The part of the address one party typically controls: a whole IPv4 address,
    /// an IPv6 /64, or a single node behind a relay.
    pub fn group(&self) -> [u8; 8] {
        let mut group = [0xff; 8];
        let ip = match self {
            Remote::Relayed { peer, .. } => return peer.0.to_be_bytes(),
            Remote::Udp(addr) | Remote::UdpFrom { addr, .. } | Remote::Stream { addr, .. } => {
                addr.ip()
            }
        };
        match ip.to_canonical() {
            IpAddr::V4(v4) => group[..4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => group.copy_from_slice(&v6.octets()[..8]),
        }
        group
    }
}

/// Prepares a packet for a stream carrier.
pub fn encode_frame(packet: &[u8]) -> Result<Vec<u8>, Error> {
    if packet.is_empty() || packet.len() > MAX_DATAGRAM {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(2 + packet.len());
    out.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    out.extend_from_slice(packet);
    Ok(out)
}

/// Splits the bytes of a stream carrier back into packets.
///
/// Holds at most one incomplete packet between calls, plus whatever was passed to
/// [`push`](Self::push) and not yet taken out.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    start: usize,
}

impl FrameDecoder {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.drain(..self.start);
        self.start = 0;
        self.buf.extend_from_slice(bytes);
    }

    /// The next complete packet. After an error the connection is unusable.
    pub fn next_packet(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let pending = &self.buf[self.start..];
        let Some((len, rest)) = pending.split_first_chunk::<2>() else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes(*len));
        if len == 0 || len > MAX_DATAGRAM {
            return Err(Error::Decode("bad frame length"));
        }
        let Some(packet) = rest.get(..len) else { return Ok(None) };
        let packet = packet.to_vec();
        self.start += 2 + len;
        Ok(Some(packet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_survive_any_split() {
        let packets = [vec![1], vec![2; MAX_DATAGRAM], vec![3; 7]];
        let stream: Vec<u8> = packets.iter().flat_map(|p| encode_frame(p).unwrap()).collect();
        for size in [1, 2, 3, 100, stream.len()] {
            let mut decoder = FrameDecoder::default();
            let mut out = Vec::new();
            for chunk in stream.chunks(size) {
                decoder.push(chunk);
                while let Some(p) = decoder.next_packet().unwrap() {
                    out.push(p);
                }
            }
            assert_eq!(out, packets);
        }
    }

    #[test]
    fn bad_lengths_are_rejected() {
        assert_eq!(encode_frame(&[]), Err(Error::TooLarge));
        assert_eq!(encode_frame(&[0; MAX_DATAGRAM + 1]), Err(Error::TooLarge));
        for len in [0, MAX_DATAGRAM as u16 + 1, u16::MAX] {
            let mut decoder = FrameDecoder::default();
            decoder.push(&len.to_be_bytes());
            assert!(decoder.next_packet().is_err());
        }
    }
}

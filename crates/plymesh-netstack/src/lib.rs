//! IP packets in connections of Plymesh.
//!
//! This only works on packets in memory. Where they come from and go to is up to the program,
//! for example a virtual network interface.

#![forbid(unsafe_code)]

mod checksum;
pub mod dns;
mod filter;
mod icmp;
mod pack;
mod packet;
mod tcp;
mod udp;

pub use filter::{Filter, InvalidPorts, Ports};
pub use icmp::{Echo, Unreachable, unreachable};
pub use pack::{MAX_DATAGRAM, Packer, Unpacker, is_packed};
pub use packet::{Invalid, Packet, limit_segments};
pub use tcp::{Progress, Segment, Tcp, refusal};
pub use udp::{Datagram, Parts, split};

/// Size of the largest packet of a virtual interface. IPv6 needs at least this much, and so
/// does QUIC.
pub const MTU: usize = 1280;

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMP_V6: u8 = 58;

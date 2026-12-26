//! Wire format, handshake and session cryptography shared by Plymesh endpoints
//! and relays.
//!
//! Nothing in this crate performs I/O or reads the clock. Callers pass packets
//! and the current [`Time`] in, and take packets out, so the same code runs over
//! any [`carrier`] and under a simulated network.
//!
//! | Module | Purpose |
//! |---|---|
//! | [`identity`] | Node keys and [`identity::NodeId`] |
//! | [`handshake`] | Post-quantum key exchange and mutual authentication |
//! | [`attempt`] | Carries one handshake over a lossy packet path |
//! | [`listener`] | Accepts handshakes, with limits against abuse |
//! | [`session`] | Encrypted packets, replay protection and key updates |
//! | [`simultaneous`] | Settles on one session when both sides connect at once |
//! | [`membership`] | Networks, certificates of their members and revocation |
//! | [`roster`] | Names and addresses of the members of a network |
//! | [`invite`] | Lets nodes into a network that have no certificate yet |
//! | [`params`] | Values that later versions can add to |
//! | [`carrier`] | Packet framing for stream carriers |
//! | [`websocket`] | A stream carrier that looks like HTTPS |
//! | [`control`] | Messages to and from relays, and candidate addresses |
//! | [`peering`] | Messages between relays |
//! | [`mesh`] | Plans for many relays that work together |
//!
//! The protocol has not been independently audited.

#![forbid(unsafe_code)]

pub mod attempt;
mod auth;
pub mod carrier;
pub mod control;
mod error;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
pub mod handshake;
pub mod identity;
pub mod invite;
pub mod listener;
pub mod membership;
pub mod mesh;
mod packet;
pub mod params;
pub mod peering;
pub mod proxy;
mod replay;
pub mod roster;
pub mod session;
pub mod simultaneous;
mod tls;
pub mod websocket;
mod wire;

pub use error::Error;
pub use packet::{Forwarded, GroupTag, MAX_DATAGRAM, MAX_PACKET, RelayAddress, RelayTag, Relayed};

/// Stands for the name of an extension, so that both sides can tell which ones the other has.
/// This is the start of its SHA-256.
pub fn hash_of_name(name: &str) -> [u8; 8] {
    let [a, b, c, d, e, f, g, h, ..] = handshake::sha256(name.as_bytes());
    [a, b, c, d, e, f, g, h]
}

/// Monotonic time since an arbitrary origin chosen by the caller.
pub type Time = std::time::Duration;

#[cfg(test)]
mod tests;

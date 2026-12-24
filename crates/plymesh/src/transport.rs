//! Reliable streams and datagrams inside one session, without I/O or a clock.

mod buffer;
mod congestion;
mod connection;
mod datagrams;
mod frame;
mod path;
mod probe;
mod ranges;
#[cfg(test)]
mod tests;

pub use congestion::Congestion;
pub use connection::{
    Connection, ConnectionError, MAX_DATAGRAM, PathStats, Protection, ReadError, Settings, Stats,
    TierChange, Traffic, Wakers, WriteError,
};

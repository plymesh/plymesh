//! Multipath peer-to-peer transport library.
//!
//! This crate must stay usable from an ordinary unprivileged process.

// Acknowledgements are lists of ranges, often with only one.
#![allow(clippy::single_range_in_vec_init)]

mod addr;
mod code;
pub mod coding;
mod driver;
mod endpoint;
mod engine;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
mod interfaces;
mod lookup;
mod nics;
mod policy;
mod proxy;
mod relay;
mod stream;
mod transport;
mod websocket;

/// Compiles the examples of the guide.
#[cfg(doctest)]
#[doc = include_str!("../../../docs/sdk/getting-started.md")]
struct Guide;

pub use addr::{Access, InvalidAddr, NodeAddr, RelayAddr};
pub use code::Unusable;
pub use endpoint::{Builder, Connection, DatagramError, Endpoint};
pub use engine::{ConnectError, PathInfo, RelayState, Route};
pub use lookup::{Lookup, LookupFuture};
pub use plymesh_proto as proto;
pub use plymesh_proto::control::Refusal;
pub use plymesh_proto::identity::{NodeId, SecretKey};
pub use policy::{InvalidPolicy, Line, Mode, Policy, Tier};
pub use proxy::Proxy;
pub use stream::{RecvStream, SendStream, StreamError};
pub use transport::{
    Congestion, ConnectionError, MAX_DATAGRAM, Protection, Settings, Stats, TierChange, Traffic,
};

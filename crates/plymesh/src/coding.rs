//! Codes that restore lost packets without sending them again.
//!
//! With [`Mode::Protect`](crate::Mode::Protect), a connection sends repairs in addition to its
//! data. The peer can compute what is missing from them, which takes no round trip. The
//! connection decides what to protect, when and on which path, and still sends again what
//! cannot be restored. A [`Code`] only does the calculation.
//!
//! [`ReedSolomon`] is always there. Others can be added with
//! [`Builder::code`](crate::Builder::code). They are used if the peer has them, too.
//!
//! What a code is given comes from the peer in the end, and the peer can be anyone. It must
//! limit its memory and the time it takes, whatever arrives. The feature `testing` provides
//! `coding::testing::check` for that.
//!
//! This interface may still change.

use std::fmt;
use std::ops::Range;

use plymesh_proto::session::MAX_PAYLOAD;

mod reed_solomon;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use reed_solomon::ReedSolomon;

/// Largest unit, in bytes.
pub const MAX_UNIT: usize = MAX_REPAIR - 28;
/// Largest repair, in bytes. This leaves room for the header of a code.
pub const MAX_REPAIR: usize = MAX_PAYLOAD - 4;

/// A way to restore lost packets.
///
/// The data in one packet is a unit. The units of an encoder are numbered from 0 without gaps.
/// Everything is about one direction of one connection.
pub trait Code: Send + Sync + 'static {
    /// Tells it from all others, for example `example.com/my-code/1`. Both nodes use a code
    /// only if it has the same name, so change it if what is sent changes.
    fn name(&self) -> &str;
    fn encoder(&self) -> Box<dyn Encoder>;
    fn decoder(&self, limits: Limits) -> Box<dyn Decoder>;
}

/// Computes repairs.
pub trait Encoder: Send {
    /// A unit was sent for the first time. It has at most [`MAX_UNIT`] bytes.
    fn sent(&mut self, number: u64, data: &[u8]);

    /// The peer has these units, so they need no protection any more.
    fn received(&mut self, numbers: Range<u64>) {
        let _ = numbers;
    }

    /// Nobody needs these units any more, or their content is sent again in others.
    fn expired(&mut self, numbers: Range<u64>) {
        let _ = numbers;
    }

    /// Several units were sent one after the other, and nothing follows for now. Returns at
    /// most as many repairs as are wanted.
    fn repair(&mut self, wanted: Wanted) -> Vec<Repair>;
}

/// Computes what is missing.
pub trait Decoder: Send {
    /// A unit arrived. Returns the units that can be restored now, with their numbers.
    fn unit(&mut self, number: u64, data: &[u8]) -> Vec<(u64, Vec<u8>)>;

    /// The same for a repair. An error ends the connection.
    fn repair(&mut self, data: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, Invalid>;
}

/// What an encoder should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Wanted {
    /// Most repairs. This is the number of units since the last call, so that the result needs
    /// as much bandwidth as sending everything twice.
    pub max: usize,
    /// The repairs take the same path as the units. Then they cannot help if it fails, and
    /// fewer may be enough.
    pub same_path: bool,
}

impl Wanted {
    pub fn new(max: usize, same_path: bool) -> Self {
        Self { max, same_path }
    }
}

/// Helps to restore units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repair {
    /// At most [`MAX_REPAIR`] bytes.
    pub data: Vec<u8>,
    /// Contains all units it can help to restore. While it is on its way, one of them that was
    /// lost is not sent again.
    pub covers: Range<u64>,
}

/// What a decoder may keep. If something new arrives, it has to forget the oldest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    pub units: usize,
    pub repairs: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { units: 128, repairs: 128 }
    }
}

/// This is no repair of the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid;

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid repair")
    }
}

impl std::error::Error for Invalid {}

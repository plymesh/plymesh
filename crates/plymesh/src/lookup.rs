//! Finding the addresses of a node.

use std::pin::Pin;

use plymesh_proto::identity::NodeId;

use crate::addr::NodeAddr;

/// The result of a [`Lookup`].
pub type LookupFuture<'a> = Pin<Box<dyn Future<Output = Option<NodeAddr>> + Send + 'a>>;

/// Finds out how to reach a node of which only the [`NodeId`] is known, for example by
/// asking a server or reading a file.
///
/// The answer does not have to be trustworthy: a wrong address cannot lead to a
/// connection with another node.
///
/// Without a lookup, or if it finds nothing, the endpoint asks its own relays.
pub trait Lookup: Send + Sync + 'static {
    fn lookup(&self, node: NodeId) -> LookupFuture<'_>;
}

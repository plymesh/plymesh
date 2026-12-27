//! Codes that lead to a node, see [`Code`].

use std::time::Duration;

use plymesh_proto::Error;
use plymesh_proto::code::{Code, CodeRelay, MAX_DIRECT, MAX_RELAYS, Secret};
use plymesh_proto::control::Refusal;
use tokio::time::{Instant, timeout_at};

use crate::{Endpoint, InvalidAddr, NodeAddr, RelayAddr};

/// Where the node is that a code leads to.
impl TryFrom<&Code> for NodeAddr {
    type Error = InvalidAddr;

    fn try_from(code: &Code) -> Result<Self, InvalidAddr> {
        let mut addr = Self::new(code.node);
        for CodeRelay { node, hosts } in &code.relays {
            addr.relays.insert(format!("{node}@{}", hosts.join(",")).parse()?);
        }
        addr.direct.extend(&code.direct);
        Ok(addr)
    }
}

/// A relay that a code does not lead through, because it refuses this or does not answer.
pub type Unusable = (RelayAddr, Option<Refusal>);

impl Endpoint {
    /// Makes a code that leads to this node through these of its relays. Guests have to be
    /// allowed already, see [`allow_guests`](Self::allow_guests). It is up to the caller to check
    /// whether somebody who connects has the secret.
    ///
    /// Relays that do not say within `patience` that guests can come are not in the code, but in
    /// the other result. If none is left, the code has the addresses of this node instead, which
    /// may only be good for the same local network.
    pub async fn make_code(
        &self,
        secret: Secret,
        relays: impl IntoIterator<Item = RelayAddr>,
        patience: Duration,
    ) -> Result<(Code, Vec<Unusable>), Error> {
        let (mut code, mut unusable) = (Code::new(self.node_id(), secret), Vec::new());
        let end = Instant::now() + patience;
        for relay in relays {
            match timeout_at(end, self.guests_allowed(&relay.node)).await {
                Ok(Ok(())) => {
                    code.relays.push(CodeRelay { node: relay.node, hosts: relay.hosts });
                }
                Ok(Err(reason)) => unusable.push((relay, Some(reason))),
                Err(_) => unusable.push((relay, None)),
            }
        }
        code.relays.truncate(MAX_RELAYS);
        if code.relays.is_empty() {
            code.direct = self.addr().direct.into_iter().take(MAX_DIRECT).collect();
        }
        Ok((code, unusable))
    }
}

//! Authentication messages and what their signatures cover.

use crate::identity::{MLDSA_PK, MLDSA_SIG, NodeId, PublicKeys, SUITE, Signatures};
use crate::wire::{Reader, Writer};
use crate::{Error, params};

pub(crate) const VERSION: u16 = 0;
pub(crate) const MAX_AUTH: usize = 8 * 1024;
pub(crate) const MAX_ALPN: usize = 255;
pub(crate) const MAX_PARAMS: usize = 1024;

/// What a handshake is for. Signatures made for one purpose are invalid for any
/// other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Between two nodes.
    EndToEnd,
    /// Between a node and the relay it registers with.
    Relay,
}

impl Purpose {
    fn label(self) -> &'static [u8] {
        match self {
            Purpose::EndToEnd => b"plymesh-auth-e2e-v1",
            Purpose::Relay => b"plymesh-auth-relay-v1",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Initiator = 1,
    Responder = 2,
}

/// The responder's own situation when it answers. See
/// [`simultaneous`](crate::simultaneous).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standing {
    Idle = 0,
    /// It is also connecting to the initiator.
    Connecting = 1,
    /// It already has a session with the initiator.
    Connected = 2,
}

/// Values both sides obtain independently from the TLS connection.
#[derive(Clone)]
pub(crate) struct Channel {
    pub purpose: Purpose,
    pub binding: [u8; 32],
    pub kx_group: u16,
    pub cipher_suite: u16,
}

/// An authentication message without its signatures.
#[derive(Clone)]
pub(crate) struct Claims {
    pub role: Role,
    /// Always `Idle` from the initiator.
    pub standing: Standing,
    /// The node the initiator wants, or the initiator the responder verified.
    pub peer: NodeId,
    pub session_id: u64,
    pub reset_token: [u8; 16],
    pub params: Vec<u8>,
    pub alpn: Vec<u8>,
    pub keys: PublicKeys,
}

impl Claims {
    fn encode(&self) -> Writer {
        Writer::new()
            .u8(self.role as u8)
            .u16(VERSION)
            .u16(SUITE)
            .u8(self.standing as u8)
            .fixed(self.peer.as_bytes())
            .u64(self.session_id)
            .fixed(&self.reset_token)
            .var(&self.params)
            .var(&self.alpn)
            .fixed(&self.keys.ed25519)
            .fixed(&self.keys.mldsa)
    }

    /// `previous` is the hash of the initiator's message when the responder signs,
    /// and zero when the initiator signs.
    ///
    /// The initiator signs before it learns the responder's values, so its
    /// signature covers only its own. The responder's covers both.
    pub fn signed_content(&self, ch: &Channel, previous: &[u8; 32]) -> Vec<u8> {
        Writer::new()
            .var(ch.purpose.label())
            .fixed(&ch.binding)
            .u16(ch.kx_group)
            .u16(ch.cipher_suite)
            .fixed(self.keys.node_id().as_bytes())
            .fixed(previous)
            .fixed(&self.encode().finish())
            .finish()
    }

    pub fn seal(&self, sigs: &Signatures) -> Vec<u8> {
        self.encode().fixed(&sigs.ed25519).fixed(&sigs.mldsa).finish()
    }
}

pub(crate) fn decode(buf: &[u8], expected: Role) -> Result<(Claims, Signatures), Error> {
    let mut r = Reader::new(buf);
    if r.u8()? != expected as u8 {
        return Err(Error::Decode("unexpected role"));
    }
    if r.u16()? != VERSION {
        return Err(Error::Decode("unsupported version"));
    }
    if r.u16()? != SUITE {
        return Err(Error::Decode("unsupported suite"));
    }
    let standing = match (r.u8()?, expected) {
        (0, _) => Standing::Idle,
        (1, Role::Responder) => Standing::Connecting,
        (2, Role::Responder) => Standing::Connected,
        _ => return Err(Error::Decode("bad standing")),
    };
    let claims = Claims {
        role: expected,
        standing,
        peer: NodeId::from_bytes(r.array()?),
        session_id: r.u64()?,
        reset_token: r.array()?,
        params: r.var(MAX_PARAMS)?.to_vec(),
        alpn: r.var(MAX_ALPN)?.to_vec(),
        keys: PublicKeys { ed25519: r.array()?, mldsa: r.array::<MLDSA_PK>()? },
    };
    let sigs = Signatures { ed25519: r.array()?, mldsa: r.array::<MLDSA_SIG>()? };
    r.finish()?;
    params::check(&claims.params)?;
    Ok((claims, sigs))
}

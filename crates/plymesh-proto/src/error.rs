/// Why an operation failed. Reasons are for local use and are never sent to the
/// peer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// TLS refused the peer, including unsupported versions and key exchanges.
    Tls(String),
    /// TLS completed, but not with the parameters this protocol requires.
    Negotiation(&'static str),
    /// Malformed input.
    Decode(&'static str),
    /// Input or configuration exceeds a size limit.
    TooLarge,
    /// The peer wants to talk to a different node.
    WrongTarget,
    /// The peer is not the node we wanted to reach.
    PeerMismatch,
    /// The peer has the same identity as this node.
    SelfConnection,
    BadEd25519Signature,
    BadMlDsaSignature,
    /// The application declined a verified peer.
    Rejected,
    /// A packet failed authentication or used an unknown key.
    BadPacket,
    /// A packet was already received, or is too old to tell.
    Replayed,
    /// The operation needs a session or handshake that is no longer open.
    Closed,
    /// The session reached its maximum lifetime.
    Expired,
    /// The path was not opened on this session.
    UnknownPath,
    /// A certificate or revocation list is not acceptable.
    Certificate(crate::membership::Invalid),
    /// The cryptographic library failed.
    Crypto,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Tls(e) => write!(f, "TLS failed: {e}"),
            Error::Negotiation(e) => write!(f, "unacceptable parameters: {e}"),
            Error::Decode(e) => write!(f, "malformed input: {e}"),
            Error::TooLarge => f.write_str("size limit exceeded"),
            Error::WrongTarget => f.write_str("peer asked for a different node"),
            Error::PeerMismatch => f.write_str("connected to an unexpected node"),
            Error::SelfConnection => f.write_str("peer has this node's own identity"),
            Error::BadEd25519Signature => f.write_str("invalid Ed25519 signature"),
            Error::BadMlDsaSignature => f.write_str("invalid ML-DSA signature"),
            Error::Rejected => f.write_str("peer was not accepted"),
            Error::BadPacket => f.write_str("packet failed authentication"),
            Error::Replayed => f.write_str("packet was already received"),
            Error::Closed => f.write_str("already closed"),
            Error::Expired => f.write_str("session lifetime exceeded"),
            Error::UnknownPath => f.write_str("unknown path"),
            Error::Certificate(e) => write!(f, "certificate not acceptable: {e:?}"),
            Error::Crypto => f.write_str("cryptographic operation failed"),
        }
    }
}

impl std::error::Error for Error {}

impl From<rustls::Error> for Error {
    fn from(e: rustls::Error) -> Self {
        Error::Tls(e.to_string())
    }
}

impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Error::Crypto
    }
}

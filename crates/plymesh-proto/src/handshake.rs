//! The handshake state machine.
//!
//! ```text
//! I → R   TLS ClientHello
//! R → I   TLS ServerHello … Finished
//! I → R   TLS Finished, authentication message (Ed25519 + ML-DSA-65)
//! R → I   authentication message (Ed25519 + ML-DSA-65)
//! ```
//!
//! TLS 1.3 with X25519MLKEM768 only provides an encrypted channel to an unknown
//! party. Identities are proven inside it by signatures over a value exported
//! from that channel. Afterwards TLS is discarded and the
//! [`Session`] takes over.
//!
//! The initiator goes first, so probing a node does not reveal its identity.

use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::fill;
use rustls::Connection;

use crate::auth::{self, Channel, Claims, MAX_ALPN, MAX_AUTH, MAX_PARAMS, Role};
pub use crate::auth::{Purpose, Standing};
use crate::identity::{NodeId, SecretKey};
use crate::session::{self, Session};
use crate::tls::{self, TlsConfig};
use crate::wire::Writer;
use crate::{Error, Time, params};

/// Most bytes accepted from the peer in one handshake, including TLS overhead.
const MAX_RECEIVED: usize = 16 * 1024;

/// Settings shared by all handshakes of a node. Cheap to clone.
#[derive(Clone)]
pub struct Config {
    key: Arc<SecretKey>,
    tls: TlsConfig,
    purpose: Purpose,
    /// The first one is used for connecting, all for accepting.
    alpns: Arc<[Vec<u8>]>,
    params: Arc<[u8]>,
    session: session::Config,
}

impl Config {
    /// Both sides must use the same `alpn`, which names the application protocol.
    pub fn new(key: Arc<SecretKey>, purpose: Purpose, alpn: &[u8]) -> Result<Self, Error> {
        if alpn.len() > MAX_ALPN {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            key,
            tls: TlsConfig::new()?,
            purpose,
            alpns: [alpn.to_vec()].into(),
            params: Arc::default(),
            session: session::Config::default(),
        })
    }

    /// Accepts any of these application protocols.
    pub fn accepting(mut self, alpns: Vec<Vec<u8>>) -> Result<Self, Error> {
        if alpns.is_empty() || alpns.iter().any(|a| a.len() > MAX_ALPN) {
            return Err(Error::TooLarge);
        }
        self.alpns = alpns.into();
        Ok(self)
    }

    /// [`params`] delivered to the peer, encrypted and authenticated.
    pub fn with_params(mut self, params: &[u8]) -> Result<Self, Error> {
        params::check(params)?;
        if params.len() > MAX_PARAMS {
            return Err(Error::TooLarge);
        }
        self.params = params.into();
        Ok(self)
    }

    pub fn with_session(mut self, session: session::Config) -> Self {
        self.session = session;
        self
    }

    pub fn node_id(&self) -> NodeId {
        self.key.node_id()
    }

    #[cfg(test)]
    pub(crate) fn tls_mut(&mut self) -> &mut TlsConfig {
        &mut self.tls
    }

    #[cfg(test)]
    pub(crate) fn key(&self) -> &SecretKey {
        &self.key
    }
}

/// A completed handshake with a verified peer.
#[derive(Debug)]
pub struct Established {
    pub peer: NodeId,
    /// The application protocol.
    pub alpn: Vec<u8>,
    /// The responder's situation; only meaningful to the initiator.
    pub standing: Standing,
    /// Parameters the peer supplied with [`Config::with_params`].
    pub params: Vec<u8>,
    pub session: Session,
}

/// Whether to accept a verified initiator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Accept(Standing),
    Reject,
}

/// Called once per handshake, only with a verified identity, and with the application
/// protocol.
pub type Accept = Box<dyn FnOnce(&NodeId, &[u8]) -> Decision + Send>;

enum Mode {
    Initiator {
        target: NodeId,
        /// Own session ID and the hash of the message already sent.
        sent: Option<(u64, [u8; 32])>,
    },
    Responder {
        accept: Option<Accept>,
    },
}

#[cfg(test)]
pub(crate) type Tamper = Box<dyn FnMut(&mut Vec<u8>) + Send>;

/// One side of a handshake, exchanging an ordered stream of bytes. Use
/// [`Attempt`](crate::attempt::Attempt) or [`Listener`](crate::listener::Listener)
/// to run it over packets.
pub struct Handshake {
    cfg: Config,
    conn: Connection,
    mode: Mode,
    channel: Option<Channel>,
    plaintext: Vec<u8>,
    received: usize,
    closed: bool,
    /// Lets tests play a malicious peer by rewriting the message before sending.
    #[cfg(test)]
    pub(crate) tamper: Option<Tamper>,
    /// Lets tests play a responder that answers no matter who was asked for.
    #[cfg(test)]
    pub(crate) ignore_target: bool,
}

impl Handshake {
    pub fn initiator(cfg: Config, target: NodeId) -> Result<Self, Error> {
        if target == cfg.node_id() {
            return Err(Error::SelfConnection);
        }
        let conn = cfg.tls.initiator()?;
        Ok(Self::new(cfg, conn, Mode::Initiator { target, sent: None }))
    }

    pub fn responder(cfg: Config, accept: Accept) -> Result<Self, Error> {
        let conn = cfg.tls.responder()?;
        Ok(Self::new(cfg, conn, Mode::Responder { accept: Some(accept) }))
    }

    fn new(cfg: Config, conn: Connection, mode: Mode) -> Self {
        Self {
            cfg,
            conn,
            mode,
            channel: None,
            plaintext: Vec::new(),
            received: 0,
            closed: false,
            #[cfg(test)]
            tamper: None,
            #[cfg(test)]
            ignore_target: false,
        }
    }

    /// Takes the bytes to send to the peer.
    pub fn output(&mut self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            self.conn.write_tls(&mut out).map_err(|_| Error::Closed)?;
        }
        Ok(out)
    }

    /// Processes bytes from the peer. After `Some`, call [`output`](Self::output)
    /// one last time. After an error, send nothing: a failed peer is not told why.
    pub fn receive(&mut self, input: &[u8], now: Time) -> Result<Option<Established>, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let result = self.process(input, now);
        self.closed = !matches!(result, Ok(None));
        result
    }

    fn process(&mut self, mut input: &[u8], now: Time) -> Result<Option<Established>, Error> {
        self.received += input.len();
        if self.received > MAX_RECEIVED {
            return Err(Error::TooLarge);
        }
        while !input.is_empty() {
            if self.conn.read_tls(&mut input).map_err(|_| Error::TooLarge)? == 0 {
                return Err(Error::Closed);
            }
            self.conn.process_new_packets()?;
        }
        if self.conn.is_handshaking() {
            return Ok(None);
        }
        let channel = match &self.channel {
            Some(c) => c.clone(),
            None => {
                let c = tls::check(&self.conn, self.cfg.purpose)?;
                self.channel = Some(c.clone());
                if let Mode::Initiator { target, .. } = self.mode {
                    let alpn = self.cfg.alpns[0].clone();
                    let sent = self.send_auth(
                        &c,
                        Role::Initiator,
                        Standing::Idle,
                        target,
                        &alpn,
                        &[0; 32],
                    )?;
                    self.mode = Mode::Initiator { target, sent: Some(sent) };
                }
                c
            }
        };
        match self.read_auth()? {
            Some(msg) => self.finish(&channel, &msg, now).map(Some),
            None => Ok(None),
        }
    }

    fn send_auth(
        &mut self,
        channel: &Channel,
        role: Role,
        standing: Standing,
        peer: NodeId,
        alpn: &[u8],
        previous: &[u8; 32],
    ) -> Result<(u64, [u8; 32]), Error> {
        let session_id = random_u64()?;
        let claims = Claims {
            role,
            standing,
            peer,
            session_id,
            reset_token: self.cfg.key.reset_token(session_id),
            params: self.cfg.params.to_vec(),
            alpn: alpn.to_vec(),
            keys: self.cfg.key.public().clone(),
        };
        let sigs = self.cfg.key.sign(&claims.signed_content(channel, previous))?;
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut msg = claims.seal(&sigs);
        #[cfg(test)]
        if let Some(f) = &mut self.tamper {
            f(&mut msg);
        }
        let framed = Writer::new().var(&msg).finish();
        self.conn.writer().write_all(&framed).map_err(|_| Error::Closed)?;
        Ok((session_id, sha256(&msg)))
    }

    /// Returns the peer's length-prefixed message once all of it arrived.
    fn read_auth(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut chunk = [0; 2048];
        loop {
            match self.conn.reader().read(&mut chunk) {
                Ok(0) => return Err(Error::Closed),
                Ok(n) => self.plaintext.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return Err(Error::Closed),
            }
        }
        let Some((len, body)) = self.plaintext.split_first_chunk::<2>() else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes(*len));
        if len > MAX_AUTH {
            return Err(Error::TooLarge);
        }
        match body.len().cmp(&len) {
            std::cmp::Ordering::Less => Ok(None),
            std::cmp::Ordering::Equal => Ok(Some(body.to_vec())),
            std::cmp::Ordering::Greater => Err(Error::Decode("data after message")),
        }
    }

    fn finish(&mut self, channel: &Channel, msg: &[u8], now: Time) -> Result<Established, Error> {
        let me = self.cfg.node_id();
        let peer_role = match self.mode {
            Mode::Initiator { .. } => Role::Responder,
            Mode::Responder { .. } => Role::Initiator,
        };
        let (claims, sigs) = auth::decode(msg, peer_role)?;
        #[cfg(test)]
        let addressed = claims.peer == me || self.ignore_target;
        #[cfg(not(test))]
        let addressed = claims.peer == me;
        // Checked before the signatures because it is much cheaper.
        if !addressed {
            return Err(Error::WrongTarget);
        }
        let peer = claims.keys.node_id();
        if peer == me {
            return Err(Error::SelfConnection);
        }
        let acceptable = match self.mode {
            Mode::Initiator { .. } => &self.cfg.alpns[..1],
            Mode::Responder { .. } => &self.cfg.alpns[..],
        };
        if !acceptable.contains(&claims.alpn) {
            return Err(Error::Negotiation("application protocol differs"));
        }

        let received = sha256(msg);
        let (role, local_id, first, second) = match &mut self.mode {
            Mode::Initiator { target, sent } => {
                if peer != *target {
                    return Err(Error::PeerMismatch);
                }
                let (id, sent) = sent.ok_or(Error::Closed)?;
                claims.keys.verify(&claims.signed_content(channel, &sent), &sigs)?;
                (Role::Initiator, id, sent, received)
            }
            Mode::Responder { accept } => {
                claims.keys.verify(&claims.signed_content(channel, &[0; 32]), &sigs)?;
                let accept = accept.take().ok_or(Error::Closed)?;
                let Decision::Accept(standing) = accept(&peer, &claims.alpn) else {
                    return Err(Error::Rejected);
                };
                let (id, sent) = self.send_auth(
                    channel,
                    Role::Responder,
                    standing,
                    peer,
                    &claims.alpn,
                    &received,
                )?;
                (Role::Responder, id, received, sent)
            }
        };
        let session = Session::new(
            session::Setup {
                config: self.cfg.session,
                // Different views of the messages yield different keys.
                transcript: sha256(&[first, second].concat()),
                master: tls::master(&self.conn)?,
                cipher_suite: channel.cipher_suite,
                role,
                local_id,
                peer_id: claims.session_id,
                peer_reset_token: claims.reset_token,
            },
            now,
        )?;
        let Claims { standing, params, alpn, .. } = claims;
        Ok(Established { peer, alpn, standing, params, session })
    }
}

/// A number nobody can predict. Never zero, which some fields reserve for "unknown".
pub fn random_u64() -> Result<u64, Error> {
    let mut b = [0; 8];
    fill(&mut b)?;
    Ok(u64::from_be_bytes(b).max(1))
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().expect("SHA-256 is 32 bytes")
}

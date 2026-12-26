//! An established session: encrypted packets over any number of paths.
//!
//! # Keys
//!
//! Every packet names its key by *generation* and *step*.
//!
//! - A new **step** is derived by hashing, by the sender alone, after a fixed
//!   number of packets. It keeps each key within its safe usage limit.
//! - A new **generation** mixes in a fresh X25519 + ML-KEM-768 exchange. The
//!   initiator starts one periodically. Whoever learns the keys of one generation
//!   by a temporary compromise loses access with the next.
//!
//! The responder keeps sending with the old generation until it receives a packet
//! of the new one, so neither side ever sends what the other cannot read. Old keys
//! stay usable for receiving for a short time, for packets on slower paths.
//!
//! # Nonces
//!
//! Path numbers are never reused within a session and packet numbers never within
//! a path, so the pair is unique under every key.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::time::Duration;

use aws_lc_rs::aead::{
    AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use aws_lc_rs::agreement::{self, X25519};
use aws_lc_rs::hkdf::{HKDF_SHA384, KeyType, Prk, Salt};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use zeroize::Zeroizing;

use crate::auth::Role;
use crate::handshake::sha256;
use crate::packet::{DATA_HEADER, DataHeader, MAX_PACKET, Reset, TAG};
use crate::replay::{Filter, MAX_PATHS};
use crate::wire::{Reader, Writer};
use crate::{Error, Time};

/// Most application bytes in one packet.
pub const MAX_PAYLOAD: usize = MAX_PACKET - DATA_HEADER - TAG - 1;

/// How long replaced keys remain usable for receiving.
const DRAIN: Duration = Duration::from_secs(10);
/// Interval for repeating unanswered control messages.
const RESEND: Duration = Duration::from_millis(500);
/// Steps a receiver may skip when all packets of a step were lost.
const MAX_SKIP: u8 = 4;
/// Forgery attempts tolerated per session: the ChaCha20-Poly1305 integrity limit
/// of RFC 9001, which is stricter than the one for AES-GCM.
const MAX_FAILURES: u64 = 1 << 36;
/// AES-GCM confidentiality limit of RFC 9001.
const MAX_PACKETS_PER_KEY: u64 = 1 << 23;
const MIN_PACKETS_PER_KEY: u64 = 1 << 16;

const X25519_LEN: usize = 32;
const KEM_PK: usize = 1184;
const KEM_CT: usize = 1088;
const REKEY_INIT: usize = X25519_LEN + KEM_PK;
const REKEY_PART: usize = REKEY_INIT / 2;

/// Limits after which keys and sessions are replaced.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    packets_per_key: u64,
    rekey_interval: Duration,
    lifetime: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            packets_per_key: 1 << 22,
            rekey_interval: Duration::from_secs(60 * 60),
            lifetime: Duration::from_secs(24 * 60 * 60),
        }
    }
}

impl Config {
    /// Packets encrypted before switching to the next key, from 2^16 to 2^23.
    pub fn with_packets_per_key(mut self, packets: u64) -> Self {
        self.packets_per_key = packets.clamp(MIN_PACKETS_PER_KEY, MAX_PACKETS_PER_KEY);
        self
    }

    /// Time between post-quantum key exchanges, at least one minute. Only the
    /// initiator's setting matters.
    pub fn with_rekey_interval(mut self, interval: Duration) -> Self {
        self.rekey_interval = interval.max(Duration::from_secs(60));
        self
    }

    /// Maximum age of a session. A new handshake is then required, which gives the
    /// application a chance to reject peers it no longer trusts.
    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    #[cfg(test)]
    pub(crate) fn for_test(packets_per_key: u64, rekey_interval: Duration) -> Self {
        Self { packets_per_key, rekey_interval, ..Self::default() }
    }
}

/// A sending path. Numbers are unique for the whole session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PathId(u32);

impl PathId {
    /// As [`Received::path`] shows it to the peer.
    pub fn get(self) -> u32 {
        self.0
    }
}

/// Notices repeated until the peer acknowledges them. See
/// [`simultaneous`](crate::simultaneous).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Signal {
    /// The initiator finished the handshake and uses this session.
    Open = 0,
    /// The peer may use this session, which it had put on hold.
    Promote = 1,
}

/// What a received packet contained.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// Application data.
    Data(Vec<u8>),
    /// Reported once, even if the peer repeats it.
    Signal(Signal),
    /// The peer closed the session, with an application-defined code.
    Closed(u16),
    /// Handled internally. [`Session::poll`] may have something to send.
    None,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Received {
    /// The sender's path and packet number, for acknowledgements.
    pub path: u32,
    pub number: u64,
    pub event: Event,
}

pub(crate) type Secret = Zeroizing<[u8; 48]>;

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand<const N: usize>(secret: &Secret, label: &[u8]) -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0; N]);
    Prk::new_less_safe(HKDF_SHA384, &secret[..])
        .expand(&[b"plymesh v0 ", label], Len(N))?
        .fill(&mut out[..])?;
    Ok(out)
}

fn extract(salt: &[u8], input: &[u8]) -> Result<Secret, Error> {
    let mut out = Zeroizing::new([0; 48]);
    Salt::new(HKDF_SHA384, salt)
        .extract(input)
        .expand(&[b"plymesh v0 root"], Len(48))?
        .fill(&mut out[..])?;
    Ok(out)
}

/// Combines everything the next generation depends on. An attacker has to know all
/// three secrets to learn it.
pub(crate) fn next_root(
    rekey: &Secret,
    kem_secret: &[u8],
    x25519_secret: &[u8],
    transcript: &[u8; 32],
) -> Result<Secret, Error> {
    let input = Zeroizing::new([kem_secret, x25519_secret, transcript].concat());
    extract(&rekey[..], &input)
}

/// The key of one step in one direction.
struct Key {
    aead: LessSafeKey,
    iv: [u8; 12],
}

impl Key {
    /// Also returns the secret of the following step.
    fn derive(alg: &'static Algorithm, secret: &Secret) -> Result<(Self, Secret), Error> {
        let key = expand::<32>(secret, b"key")?;
        let aead = LessSafeKey::new(UnboundKey::new(alg, &key[..])?);
        let iv = *expand::<12>(secret, b"iv")?;
        Ok((Self { aead, iv }, expand(secret, b"next step")?))
    }

    fn nonce(&self, path: u32, number: u64) -> Nonce {
        let mut n = self.iv;
        let input = path.to_be_bytes().into_iter().chain(number.to_be_bytes());
        n.iter_mut().zip(input).for_each(|(a, b)| *a ^= b);
        Nonce::assume_unique_for_key(n)
    }
}

/// Secrets a generation starts from. The root itself is not kept, so the secret
/// for the next generation does not reveal the keys of this one.
struct Generation {
    initiator: Secret,
    responder: Secret,
    rekey: Secret,
}

impl Generation {
    fn new(root: &Secret) -> Result<Self, Error> {
        Ok(Self {
            initiator: expand(root, b"initiator")?,
            responder: expand(root, b"responder")?,
            rekey: expand(root, b"rekey")?,
        })
    }
}

struct SendChain {
    generation: u64,
    step: u64,
    key: Key,
    next: Secret,
    used: u64,
}

impl SendChain {
    fn new(alg: &'static Algorithm, generation: u64, secret: &Secret) -> Result<Self, Error> {
        let (key, next) = Key::derive(alg, secret)?;
        Ok(Self { generation, step: 0, key, next, used: 0 })
    }
}

struct RecvStep {
    step: u64,
    key: Key,
    expires: Option<Time>,
}

struct RecvChain {
    generation: u64,
    steps: VecDeque<RecvStep>,
    /// Secret of the step after the newest one.
    next: Secret,
    expires: Option<Time>,
}

impl RecvChain {
    fn new(alg: &'static Algorithm, generation: u64, secret: &Secret) -> Result<Self, Error> {
        let (key, next) = Key::derive(alg, secret)?;
        let steps = VecDeque::from([RecvStep { step: 0, key, expires: None }]);
        Ok(Self { generation, steps, next, expires: None })
    }

    fn newest(&self) -> u64 {
        self.steps.back().map_or(0, |s| s.step)
    }

    /// Decrypts with the step whose low bits are `step`, moving on to it if it is
    /// new and the packet proves authentic.
    fn open(
        &mut self,
        alg: &'static Algorithm,
        h: &DataHeader,
        aad: &[u8],
        body: &mut Vec<u8>,
        now: Time,
    ) -> Result<(), Error> {
        let mut decrypt = |key: &Key| -> Result<(), Error> {
            let nonce = key.nonce(h.path, h.number);
            let len = key
                .aead
                .open_in_place(nonce, Aad::from(aad), body)
                .map_err(|_| Error::BadPacket)?
                .len();
            body.truncate(len);
            Ok(())
        };
        if let Some(s) = self.steps.iter().rev().find(|s| s.step as u8 == h.step) {
            return decrypt(&s.key);
        }
        let ahead = h.step.wrapping_sub(self.newest() as u8);
        if ahead > MAX_SKIP {
            return Err(Error::BadPacket);
        }
        let mut fresh = Vec::new();
        let mut next = self.next.clone();
        for i in 1..=u64::from(ahead) {
            let (key, following) = Key::derive(alg, &next)?;
            next = following;
            fresh.push(RecvStep { step: self.newest() + i, key, expires: None });
        }
        decrypt(&fresh.last().ok_or(Error::BadPacket)?.key)?;
        self.next = next;
        self.steps.extend(fresh);
        let newest = self.newest();
        for s in self.steps.iter_mut().filter(|s| s.step != newest) {
            s.expires.get_or_insert(now + DRAIN);
        }
        Ok(())
    }
}

mod code {
    pub const SIGNAL: u8 = 1;
    pub const SIGNAL_ACK: u8 = 2;
    pub const CLOSE: u8 = 3;
    pub const REKEY_INIT: u8 = 4;
    pub const REKEY_REPLY: u8 = 5;
    pub const REKEY_DONE: u8 = 6;
    pub const REKEY_DONE_ACK: u8 = 7;
}

const APPLICATION: u8 = 0;
const CONTROL: u8 = 1;

/// The initiator's unfinished key exchange.
struct Rekeying {
    x25519: agreement::PrivateKey,
    kem: DecapsulationKey,
    init: Vec<u8>,
    due: [Time; 2],
}

/// The responder's side of a key exchange, until the initiator uses the result.
struct Answered {
    reply: Vec<u8>,
    send: SendChain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    /// We closed; repeat that to a peer that keeps sending, ever more rarely.
    Closing {
        code: u16,
        received: u32,
        due: bool,
    },
    Closed,
}

pub(crate) struct Setup {
    pub config: Config,
    pub transcript: [u8; 32],
    pub master: Zeroizing<[u8; 32]>,
    pub cipher_suite: u16,
    pub role: Role,
    pub local_id: u64,
    pub peer_id: u64,
    pub peer_reset_token: [u8; 16],
}

/// One end of an encrypted session. Performs no I/O.
pub struct Session {
    config: Config,
    alg: &'static Algorithm,
    role: Role,
    local_id: u64,
    peer_id: u64,
    peer_reset_token: [u8; 16],
    /// Set once the peer certainly has this session: our next packet number on each
    /// path at that time. An initiator still waiting for the end of the handshake
    /// does not know the session yet, and answers earlier packets with a reset.
    confirmed: Option<HashMap<PathId, u64>>,
    state: State,
    expires: Time,

    send: SendChain,
    /// Newest last. More than one only while an old generation drains.
    recv: Vec<RecvChain>,
    rekey: Secret,
    generation_started: Time,
    rekeying: Option<Rekeying>,
    /// Halves of the peer's key exchange message received so far.
    partial: [Option<Vec<u8>>; 2],
    answered: Option<Answered>,
    /// When to tell the responder again that we switched to the new generation.
    announce: Option<Time>,

    next_path: u32,
    paths: HashMap<PathId, u64>,
    replay: Filter,
    failures: u64,

    signals: [Option<Time>; 2],
    seen: [bool; 2],
    queue: VecDeque<Vec<u8>>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("local_id", &self.local_id)
            .field("peer_id", &self.peer_id)
            .field("state", &self.state)
            .field("generation", &self.send.generation)
            .finish_non_exhaustive()
    }
}

/// The session a packet is addressed to, by the ID its receiver chose.
pub fn destination(packet: &[u8]) -> Option<u64> {
    DataHeader::decode(packet).ok().map(|(h, ..)| h.session)
}

impl Session {
    pub(crate) fn new(s: Setup, now: Time) -> Result<Self, Error> {
        let alg = match s.cipher_suite {
            0x1302 => &AES_256_GCM,
            0x1303 => &CHACHA20_POLY1305,
            _ => return Err(Error::Negotiation("unexpected cipher suite")),
        };
        let first = Generation::new(&extract(&s.transcript, &s.master[..])?)?;
        let (send, recv) = match s.role {
            Role::Initiator => (&first.initiator, &first.responder),
            Role::Responder => (&first.responder, &first.initiator),
        };
        Ok(Self {
            config: s.config,
            alg,
            role: s.role,
            local_id: s.local_id,
            peer_id: s.peer_id,
            peer_reset_token: s.peer_reset_token,
            confirmed: (s.role == Role::Initiator).then(HashMap::new),
            state: State::Open,
            expires: now + s.config.lifetime,
            send: SendChain::new(alg, 0, send)?,
            recv: vec![RecvChain::new(alg, 0, recv)?],
            rekey: first.rekey,
            generation_started: now,
            rekeying: None,
            partial: [None, None],
            answered: None,
            announce: None,
            next_path: 0,
            paths: HashMap::new(),
            replay: Filter::default(),
            failures: 0,
            signals: [None; 2],
            seen: [false; 2],
            queue: VecDeque::new(),
        })
    }

    /// The ID that packets for this end carry. See [`destination`].
    pub fn local_id(&self) -> u64 {
        self.local_id
    }

    /// True once either side closed or reset the session, or it expired.
    pub fn is_closed(&self, now: Time) -> bool {
        self.state != State::Open || now >= self.expires
    }

    /// Completed key exchanges after the handshake.
    pub fn generation(&self) -> u64 {
        self.send.generation
    }

    /// Starts sending on a new path. Up to 64 can be open at a time.
    pub fn open_path(&mut self) -> Result<PathId, Error> {
        if self.paths.len() == MAX_PATHS {
            return Err(Error::TooLarge);
        }
        let id = PathId(self.next_path);
        self.next_path = self.next_path.checked_add(1).ok_or(Error::TooLarge)?;
        self.paths.insert(id, 0);
        Ok(id)
    }

    /// Stops sending on a path. Its number is not used again.
    pub fn close_path(&mut self, path: PathId) {
        self.paths.remove(&path);
    }

    /// The number the next packet on a path will have, or `None` if it is not open.
    pub fn next_number(&self, path: PathId) -> Option<u64> {
        self.paths.get(&path).copied()
    }

    /// Encrypts application data of at most [`MAX_PAYLOAD`] bytes.
    pub fn seal(&mut self, path: PathId, data: &[u8], now: Time) -> Result<Vec<u8>, Error> {
        if self.state != State::Open {
            return Err(Error::Closed);
        }
        self.seal_content(path, APPLICATION, data, now)
    }

    fn seal_content(
        &mut self,
        path: PathId,
        kind: u8,
        content: &[u8],
        now: Time,
    ) -> Result<Vec<u8>, Error> {
        if now >= self.expires {
            return Err(Error::Expired);
        }
        if content.len() > MAX_PAYLOAD {
            return Err(Error::TooLarge);
        }
        let counter = self.paths.get_mut(&path).ok_or(Error::UnknownPath)?;
        let number = *counter;
        *counter = number.checked_add(1).ok_or(Error::Expired)?;

        if self.send.used >= self.config.packets_per_key {
            let (key, next) = Key::derive(self.alg, &self.send.next)?;
            self.send.key = key;
            self.send.next = next;
            self.send.step += 1;
            self.send.used = 0;
        }
        self.send.used += 1;
        let mut out = DataHeader {
            session: self.peer_id,
            generation: self.send.generation as u8,
            step: self.send.step as u8,
            path: path.0,
            number,
        }
        .encode(1 + content.len() + TAG);
        let header = out.len();
        out.push(kind);
        out.extend_from_slice(content);
        let nonce = self.send.key.nonce(path.0, number);
        let (aad, body) = out.split_at_mut(header);
        let tag = self.send.key.aead.seal_in_place_separate_tag(nonce, Aad::from(&*aad), body)?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Decrypts and processes a packet. Errors other than [`Error::Closed`] and
    /// [`Error::Expired`] concern only this packet, which should be dropped.
    pub fn open(&mut self, packet: &[u8], now: Time) -> Result<Received, Error> {
        if self.state == State::Closed {
            return Err(Error::Closed);
        }
        if now >= self.expires {
            return Err(Error::Expired);
        }
        let (h, aad, body) = DataHeader::decode(packet)?;
        if h.session != self.local_id {
            return Err(Error::BadPacket);
        }
        self.replay.check(h.path, h.number)?;
        self.drop_expired_keys(now);

        let chain = self
            .recv
            .iter_mut()
            .find(|c| c.generation as u8 == h.generation)
            .ok_or(Error::BadPacket)?;
        let generation = chain.generation;
        let mut body = body.to_vec();
        if let Err(e) = chain.open(self.alg, &h, aad, &mut body, now) {
            self.failures += 1;
            if self.failures >= MAX_FAILURES {
                self.state = State::Closed;
            }
            return Err(e);
        }
        self.replay.insert(h.path, h.number);
        if self.confirmed.is_none() {
            self.confirmed = Some(self.paths.clone());
        }
        self.on_generation(generation, now);

        let event = self.process(body, now)?;
        Ok(Received { path: h.path, number: h.number, event })
    }

    fn drop_expired_keys(&mut self, now: Time) {
        let live = |expires: Option<Time>| expires.is_none_or(|at| now < at);
        self.recv.retain(|c| live(c.expires));
        for c in &mut self.recv {
            c.steps.retain(|s| live(s.expires));
        }
    }

    /// An authentic packet of the newest generation shows that the peer has moved
    /// on to it.
    fn on_generation(&mut self, generation: u64, now: Time) {
        let Some((newest, old)) = self.recv.split_last_mut() else { return };
        if newest.generation != generation {
            return;
        }
        for c in old {
            c.expires.get_or_insert(now + DRAIN);
        }
        self.announce = None;
        if let Some(a) = self.answered.take() {
            self.send = a.send;
            self.generation_started = now;
        }
    }

    fn process(&mut self, mut body: Vec<u8>, now: Time) -> Result<Event, Error> {
        let (kind, content) = body.split_first().ok_or(Error::Decode("empty packet"))?;
        if let State::Closing { received, due, .. } = &mut self.state {
            *received += 1;
            *due |= received.is_power_of_two();
            // Only a crossing close still matters.
            if *kind != CONTROL || content.first() != Some(&code::CLOSE) {
                return Ok(Event::None);
            }
        }
        match *kind {
            APPLICATION => {
                body.remove(0);
                Ok(Event::Data(body))
            }
            CONTROL => self.on_control(content, now),
            // Leaves room for extensions.
            _ => Ok(Event::None),
        }
    }

    fn on_control(&mut self, content: &[u8], now: Time) -> Result<Event, Error> {
        let mut r = Reader::new(content);
        match r.u8()? {
            code::SIGNAL => {
                let signal = decode_signal(r.u8()?)?;
                r.finish()?;
                self.enqueue(vec![code::SIGNAL_ACK, signal as u8]);
                if !std::mem::replace(&mut self.seen[signal as usize], true) {
                    return Ok(Event::Signal(signal));
                }
            }
            code::SIGNAL_ACK => {
                let signal = decode_signal(r.u8()?)?;
                self.signals[signal as usize] = None;
            }
            code::CLOSE => {
                let code = r.u16()?;
                r.finish()?;
                self.state = State::Closed;
                return Ok(Event::Closed(code));
            }
            code::REKEY_INIT if self.role == Role::Responder => {
                let (generation, part) = (r.u64()?, usize::from(r.u8()?));
                self.on_rekey_init(generation, part, r.rest(), now)?;
            }
            code::REKEY_REPLY if self.role == Role::Initiator => {
                let generation = r.u64()?;
                self.on_rekey_reply(generation, r.rest(), now)?;
            }
            // Receiving it was enough to switch; answer so that the peer notices.
            code::REKEY_DONE => self.enqueue(vec![code::REKEY_DONE_ACK]),
            _ => {}
        }
        Ok(Event::None)
    }

    /// The peer repeats whatever is dropped here.
    fn enqueue(&mut self, msg: Vec<u8>) {
        if self.queue.len() < 16 && !self.queue.contains(&msg) {
            self.queue.push_back(msg);
        }
    }

    fn newest_generation(&self) -> u64 {
        self.recv.last().map_or(0, |c| c.generation)
    }

    fn start_rekey(&mut self, now: Time) -> Result<(), Error> {
        let x25519 = agreement::PrivateKey::generate(&X25519)?;
        let kem = DecapsulationKey::generate(&ML_KEM_768)?;
        let mut init = x25519.compute_public_key()?.as_ref().to_vec();
        init.extend_from_slice(kem.encapsulation_key()?.key_bytes()?.as_ref());
        if init.len() != REKEY_INIT {
            return Err(Error::Crypto);
        }
        self.rekeying = Some(Rekeying { x25519, kem, init, due: [now; 2] });
        Ok(())
    }

    fn on_rekey_init(
        &mut self,
        generation: u64,
        part: usize,
        data: &[u8],
        now: Time,
    ) -> Result<(), Error> {
        if part >= 2 || data.len() != REKEY_PART {
            return Err(Error::Decode("bad key exchange part"));
        }
        if let Some(a) = &self.answered {
            // Our reply got lost.
            if generation == self.newest_generation() && part == 1 {
                let msg = rekey_reply(generation, &a.reply);
                self.enqueue(msg);
            }
            return Ok(());
        }
        self.drop_expired_keys(now);
        if generation != self.newest_generation() + 1 || self.recv.len() != 1 {
            return Ok(());
        }
        self.partial[part] = Some(data.to_vec());
        let [Some(a), Some(b)] = &self.partial else {
            return Ok(());
        };
        let init = [&a[..], b].concat();
        self.partial = [None, None];

        let (peer_x25519, peer_kem) = init.split_at(X25519_LEN);
        let x25519 = agreement::PrivateKey::generate(&X25519)?;
        let kem = EncapsulationKey::new(&ML_KEM_768, peer_kem)
            .map_err(|_| Error::Decode("bad ML-KEM key"))?;
        let (ciphertext, kem_secret) = kem.encapsulate()?;
        let mut reply = x25519.compute_public_key()?.as_ref().to_vec();
        reply.extend_from_slice(ciphertext.as_ref());
        let next = self.mix(&x25519, peer_x25519, kem_secret.as_ref(), &init, &reply)?;

        let recv = RecvChain::new(self.alg, generation, &next.initiator)?;
        let send = SendChain::new(self.alg, generation, &next.responder)?;
        self.recv.push(recv);
        self.rekey = next.rekey;
        self.enqueue(rekey_reply(generation, &reply));
        self.answered = Some(Answered { reply, send });
        Ok(())
    }

    fn on_rekey_reply(&mut self, generation: u64, reply: &[u8], now: Time) -> Result<(), Error> {
        if generation != self.newest_generation() + 1 {
            return Ok(());
        }
        let Some(r) = &self.rekeying else { return Ok(()) };
        if reply.len() != X25519_LEN + KEM_CT {
            return Err(Error::Decode("bad key exchange reply"));
        }
        let (peer_x25519, ciphertext) = reply.split_at(X25519_LEN);
        let kem_secret = r.kem.decapsulate(Ciphertext::from(ciphertext))?;
        let next = self.mix(&r.x25519, peer_x25519, kem_secret.as_ref(), &r.init, reply)?;

        self.recv.push(RecvChain::new(self.alg, generation, &next.responder)?);
        self.send = SendChain::new(self.alg, generation, &next.initiator)?;
        self.rekey = next.rekey;
        self.rekeying = None;
        self.generation_started = now;
        self.announce = Some(now);
        Ok(())
    }

    fn mix(
        &self,
        x25519: &agreement::PrivateKey,
        peer_x25519: &[u8],
        kem_secret: &[u8],
        init: &[u8],
        reply: &[u8],
    ) -> Result<Generation, Error> {
        let peer = agreement::UnparsedPublicKey::new(&X25519, peer_x25519);
        agreement::agree(x25519, peer, Error::Crypto, |x25519_secret| {
            let transcript = sha256(&[init, reply].concat());
            let root = next_root(&self.rekey, kem_secret, x25519_secret, &transcript)?;
            Generation::new(&root)
        })
    }

    /// Repeats `signal` until the peer acknowledges it.
    pub fn signal(&mut self, signal: Signal, now: Time) {
        self.signals[signal as usize] = Some(now);
    }

    /// Closes the session and tells the peer. Keep the session for a few seconds
    /// afterwards, so that it can repeat the notice if it got lost.
    pub fn close(&mut self, code: u16) {
        if self.state == State::Open {
            self.state = State::Closing { code, received: 0, due: true };
        }
    }

    /// Handles a [reset](crate::listener::reset). Returns whether it was genuine
    /// and closed this session.
    ///
    /// Resets caused by packets we sent before the peer first used the session have
    /// no effect, however late they arrive. The peer may have sent them only because
    /// its side of the handshake was not finished.
    pub fn on_reset(&mut self, packet: &[u8]) -> bool {
        let Ok(r) = Reset::decode(packet) else { return false };
        let relevant = r.session == self.peer_id
            && self
                .confirmed
                .as_ref()
                .is_some_and(|sent| r.number >= sent.get(&PathId(r.path)).copied().unwrap_or(0));
        let genuine = relevant && r.verify(&self.peer_reset_token);
        if genuine {
            self.state = State::Closed;
        }
        genuine
    }

    /// Next control packet to send, on a path of the caller's choice. Call until it
    /// returns `None`, after every [`open`](Self::open) and at
    /// [`next_wakeup`](Self::next_wakeup).
    pub fn poll(&mut self, path: PathId, now: Time) -> Result<Option<Vec<u8>>, Error> {
        if now >= self.expires {
            return Ok(None);
        }
        match self.next_control(now)? {
            Some(msg) => self.seal_content(path, CONTROL, &msg, now).map(Some),
            None => Ok(None),
        }
    }

    fn next_control(&mut self, now: Time) -> Result<Option<Vec<u8>>, Error> {
        match &mut self.state {
            State::Closed => return Ok(None),
            State::Closing { code, due, .. } => {
                let msg = Writer::new().u8(code::CLOSE).u16(*code).finish();
                return Ok(std::mem::take(due).then_some(msg));
            }
            State::Open => {}
        }
        if let Some(msg) = self.queue.pop_front() {
            return Ok(Some(msg));
        }
        for (i, due) in self.signals.iter_mut().enumerate() {
            if due.is_some_and(|at| now >= at) {
                *due = Some(now + RESEND);
                return Ok(Some(vec![code::SIGNAL, i as u8]));
            }
        }
        if self.announce.is_some_and(|at| now >= at) {
            self.announce = Some(now + RESEND);
            return Ok(Some(vec![code::REKEY_DONE]));
        }
        self.drop_expired_keys(now);
        if self.rekey_due().is_some_and(|at| now >= at) && self.recv.len() == 1 {
            self.start_rekey(now)?;
        }
        let generation = self.newest_generation() + 1;
        if let Some(r) = &mut self.rekeying
            && let Some(part) = r.due.iter().position(|at| now >= *at)
        {
            r.due[part] = now + RESEND;
            let data = &r.init[part * REKEY_PART..][..REKEY_PART];
            let msg = Writer::new().u8(code::REKEY_INIT).u64(generation).u8(part as u8).fixed(data);
            return Ok(Some(msg.finish()));
        }
        Ok(None)
    }

    /// When the next generation should start, if this side is to start it.
    fn rekey_due(&self) -> Option<Time> {
        let ours = self.role == Role::Initiator && self.rekeying.is_none();
        let drained = self.recv.iter().filter_map(|c| c.expires).max().unwrap_or_default();
        (ours && self.announce.is_none())
            .then(|| (self.generation_started + self.config.rekey_interval).max(drained))
    }

    /// When to call [`poll`](Self::poll) next. A time in the past means now; `None`
    /// means only after receiving a packet.
    pub fn next_wakeup(&self) -> Option<Time> {
        let at = match self.state {
            State::Closed => None,
            State::Closing { due, .. } => due.then_some(Time::ZERO),
            State::Open if !self.queue.is_empty() => Some(Time::ZERO),
            State::Open => self
                .signals
                .iter()
                .copied()
                .flatten()
                .chain(self.announce)
                .chain(self.rekey_due())
                .chain(self.rekeying.iter().flat_map(|r| r.due))
                .min(),
        };
        at.filter(|at| *at < self.expires)
    }
}

fn rekey_reply(generation: u64, reply: &[u8]) -> Vec<u8> {
    Writer::new().u8(code::REKEY_REPLY).u64(generation).fixed(reply).finish()
}

fn decode_signal(v: u8) -> Result<Signal, Error> {
    match v {
        0 => Ok(Signal::Open),
        1 => Ok(Signal::Promote),
        _ => Err(Error::Decode("unknown signal")),
    }
}

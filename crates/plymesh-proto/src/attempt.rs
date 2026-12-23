//! Carries one [`Handshake`] over a path that may lose, duplicate and reorder
//! packets.

use std::time::Duration;

use crate::handshake::{Config, Established, Handshake, random_u64};
use crate::identity::NodeId;
use crate::packet::{HandshakePacket, Kind, MAX_FRAGMENT};
use crate::{Error, Time};

/// Identifies a handshake attempt; random, chosen by the initiator.
pub type AttemptId = u64;

/// Time after which an attempt is given up.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// Fragments per direction, about 18 KB.
const MAX_FRAGMENTS: usize = 16;
/// Fragments stored for an unverified address: enough for a ClientHello.
pub(crate) const MAX_UNVERIFIED_FRAGMENTS: usize = 2;
/// Bytes sent to an unverified address, relative to those received from it.
const AMPLIFICATION: usize = 3;
const MAX_COOKIES: u8 = 3;

const INITIAL_RTO: Duration = Duration::from_millis(300);
const MIN_RTO: Duration = Duration::from_millis(100);
const MAX_RTO: Duration = Duration::from_secs(1);

struct Outgoing {
    data: Vec<u8>,
    due: bool,
    acked: bool,
    sent: Option<Time>,
    resent: bool,
}

/// One side of a handshake on a packet path. Performs no I/O.
pub struct Attempt {
    handshake: Handshake,
    initiator: bool,
    id: AttemptId,
    token: u64,
    cookie: Vec<u8>,
    cookies_seen: u8,

    outgoing: Vec<Outgoing>,
    incoming: Vec<Option<Vec<u8>>>,
    next_incoming: usize,
    ack_due: bool,

    /// Whether the peer's address is known to be genuine.
    verified: bool,
    bytes_received: usize,
    bytes_sent: usize,

    rto: Duration,
    backoff: u32,
    timer: Option<Time>,
    started: Time,
    done: bool,
    failed: bool,
}

impl Attempt {
    /// Starts connecting to `target`.
    pub fn connect(cfg: Config, target: NodeId, now: Time) -> Result<Self, Error> {
        let mut a = Self::new(Handshake::initiator(cfg, target)?, true, random_u64()?, 0, now);
        a.verified = true;
        a.queue_output()?;
        Ok(a)
    }

    pub(crate) fn respond(
        handshake: Handshake,
        id: AttemptId,
        verified: bool,
        now: Time,
    ) -> Result<Self, Error> {
        let mut a = Self::new(handshake, false, id, random_u64()?, now);
        a.verified = verified;
        Ok(a)
    }

    fn new(handshake: Handshake, initiator: bool, id: AttemptId, token: u64, now: Time) -> Self {
        Self {
            handshake,
            initiator,
            id,
            token,
            cookie: Vec::new(),
            cookies_seen: 0,
            outgoing: Vec::new(),
            incoming: vec![None; MAX_FRAGMENTS],
            next_incoming: 0,
            ack_due: false,
            verified: false,
            bytes_received: 0,
            bytes_sent: 0,
            rto: INITIAL_RTO,
            backoff: 0,
            timer: None,
            started: now,
            done: false,
            failed: false,
        }
    }

    pub fn id(&self) -> AttemptId {
        self.id
    }

    /// The handshake completed. Keep the attempt until it expires, so that it can
    /// repeat acknowledgements the peer is missing.
    pub fn is_done(&self) -> bool {
        self.done
    }

    pub fn is_expired(&self, now: Time) -> bool {
        self.failed || now >= self.started + TIMEOUT
    }

    /// Whether somebody answers at that address.
    pub fn is_answered(&self) -> bool {
        self.bytes_received > 0
    }

    pub(crate) fn is_verified(&self) -> bool {
        self.verified
    }

    /// Completed, and the peer has everything it needs.
    pub(crate) fn is_drained(&self) -> bool {
        self.done && self.outgoing.iter().all(|o| o.acked)
    }

    /// When to call [`poll`](Self::poll) next, or check for expiry.
    pub fn next_wakeup(&self) -> Time {
        self.timer.unwrap_or(Time::MAX).min(self.started + TIMEOUT)
    }

    /// Processes a packet, ignoring any that do not belong to this attempt. An
    /// error means the handshake failed.
    pub fn receive(&mut self, packet: &[u8], now: Time) -> Result<Option<Established>, Error> {
        match HandshakePacket::decode(packet) {
            Ok(p) if p.attempt == self.id => self.process(&p, packet.len(), now),
            _ => Ok(None),
        }
    }

    pub(crate) fn process(
        &mut self,
        p: &HandshakePacket<'_>,
        len: usize,
        now: Time,
    ) -> Result<Option<Established>, Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        self.bytes_received += len;
        match (self.initiator, p.kind) {
            // Only before the responder's first real answer, and not endlessly.
            (true, Kind::Cookie) => {
                if self.token == 0 && self.cookies_seen < MAX_COOKIES && !p.cookie.is_empty() {
                    self.cookies_seen += 1;
                    self.cookie = p.cookie.to_vec();
                    self.outgoing.iter_mut().for_each(|o| o.due = true);
                }
                return Ok(None);
            }
            (true, Kind::FromResponder)
                if p.token != 0 && (self.token == 0 || self.token == p.token) =>
            {
                self.token = p.token;
                self.cookie.clear();
            }
            (false, Kind::FromInitiator) if p.token == 0 || p.token == self.token => {
                self.verified |= p.token == self.token;
            }
            _ => return Ok(None),
        }
        self.on_ack(p.ack, now);

        let Some((number, data)) = p.fragment else {
            return Ok(None);
        };
        let limit = if self.verified { MAX_FRAGMENTS } else { MAX_UNVERIFIED_FRAGMENTS };
        if number >= limit {
            return Ok(None);
        }
        // The first copy counts, but duplicates mean our acknowledgement got lost.
        self.ack_due = true;
        self.incoming[number].get_or_insert_with(|| data.to_vec());

        let result = self.deliver(now);
        self.failed = result.is_err();
        result
    }

    fn deliver(&mut self, now: Time) -> Result<Option<Established>, Error> {
        let mut established = None;
        while !self.done {
            let Some(Some(data)) = self.incoming.get(self.next_incoming) else {
                break;
            };
            established = self.handshake.receive(data, now)?;
            self.done = established.is_some();
            self.next_incoming += 1;
            self.queue_output()?;
        }
        Ok(established)
    }

    fn on_ack(&mut self, ack: u32, now: Time) {
        let mut progress = false;
        for (i, o) in self.outgoing.iter_mut().enumerate() {
            let Some(at) = o.sent.filter(|_| ack >> i & 1 == 1 && !o.acked) else {
                continue;
            };
            o.acked = true;
            o.due = false;
            progress = true;
            if !o.resent {
                self.rto = (now.saturating_sub(at) * 2).clamp(MIN_RTO, MAX_RTO);
            }
        }
        if progress {
            self.backoff = 0;
            self.timer = None;
            self.arm(now);
        }
    }

    fn queue_output(&mut self) -> Result<(), Error> {
        for data in self.handshake.output()?.chunks(MAX_FRAGMENT) {
            if self.outgoing.len() == MAX_FRAGMENTS {
                return Err(Error::TooLarge);
            }
            let data = data.to_vec();
            self.outgoing.push(Outgoing {
                data,
                due: true,
                acked: false,
                sent: None,
                resent: false,
            });
        }
        Ok(())
    }

    fn arm(&mut self, now: Time) {
        let outstanding = self.outgoing.iter().any(|o| o.sent.is_some() && !o.acked);
        // The initiator keeps probing until it is done, even with nothing
        // outstanding. Otherwise a responder that used up what it may send to an
        // unverified address would wait for us while we wait for it.
        if self.timer.is_none() && (outstanding || self.initiator && !self.done) {
            self.timer = Some(now + (self.rto * (1 << self.backoff.min(4))).min(MAX_RTO));
        }
    }

    /// Next packet to send. Call until it returns `None`, after every
    /// [`receive`](Self::receive) and at [`next_wakeup`](Self::next_wakeup).
    pub fn poll(&mut self, now: Time) -> Option<Vec<u8>> {
        if self.is_expired(now) {
            return None;
        }
        if self.timer.is_some_and(|at| now >= at) {
            self.timer = None;
            self.backoff += 1;
            for o in self.outgoing.iter_mut().filter(|o| o.sent.is_some() && !o.acked) {
                o.due = true;
            }
            self.ack_due |= self.initiator && !self.done;
            self.arm(now);
        }
        let next = self.outgoing.iter().position(|o| o.due);
        if next.is_none() && !self.ack_due {
            return None;
        }
        let received = self.incoming.iter().enumerate().filter(|(_, f)| f.is_some());
        let packet = HandshakePacket {
            kind: if self.initiator { Kind::FromInitiator } else { Kind::FromResponder },
            attempt: self.id,
            token: self.token,
            ack: received.fold(0, |bits, (i, _)| bits | 1 << i),
            cookie: &self.cookie,
            fragment: next.map(|i| (i, &self.outgoing[i].data[..])),
        }
        .encode();
        if !self.verified && self.bytes_sent + packet.len() > AMPLIFICATION * self.bytes_received {
            return None;
        }
        self.bytes_sent += packet.len();
        self.ack_due = false;
        if let Some(i) = next {
            let o = &mut self.outgoing[i];
            o.due = false;
            o.resent |= o.sent.is_some();
            o.sent.get_or_insert(now);
        }
        self.arm(now);
        Some(packet)
    }
}

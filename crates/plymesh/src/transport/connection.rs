//! One end of a connection.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::task::Waker;
use std::time::Duration;

use plymesh_proto::carrier::Remote;
use plymesh_proto::session::{Event, MAX_PAYLOAD, PathId, Session, Signal};
use plymesh_proto::{Error, Time, params};

use super::buffer::{RecvBuffer, SendBuffer};
use super::congestion::Congestion;
use super::datagrams::Seen;
use super::frame::{
    self, Ack, Frame, MAX_NUMBER, Violation, number_len, put_ack, put_number, put_stream_header,
    stream_overhead,
};
use super::path::{Answer, Content, Control, Outcome, Path, Receiving};
use super::probe::Prober;
use crate::nics::Nics;
use crate::policy::Rules;
use classes::Load;
use coding::{CodeHash, Coding, MAX_PEER_CODES};
use paths::{Punching, Role, TcpTarget, Turn};
use traffic::{Carriers, Flow, Selection};
use trials::Trial;

mod classes;
mod coding;
mod copies;
mod paths;
mod traffic;
mod trials;

pub use coding::Codes;
pub use copies::Protection;
pub use traffic::{TierChange, Traffic};
pub use trials::Merit;

/// Largest datagram.
pub const MAX_DATAGRAM: usize = MAX_PAYLOAD - NUMBERED_OVERHEAD;
/// Kind, number and length.
const NUMBERED_OVERHEAD: usize = 7;

/// Paths of the peer whose packets are acknowledged at the same time.
const MAX_PEER_PATHS: usize = 64;
/// Datagrams that wait for being sent, or for being read. The oldest are dropped.
const MAX_WAITING_DATAGRAMS: usize = 1024;
/// Do not add a frame with less data than this to a packet that has others.
const MIN_FRAGMENT: usize = 32;

/// Data that a stream takes beyond what the peer allows to send.
const MAX_AHEAD: u64 = 64 * 1024;

/// A path counts as used for this long after the last data on it.
const IN_USE: Duration = Duration::from_secs(1);

/// Code for closing a session because the peer violated the protocol.
const VIOLATION: u16 = 0xff01;

/// Limits of a connection.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// Received data that the application has not read yet, on one stream and in total. At
    /// first at most 4 and 16 MiB. More only while the application reads so fast that this
    /// would slow down the sender.
    pub stream_window: u64,
    pub connection_window: u64,
    /// Data that was written but not acknowledged by the peer.
    pub send_buffer: usize,
    /// Streams the peer can have open.
    pub max_streams: u64,
    /// The connection ends if nothing arrives for this long.
    pub idle_timeout: Duration,
    /// Something is sent at least this often.
    pub keep_alive: Duration,
    /// How this side finds out how fast it may send.
    pub congestion: Congestion,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            stream_window: 16 << 20,
            connection_window: 32 << 20,
            send_buffer: 8 << 20,
            max_streams: 256,
            idle_timeout: Duration::from_secs(60),
            keep_alive: Duration::from_secs(20),
            congestion: Congestion::default(),
        }
    }
}

/// What the peer must know before the first message.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Params {
    max_data: u64,
    max_stream_data: u64,
    max_streams: u64,
    idle_timeout: Duration,
    /// What it understands beyond the first version, as bits.
    features: u64,
    /// The names of its codes, see [`Codes`].
    codes: Vec<CodeHash>,
}

/// Keys of the [`params`]. The first ones are numbers.
mod key {
    pub const MAX_DATA: u16 = 1;
    pub const MAX_STREAM_DATA: u16 = 2;
    pub const MAX_STREAMS: u16 = 3;
    pub const IDLE_TIMEOUT: u16 = 4;
    pub const FEATURES: u16 = 5;
    pub const CODES: u16 = 6;
}

/// Numbered datagrams.
const NUMBERED: u64 = 1;

impl Settings {
    /// To be sent in the handshake.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let [stream, connection] = self.windows();
        for (key, n) in [
            (key::MAX_DATA, connection.size),
            (key::MAX_STREAM_DATA, stream.size),
            (key::MAX_STREAMS, self.max_streams),
            (key::IDLE_TIMEOUT, self.idle_timeout.as_millis() as u64),
            (key::FEATURES, NUMBERED),
        ] {
            let mut value = Vec::new();
            put_number(&mut value, n);
            params::put(&mut out, key, &value);
        }
        out
    }

    /// For each stream, and for all together.
    fn windows(&self) -> [Window; 2] {
        [(self.stream_window, 4 << 20), (self.connection_window, 16 << 20)]
            .map(|(max, first)| Window { size: max.min(first), max, renewed: None })
    }
}

/// How much the peer may send before the application reads it.
#[derive(Debug, Clone, Copy)]
struct Window {
    size: u64,
    max: u64,
    renewed: Option<Time>,
}

impl Window {
    /// Whether the peer should learn that there is space again.
    fn is_due(&self, left: u64) -> bool {
        left <= self.size / 2
    }

    /// Much arrived while the application waits for something that was lost. The peer must
    /// be able to continue meanwhile. Returns whether there is more space now.
    fn is_blocked(&mut self, waiting: u64) -> bool {
        let grow = waiting > self.size / 2 && self.size < self.max;
        if grow {
            self.size = (2 * self.size).min(self.max);
        }
        grow
    }

    /// Returns the size from now on. If half of it is read within a few round trips, the
    /// peer may have to wait for it, all the more if something has to be sent again.
    fn renew(&mut self, rtt: Duration, now: Time) -> u64 {
        if self.renewed.is_some_and(|at| now < at + 4 * rtt) {
            self.size = (2 * self.size).min(self.max);
        }
        self.renewed = Some(now);
        self.size
    }
}

impl Params {
    fn decode(bytes: &[u8]) -> Result<Self, Violation> {
        let number = |key| {
            // Something may follow on the number in later versions.
            let value = params::get(bytes, key);
            value.map(|v| frame::Reader(v).number()).transpose()
        };
        let needed = |key| number(key)?.ok_or(Violation("missing parameter"));
        let codes = params::get(bytes, key::CODES).unwrap_or_default();
        Ok(Self {
            max_data: needed(key::MAX_DATA)?,
            max_stream_data: needed(key::MAX_STREAM_DATA)?,
            max_streams: needed(key::MAX_STREAMS)?,
            idle_timeout: Duration::from_millis(needed(key::IDLE_TIMEOUT)?.max(1000)),
            features: number(key::FEATURES)?.unwrap_or(0),
            // Later ones cannot be named in a frame.
            codes: codes.as_chunks().0.iter().take(MAX_PEER_CODES).copied().collect(),
        })
    }
}

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionError {
    /// The peer closed it with this code.
    ClosedByPeer(u16),
    /// This side closed it.
    Closed,
    /// Nothing arrived from the peer for too long.
    TimedOut,
    /// The peer does not know the connection any more, probably because it restarted.
    Reset,
    /// The maximum lifetime of a session has passed. Connecting again is possible.
    Expired,
    /// The peer violated the protocol.
    Protocol(&'static str),
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClosedByPeer(code) => write!(f, "closed by the peer with code {code}"),
            Self::Closed => f.write_str("closed"),
            Self::TimedOut => f.write_str("timed out"),
            Self::Reset => f.write_str("the peer restarted"),
            Self::Expired => f.write_str("maximum lifetime exceeded"),
            Self::Protocol(what) => write!(f, "the peer violated the protocol: {what}"),
        }
    }
}

impl std::error::Error for ConnectionError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// Not possible now. The waker will be called.
    Blocked,
    /// The peer does not want more data, and gave this reason.
    Stopped(u64),
    /// The stream was finished or reset by this side.
    Finished,
    Connection(ConnectionError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// Not possible now. The waker will be called.
    Blocked,
    /// The peer gave up the stream, for this reason.
    Reset(u64),
    /// This side stopped reading or has read everything.
    Finished,
    Connection(ConnectionError),
}

/// One of the ways to the peer.
#[derive(Debug, Clone, Copy)]
pub struct PathStats {
    pub remote: Remote,
    pub in_use: bool,
    pub round_trip_time: Duration,
    pub congestion_window: usize,
    pub sent_packets: u64,
    pub lost_packets: u64,
}

/// Figures about a connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    pub round_trip_time: Duration,
    /// Bytes that may be on their way.
    pub congestion_window: usize,
    pub sent_packets: u64,
    pub sent_bytes: u64,
    pub received_packets: u64,
    pub received_bytes: u64,
    pub lost_packets: u64,
    /// Packets of the peer whose data was restored from its repairs, see
    /// [`coding`](crate::coding). Some of them arrive later.
    pub restored_packets: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// More may be written.
    Open,
    /// To be announced with the last data.
    Due,
    Sent,
    Acked,
}

#[derive(Debug)]
struct SendHalf {
    buffer: SendBuffer,
    limit: u64,
    end: End,
    /// Given up, for this reason. `end` then tells whether the peer knows.
    reset: Option<u64>,
    /// The peer wants nothing more, for this reason.
    stopped: Option<u64>,
    /// The application will not ask about it again.
    released: bool,
    waker: Option<Waker>,
}

#[derive(Debug)]
struct RecvHalf {
    buffer: RecvBuffer,
    limit: u64,
    window: Window,
    reset: Option<u64>,
    /// The application wants nothing more, for this reason.
    stopped: Option<u64>,
    /// The application knows that the stream has ended.
    finished: bool,
    waker: Option<Waker>,
}

#[derive(Debug)]
struct Stream {
    send: SendHalf,
    recv: RecvHalf,
    /// Whether it is in the queue of its class for sending.
    queued: bool,
    load: Load,
}

impl Stream {
    fn is_done(&self) -> bool {
        let received =
            self.recv.finished || self.recv.stopped.is_some() && self.recv.buffer.size().is_some();
        // It has to learn first that the peer did not want the data.
        let known = self.send.stopped.is_none() || self.send.released;
        self.send.end == End::Acked && self.send.buffer.len() == 0 && received && known
    }
}

fn wake(waker: &mut Option<Waker>) {
    if let Some(w) = waker.take() {
        w.wake();
    }
}

/// Tasks waiting for the same thing.
#[derive(Debug, Default)]
pub struct Wakers(Vec<Waker>);

impl Wakers {
    pub fn add(&mut self, waker: &Waker) {
        if !self.0.iter().any(|w| w.will_wake(waker)) {
            self.0.push(waker.clone());
        }
    }

    pub fn wake(&mut self) {
        self.0.drain(..).for_each(Waker::wake);
    }
}

pub struct Connection {
    session: Session,
    settings: Settings,
    error: Option<ConnectionError>,
    /// Never empty. The first is the main one, see [`paths`].
    paths: Vec<Path>,
    receiving: BTreeMap<u32, Receiving>,

    nics: Arc<Nics>,
    prober: Prober,
    /// Where the peer may accept UDP packets.
    addrs: Vec<SocketAddr>,
    /// For packets that must not be sent on a path, because it is not known to work.
    probe_path: Option<PathId>,
    answers: VecDeque<(Remote, u64)>,
    tcp: Vec<TcpTarget>,
    punching: Punching,
    /// This side's addresses for the peer, encoded.
    candidates: Vec<u8>,
    peer_revision: Option<u32>,
    /// When the path in use was chosen.
    chosen_at: Time,
    trial: Option<Trial>,
    selection: Selection,
    /// One for each class of the policy.
    flows: Vec<Flow>,
    /// The path in use is broken, and there is no other.
    is_lost: bool,
    relay_only: bool,

    /// 0 or 1, the lowest bit of the streams this side opens.
    side: u64,
    streams: BTreeMap<u64, Stream>,
    opened: u64,
    max_opened: u64,
    peer_opened: u64,
    peer_closed: u64,
    max_peer_opened: u64,
    accepted: VecDeque<u64>,

    peer_stream_window: u64,
    idle_timeout: Duration,
    /// Flow control of the whole connection, in each direction.
    data_sent: u64,
    max_data_sent: u64,
    data_received: u64,
    data_consumed: u64,
    max_data_received: u64,
    window: Window,
    /// Bytes in all send buffers.
    buffered: usize,

    controls: BTreeSet<Control>,
    datagrams_out: VecDeque<Vec<u8>>,
    datagram_load: Load,
    datagrams_in: VecDeque<Vec<u8>>,
    datagrams_seen: Seen,
    /// Those in the packet that is being built, if they might be sent again.
    copied: Vec<(u32, Vec<u8>)>,
    /// Number of the next one, if the peer understands numbers.
    next_datagram: Option<u32>,
    coding: Coding,

    last_received: Time,
    last_activity: Time,
    /// When the application sent or received something.
    last_data: Time,
    stats: Stats,

    opening: Wakers,
    accepting: Wakers,
    writing: Wakers,
    reading_datagrams: Wakers,
    closing: Wakers,
}

impl Connection {
    /// `side` must differ between the two ends. `params` are the peer's
    /// [`Settings::encode`] and [`Codes::encode`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mut session: Session,
        side: bool,
        remote: Remote,
        params: &[u8],
        settings: Settings,
        codes: Codes,
        rules: Arc<Rules>,
        now: Time,
    ) -> Result<Self, Error> {
        let params = Params::decode(params).map_err(|v| Error::Decode(v.0))?;
        let path = Path::new(session.open_path()?, remote, settings.congestion, now);
        let mut prober = Prober::default();
        prober.add_working(remote, now);
        Ok(Self {
            session,
            settings,
            error: None,
            paths: vec![path],
            receiving: BTreeMap::new(),
            nics: Arc::default(),
            prober,
            addrs: Vec::new(),
            probe_path: None,
            answers: VecDeque::new(),
            tcp: Vec::new(),
            punching: Punching::default(),
            candidates: Vec::new(),
            peer_revision: None,
            chosen_at: now,
            trial: None,
            flows: rules.classes.iter().map(|_| Flow::new(now)).collect(),
            datagram_load: Load::new(&rules),
            selection: Selection::new(rules, now),
            is_lost: false,
            relay_only: false,
            side: side.into(),
            streams: BTreeMap::new(),
            opened: 0,
            max_opened: params.max_streams,
            peer_opened: 0,
            peer_closed: 0,
            max_peer_opened: settings.max_streams,
            accepted: VecDeque::new(),
            peer_stream_window: params.max_stream_data,
            idle_timeout: settings.idle_timeout.min(params.idle_timeout),
            data_sent: 0,
            max_data_sent: params.max_data,
            data_received: 0,
            data_consumed: 0,
            max_data_received: settings.windows()[1].size,
            window: settings.windows()[1],
            buffered: 0,
            // To know how fast the path is when others are found.
            controls: BTreeSet::from([Control::Ping]),
            datagrams_out: VecDeque::new(),
            datagrams_in: VecDeque::new(),
            datagrams_seen: Seen::default(),
            copied: Vec::new(),
            next_datagram: (params.features & NUMBERED != 0).then_some(0),
            coding: Coding::new(codes, &params.codes),
            last_received: now,
            last_activity: now,
            last_data: now,
            stats: Stats::default(),
            opening: Wakers::default(),
            accepting: Wakers::default(),
            writing: Wakers::default(),
            reading_datagrams: Wakers::default(),
            closing: Wakers::default(),
        })
    }

    pub fn session_id(&self) -> u64 {
        self.session.local_id()
    }

    #[cfg(test)]
    pub fn code(&self) -> Option<&str> {
        self.coding.name()
    }

    #[cfg(test)]
    pub fn next_seen(&self) -> Option<u32> {
        self.datagrams_seen.newest()
    }

    #[cfg(test)]
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    fn main(&self) -> &Path {
        &self.paths[0]
    }

    /// Where data is sent now.
    pub fn remote(&self) -> Remote {
        self.main().remote
    }

    /// Everything that is or could be used.
    pub fn remotes(&self) -> impl Iterator<Item = Remote> {
        self.paths.iter().map(|p| p.remote)
    }

    /// Why the connection ended, if it did.
    pub fn error(&self) -> Option<ConnectionError> {
        self.error
    }

    /// Like [`error`](Self::error), but calls the waker when that changes.
    pub fn wait_closed(&mut self, waker: &Waker) -> Option<ConnectionError> {
        if self.error.is_none() {
            self.closing.add(waker);
        }
        self.error
    }

    pub fn stats(&self) -> Stats {
        Stats {
            round_trip_time: self.main().rtt.get(),
            congestion_window: self.paths().filter(|p| p.in_use).map(|p| p.congestion_window).sum(),
            lost_packets: self.stats.lost_packets
                + self.paths.iter().map(|p| p.lost_packets).sum::<u64>(),
            restored_packets: self.coding.restored,
            ..self.stats
        }
    }

    /// Paths that work, as far as is known. The first one is in use.
    pub fn paths(&self) -> impl Iterator<Item = PathStats> {
        let known = self.paths.iter().enumerate().filter(|(i, p)| *i == 0 || p.usable);
        known.map(|(i, p)| PathStats {
            remote: p.remote,
            in_use: i == 0 || p.carried_at.is_some_and(|at| self.last_data < at + IN_USE),
            round_trip_time: p.rtt.get(),
            congestion_window: p.window(),
            sent_packets: p.sent_packets,
            lost_packets: p.lost_packets,
        })
    }

    /// Whether the path may be broken, because probes get no answer.
    pub fn is_suspicious(&self) -> bool {
        self.main().is_suspicious()
    }

    // Closing

    /// Ends the connection and tells the peer. Data that it has not acknowledged may
    /// get lost.
    pub fn close(&mut self, code: u16) {
        self.end(ConnectionError::Closed, Some(code));
    }

    /// The peer restarted and has started another connection.
    pub fn supersede(&mut self) {
        self.end(ConnectionError::Reset, Some(0));
    }

    fn end(&mut self, error: ConnectionError, code: Option<u16>) {
        if self.error.is_some() {
            return;
        }
        self.error = Some(error);
        if let Some(code) = code {
            self.session.close(code);
        }
        for s in self.streams.values_mut() {
            wake(&mut s.send.waker);
            wake(&mut s.recv.waker);
        }
        // The other end of the buffers is gone.
        self.datagrams_out.clear();
        self.answers.clear();
        for f in &mut self.flows {
            f.ready.clear();
            f.copies.clear();
        }
        self.coding.forget_waiting();
        self.controls.clear();
        for w in [
            &mut self.opening,
            &mut self.accepting,
            &mut self.writing,
            &mut self.reading_datagrams,
            &mut self.closing,
        ] {
            w.wake();
        }
    }

    pub fn signal(&mut self, signal: Signal, now: Time) {
        self.session.signal(signal, now);
    }

    /// Whether a packet is a genuine notice that the peer lost the session.
    pub fn on_reset(&mut self, packet: &[u8]) -> bool {
        let genuine = self.session.on_reset(packet);
        if genuine {
            self.end(ConnectionError::Reset, None);
        }
        genuine
    }

    // Streams

    /// Opens a stream. The peer notices once something is sent on it.
    pub fn open(&mut self, waker: &Waker) -> Result<u64, WriteError> {
        self.error.map_or(Ok(()), |e| Err(WriteError::Connection(e)))?;
        if self.opened == self.max_opened {
            self.opening.add(waker);
            return Err(WriteError::Blocked);
        }
        let id = self.opened << 2 | self.side;
        self.opened += 1;
        self.add_stream(id);
        Ok(id)
    }

    fn add_stream(&mut self, id: u64) {
        let send = SendHalf {
            buffer: SendBuffer::default(),
            limit: self.peer_stream_window,
            end: End::Open,
            reset: None,
            stopped: None,
            released: false,
            waker: None,
        };
        let [window, _] = self.settings.windows();
        let recv = RecvHalf {
            buffer: RecvBuffer::default(),
            limit: window.size,
            window,
            reset: None,
            stopped: None,
            finished: false,
            waker: None,
        };
        let load = Load::new(&self.selection.rules);
        self.streams.insert(id, Stream { send, recv, queued: false, load });
    }

    /// The next stream opened by the peer.
    pub fn accept(&mut self, waker: &Waker) -> Result<u64, ReadError> {
        if let Some(id) = self.accepted.pop_front() {
            return Ok(id);
        }
        self.error.map_or(Ok(()), |e| Err(ReadError::Connection(e)))?;
        self.accepting.add(waker);
        Err(ReadError::Blocked)
    }

    /// Returns how much of `data` was taken.
    pub fn write(&mut self, id: u64, data: &[u8], waker: &Waker) -> Result<usize, WriteError> {
        self.error.map_or(Ok(()), |e| Err(WriteError::Connection(e)))?;
        let s = self.streams.get_mut(&id).ok_or(WriteError::Finished)?;
        if let Some(code) = s.send.stopped {
            return Err(WriteError::Stopped(code));
        }
        if s.send.end != End::Open {
            return Err(WriteError::Finished);
        }
        // Data the peer does not want yet must not take the space of other streams.
        let ahead = MAX_AHEAD.min(self.settings.send_buffer as u64 / 4);
        let wanted = (s.send.limit + ahead).saturating_sub(s.send.buffer.end());
        let free = self.settings.send_buffer.saturating_sub(self.buffered);
        let n = data.len().min(free).min(usize::try_from(wanted).unwrap_or(usize::MAX));
        if n == 0 && !data.is_empty() {
            match free {
                0 => self.writing.add(waker),
                _ => s.send.waker = Some(waker.clone()),
            }
            return Err(WriteError::Blocked);
        }
        s.send.buffer.write(&data[..n]);
        let is_large = s.load.on_waiting(s.send.buffer.unsent(u64::MAX));
        self.buffered += n;
        if is_large {
            self.classify(Some(id));
        }
        self.queue(id);
        Ok(n)
    }

    /// No more data will be written. The peer gets all that was.
    pub fn finish(&mut self, id: u64) -> Result<(), WriteError> {
        let s = self.streams.get_mut(&id).ok_or(WriteError::Finished)?;
        if let Some(code) = s.send.stopped {
            return Err(WriteError::Stopped(code));
        }
        if s.send.end != End::Open {
            return Err(WriteError::Finished);
        }
        s.send.end = End::Due;
        self.queue(id);
        Ok(())
    }

    /// Succeeds once the peer has received all data of a finished stream.
    pub fn wait_finished(&mut self, id: u64, waker: &Waker) -> Result<(), WriteError> {
        // Streams are only forgotten after that.
        let Some(s) = self.streams.get_mut(&id) else { return Ok(()) };
        if let Some(code) = s.send.stopped {
            return Err(WriteError::Stopped(code));
        }
        if s.send.reset.is_some() {
            return Err(WriteError::Finished);
        }
        if s.send.end == End::Acked && s.send.buffer.len() == 0 {
            return Ok(());
        }
        self.error.map_or(Ok(()), |e| Err(WriteError::Connection(e)))?;
        s.send.waker = Some(waker.clone());
        Err(WriteError::Blocked)
    }

    /// Whether the peer has everything that was written to finished streams.
    pub fn is_flushed(&self) -> bool {
        !self.streams.values().any(|s| {
            let sending = matches!(s.send.end, End::Due | End::Sent) || s.send.buffer.len() > 0;
            s.send.end != End::Open && sending && s.send.stopped.is_none()
        })
    }

    /// Gives up sending. The peer may lose data that it has not read yet.
    pub fn reset(&mut self, id: u64, code: u64) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        let done = s.send.end == End::Acked && s.send.buffer.len() == 0;
        if s.send.reset.is_some() || done {
            return;
        }
        s.send.reset = Some(code.min(MAX_NUMBER));
        s.send.end = End::Due;
        self.buffered -= s.send.buffer.clear();
        self.controls.insert(Control::Reset(id));
        self.writing.wake();
    }

    /// The application no longer has the sending half.
    pub fn release(&mut self, id: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.send.released = true;
            self.forget_if_done(id);
        }
    }

    /// Returns the number of bytes read, which is zero at the end of the stream.
    pub fn read(&mut self, id: u64, out: &mut [u8], waker: &Waker) -> Result<usize, ReadError> {
        let error = self.error;
        let s = self.streams.get_mut(&id).ok_or(ReadError::Finished)?;
        let r = &mut s.recv;
        if r.stopped.is_some() || r.finished {
            return Err(ReadError::Finished);
        }
        if let Some(code) = r.reset {
            r.finished = true;
            self.forget_if_done(id);
            return Err(ReadError::Reset(code));
        }
        let n = r.buffer.read(out);
        if r.buffer.is_complete() && n == 0 {
            r.finished = true;
            self.forget_if_done(id);
            return Ok(0);
        }
        if n == 0 && !out.is_empty() {
            if r.buffer.size().is_none()
                && r.window.is_blocked(r.buffer.highest() - r.buffer.start())
            {
                self.controls.insert(Control::MaxStreamData(id));
            }
            if self.window.is_blocked(self.data_received - self.data_consumed) {
                self.controls.insert(Control::MaxData);
            }
            r.waker = Some(waker.clone());
            return Err(error.map_or(ReadError::Blocked, ReadError::Connection));
        }
        if r.buffer.size().is_none() && r.window.is_due(r.limit - r.buffer.start()) {
            self.controls.insert(Control::MaxStreamData(id));
        }
        self.consume(n as u64);
        Ok(n)
    }

    /// Received data no longer takes memory, so the peer may send more.
    fn consume(&mut self, bytes: u64) {
        self.data_consumed += bytes;
        if self.window.is_due(self.max_data_received - self.data_consumed) {
            self.controls.insert(Control::MaxData);
        }
    }

    /// Tells the peer that nothing more will be read.
    pub fn stop(&mut self, id: u64, code: u64) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        if s.recv.stopped.is_some() || s.recv.finished {
            return;
        }
        s.recv.stopped = Some(code.min(MAX_NUMBER));
        let freed = s.recv.buffer.discard();
        self.controls.insert(Control::Stop(id));
        self.consume(freed);
        self.forget_if_done(id);
    }

    fn forget_if_done(&mut self, id: u64) {
        if !self.streams.get(&id).is_some_and(Stream::is_done) {
            return;
        }
        self.streams.remove(&id);
        if id & 1 != self.side {
            self.peer_closed += 1;
            // The peer waits only when it has used up all, so tell it early.
            let allowed = self.peer_closed + self.settings.max_streams;
            if allowed - self.max_peer_opened > self.settings.max_streams / 4 {
                self.controls.insert(Control::MaxStreams);
            }
        }
    }

    fn queue(&mut self, id: u64) {
        if let Some(s) = self.streams.get_mut(&id)
            && !s.queued
        {
            s.queued = true;
            self.flows[s.load.class].ready.push_back(id);
        }
    }

    // Datagrams

    /// Queues a datagram, which may get lost. If too many are waiting, the oldest is
    /// dropped. Returns `false` if it is too large.
    pub fn send_datagram(&mut self, data: &[u8]) -> Result<bool, ConnectionError> {
        self.error.map_or(Ok(()), Err)?;
        if data.len() > MAX_DATAGRAM {
            return Ok(false);
        }
        if self.datagrams_out.len() == MAX_WAITING_DATAGRAMS {
            self.datagrams_out.pop_front();
        }
        self.datagrams_out.push_back(data.to_vec());
        Ok(true)
    }

    pub fn recv_datagram(&mut self, waker: &Waker) -> Result<Vec<u8>, ReadError> {
        if let Some(d) = self.datagrams_in.pop_front() {
            return Ok(d);
        }
        self.error.map_or(Ok(()), |e| Err(ReadError::Connection(e)))?;
        self.reading_datagrams.add(waker);
        Err(ReadError::Blocked)
    }

    // Receiving

    /// Processes a packet for this session. Returns a signal for the
    /// [`Resolver`](plymesh_proto::simultaneous::Resolver).
    pub fn receive(&mut self, from: Remote, packet: &[u8], now: Time) -> Option<Signal> {
        let received = match self.session.open(packet, now) {
            Ok(r) => r,
            Err(Error::Expired) => {
                self.end(ConnectionError::Expired, None);
                return None;
            }
            Err(_) => return None,
        };
        self.last_received = now;
        self.stats.received_packets += 1;
        self.stats.received_bytes += packet.len() as u64;
        let (mut answer, mut signal) = (Answer::None, None);
        match received.event {
            Event::Data(data) if self.error.is_none() => match self.on_frames(from, &data, now) {
                Ok(a) => answer = a,
                Err(Violation(what)) => {
                    self.end(ConnectionError::Protocol(what), Some(VIOLATION));
                    return None;
                }
            },
            Event::Closed(code) => self.end(ConnectionError::ClosedByPeer(code), None),
            Event::Signal(s) => signal = Some(s),
            _ => {}
        }
        if self.receiving.len() == MAX_PEER_PATHS && !self.receiving.contains_key(&received.path) {
            let oldest = self.receiving.iter().min_by_key(|(_, r)| r.last_used).map(|(p, _)| *p);
            oldest.map(|p| self.receiving.remove(&p));
        }
        let r = self.receiving.entry(received.path).or_default();
        r.on_packet(from, received.number, answer, now);
        r.trim();
        self.on_arrival(from, now);
        signal
    }

    /// Returns how urgently this needs an acknowledgement.
    fn on_frames(&mut self, from: Remote, data: &[u8], now: Time) -> Result<Answer, Violation> {
        let mut r = frame::Reader(data);
        let mut answer = Answer::None;
        let mut restored = Vec::new();
        let mut in_unit = false;
        while !r.0.is_empty() {
            let frame = Frame::decode(&mut r)?;
            answer = answer.max(match frame {
                Frame::Ack(_) | Frame::Challenge { .. } | Frame::Answer(_) => Answer::None,
                Frame::Restored { .. } => Answer::None,
                Frame::Ping => Answer::Now,
                _ => Answer::Soon,
            });
            if in_unit {
                self.on_data(&frame, now)?;
                continue;
            }
            match frame {
                Frame::Ping => {}
                Frame::Candidates(data) => self.on_candidates(data, now)?,
                Frame::Challenge { token, .. } => {
                    self.on_challenge(from, token);
                }
                Frame::Answer(token) => {
                    if let Some(rtt) = self.prober.on_answer(from, token, now) {
                        self.on_path_works(from, rtt, now);
                    }
                }
                Frame::Ack(ack) => self.on_ack(&ack, now)?,
                Frame::Stream { .. } | Frame::Numbered { .. } => self.on_data(&frame, now)?,
                Frame::Unit { code, number } => {
                    in_unit = true;
                    let new = self.on_unit(code, number, r.0)?;
                    restored.extend(new.into_iter().map(|n| (code.channel, n)));
                }
                Frame::Repair { code, data } => {
                    let new = self.on_repair(code, data)?;
                    restored.extend(new.into_iter().map(|n| (code.channel, n)));
                }
                Frame::Restored { channel, ranges } => self.on_restored(channel, &ranges, now)?,
                Frame::Reset { id, code, size } => self.on_stream_reset(id, code, size)?,
                Frame::Stop { id, code } => {
                    if let Some(s) = self.stream(id)?
                        && s.send.reset.is_none()
                        && s.send.end != End::Acked
                    {
                        s.send.stopped = Some(code);
                        wake(&mut s.send.waker);
                        self.reset(id, code);
                    }
                }
                Frame::MaxData(max) => {
                    if max > self.max_data_sent {
                        self.max_data_sent = max;
                        let waiting: Vec<_> = self.streams.keys().copied().collect();
                        waiting.into_iter().for_each(|id| self.queue(id));
                    }
                }
                Frame::MaxStreamData { id, max } => {
                    if let Some(s) = self.stream(id)? {
                        s.send.limit = s.send.limit.max(max);
                        wake(&mut s.send.waker);
                        self.queue(id);
                    }
                }
                Frame::MaxStreams(max) => {
                    self.max_opened = self.max_opened.max(max.min(MAX_NUMBER >> 2));
                    self.opening.wake();
                }
                Frame::Datagram(data) => self.on_datagram(data, now),
                // From a later version, or another program.
                Frame::Unknown { .. } => {}
            }
        }
        for (channel, (number, data)) in restored {
            // The peer waits for that before it sends anything again.
            answer = Answer::Now;
            self.report(channel, number);
            let mut r = frame::Reader(&data);
            while !r.0.is_empty() {
                self.on_data(&Frame::decode(&mut r)?, now)?;
            }
        }
        Ok(answer)
    }

    /// A frame that can be restored if it gets lost. It does no harm if it arrives twice.
    fn on_data(&mut self, frame: &Frame<'_>, now: Time) -> Result<(), Violation> {
        match *frame {
            Frame::Stream { id, offset, data, fin } => {
                self.last_data = now;
                self.on_stream_data(id, offset, data, fin)
            }
            Frame::Numbered { number, data } => {
                if self.datagrams_seen.is_new(number) {
                    self.on_datagram(data, now);
                }
                Ok(())
            }
            _ => Err(Violation("a unit contains only data")),
        }
    }

    fn on_datagram(&mut self, data: &[u8], now: Time) {
        self.last_data = now;
        if self.datagrams_in.len() == MAX_WAITING_DATAGRAMS {
            self.datagrams_in.pop_front();
        }
        self.datagrams_in.push_back(data.to_vec());
        self.reading_datagrams.wake();
    }

    /// Finds a stream, opening it if the peer just did. Returns `None` for streams
    /// that have ended, whose frames can still arrive.
    fn stream(&mut self, id: u64) -> Result<Option<&mut Stream>, Violation> {
        let number = id >> 2;
        if id & 2 != 0 {
            return Err(Violation("unknown kind of stream"));
        }
        if id & 1 == self.side {
            if number >= self.opened {
                return Err(Violation("stream was never opened"));
            }
        } else if number >= self.max_peer_opened {
            return Err(Violation("too many streams"));
        } else {
            // Those before it must have been opened, too.
            while self.peer_opened <= number {
                let id = self.peer_opened << 2 | (self.side ^ 1);
                self.add_stream(id);
                self.accepted.push_back(id);
                self.peer_opened += 1;
                self.accepting.wake();
            }
        }
        Ok(self.streams.get_mut(&id))
    }

    fn on_stream_data(
        &mut self,
        id: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), Violation> {
        let Some(s) = self.stream(id)? else { return Ok(()) };
        let before = s.recv.buffer.highest();
        s.recv.buffer.insert(offset, data, fin, s.recv.limit)?;
        let new = s.recv.buffer.highest() - before;
        let freed = if s.recv.stopped.is_some() { s.recv.buffer.discard() } else { 0 };
        wake(&mut s.recv.waker);
        self.on_received(new)?;
        self.consume(freed);
        self.forget_if_done(id);
        Ok(())
    }

    fn on_received(&mut self, new: u64) -> Result<(), Violation> {
        self.data_received += new;
        match self.data_received > self.max_data_received {
            true => Err(Violation("flow control exceeded")),
            false => Ok(()),
        }
    }

    fn on_stream_reset(&mut self, id: u64, code: u64, size: u64) -> Result<(), Violation> {
        let Some(s) = self.stream(id)? else { return Ok(()) };
        let r = &mut s.recv;
        if size > r.limit {
            return Err(Violation("flow control exceeded"));
        }
        if r.finished {
            return Ok(());
        }
        let before = r.buffer.highest();
        let freed = r.buffer.abandon(size)?;
        let new = size - before;
        if r.stopped.is_none() {
            r.reset.get_or_insert(code);
            wake(&mut r.waker);
        }
        self.on_received(new)?;
        self.consume(freed);
        self.forget_if_done(id);
        Ok(())
    }

    fn on_ack(&mut self, ack: &Ack, now: Time) -> Result<(), Violation> {
        let is_meant = |p: &&mut Path| ack.path == u64::from(p.id.get());
        let Some(path) = self.paths.iter_mut().find(is_meant) else {
            // Acknowledgements for earlier paths no longer matter.
            return Ok(());
        };
        if self.session.next_number(path.id).is_none_or(|next| ack.ranges[0].end > next) {
            return Err(Violation("acknowledged a packet that was never sent"));
        }
        let outcome = path.on_ack(ack, now);
        self.process(outcome, now);
        Ok(())
    }

    fn process(&mut self, outcome: Outcome, now: Time) {
        let before = self.buffered;
        for content in outcome.acked {
            match content {
                Content::Stream { id, range, fin } => {
                    let Some(s) = self.streams.get_mut(&id) else { continue };
                    if s.send.reset.is_some() {
                        continue;
                    }
                    self.buffered -= s.send.buffer.ack(range);
                    if fin {
                        s.send.end = End::Acked;
                    }
                    if s.send.end == End::Acked && s.send.buffer.len() == 0 {
                        wake(&mut s.send.waker);
                        self.forget_if_done(id);
                    }
                }
                Content::Control(Control::Reset(id)) => {
                    if let Some(s) = self.streams.get_mut(&id) {
                        s.send.end = End::Acked;
                        self.forget_if_done(id);
                    }
                }
                Content::Control(_) | Content::Datagram => {}
                Content::Repair(id) => self.coding.on_repair_acked(id),
                Content::Ack { path, newest } => {
                    if let Some(r) = self.receiving.get_mut(&path) {
                        r.confirmed(newest);
                    }
                }
            }
        }
        for unit in outcome.acked_units {
            self.coding.on_known(unit);
        }
        let mut lost = outcome.lost;
        for content in &lost {
            if let Content::Repair(id) = content {
                self.on_repair_lost(*id);
            }
        }
        outcome.lost_units.into_iter().for_each(|u| self.coding.on_lost(u));
        lost.extend(self.not_restored(now));
        for ((path, number), content) in outcome.lost_copies {
            let path = self.paths.iter_mut().find(|p| p.id == path);
            if !path.is_some_and(|p| p.is_not_copied(number)) {
                lost.extend(content);
            }
        }
        for content in lost {
            match content {
                Content::Stream { id, range, fin } => {
                    let Some(s) = self.streams.get_mut(&id) else { continue };
                    if s.send.reset.is_some() {
                        continue;
                    }
                    s.send.buffer.lose(range);
                    if fin && s.send.end == End::Sent {
                        s.send.end = End::Due;
                    }
                    self.queue(id);
                }
                Content::Control(c) => {
                    self.controls.insert(c);
                }
                Content::Ack { .. } | Content::Datagram | Content::Repair(_) => {}
            }
        }
        if self.buffered < before {
            self.writing.wake();
        }
    }

    // Sending

    /// Packets sent to some remotes before now are lost, because the connection to the
    /// relay or peer was interrupted. Sends them again without delay.
    pub fn on_interrupted(&mut self, affected: impl Fn(&Remote) -> bool, now: Time) {
        if affected(&self.main().remote) {
            self.controls.insert(Control::Ping);
        }
        for i in 0..self.paths.len() {
            if affected(&self.paths[i].remote) {
                let outcome = self.paths[i].on_interrupted(now);
                self.process(outcome, now);
            }
        }
        self.prober.retry(affected, now);
    }

    /// Next packet to send, and where to. Call until it returns `None`, after every change
    /// and at [`next_wakeup`](Self::next_wakeup). `is_free` tells whether a link can take
    /// packets.
    pub fn poll(
        &mut self,
        now: Time,
        is_free: &dyn Fn(&Remote) -> bool,
    ) -> Option<(Remote, Vec<u8>)> {
        self.look_at_links(is_free);
        if self.error.is_none() {
            self.on_timers(now);
            // The main path may be another one now.
            self.look_at_links(is_free);
        }
        if self.error.is_none() {
            if let Some((to, payload)) = self.next_probe(now) {
                return self.seal_probe(to, &payload, now);
            }
            if let Some((to, packet)) = self.next_measurement(now) {
                return Some((to, self.count(&to, packet, now)));
            }
        }
        let (to, packet) = self.next_packet(now)?;
        Some((to, self.count(&to, packet, now)))
    }

    fn look_at_links(&mut self, is_free: &dyn Fn(&Remote) -> bool) {
        for p in &mut self.paths {
            (p.blocked, p.send_at) = (!is_free(&p.remote), None);
        }
    }

    /// Whether [`poll`](Self::poll) should be called again when links are free.
    pub fn is_blocked(&self) -> bool {
        self.paths.iter().any(|p| p.blocked && (p.remote == self.remote() || p.is_waiting()))
    }

    fn next_packet(&mut self, now: Time) -> Option<(Remote, Vec<u8>)> {
        if !self.main().blocked {
            match self.session.poll(self.main().id, now) {
                Ok(Some(packet)) => return Some((self.remote(), packet)),
                Ok(None) => {}
                Err(_) => self.end(ConnectionError::Expired, None),
            }
        }
        if self.error.is_some() {
            return None;
        }
        if let Some((path, to, payload)) = self.next_ack_elsewhere(now) {
            return self.session.seal(path, &payload, now).ok().map(|p| (to, p));
        }
        let lead = self.lead(now);
        self.on_period(now);
        self.paths.iter_mut().for_each(|p| p.wanted = false);
        let last = (0..self.flows.len()).rev().find(|c| self.has_work(*c));
        if last.is_none() {
            self.cancel_trial(now);
        }
        for class in 0..self.flows.len() {
            if !self.has_work(class) && !self.has_repairs(class) && !self.may_repeat(class) {
                continue;
            }
            let carriers = self.select(class, lead, now);
            if Some(class) == last {
                self.on_trials(class, &carriers, now);
            }
            if let Some(packet) = self.next_copy(class, now) {
                return Some(packet);
            }
            // Those of the last packet, unless more follows.
            self.make_repairs(class, &carriers, now);
            if let Some(packet) = self.next_repair(class, now) {
                return Some(packet);
            }
            if let Some(packet) = self.next_of_class(class, lead, &carriers, now) {
                return Some(packet);
            }
            // The rest cannot be sent now.
            self.make_repairs(class, &carriers, now);
            if let Some(packet) = self.next_repair(class, now) {
                return Some(packet);
            }
        }
        // What does not depend on the data of the application.
        for i in 0..self.paths.len() {
            if self.paths[i].blocked {
                continue;
            }
            let role = if i == lead { Role::Control } else { Role::None };
            if let Some((payload, content)) = self.next_payload(None, i, role, true, false, now) {
                let packet = self.send_payload(i, &payload, content, false, now)?;
                return Some((self.paths[i].remote, packet));
            }
        }
        None
    }

    fn next_of_class(
        &mut self,
        class: usize,
        lead: usize,
        carriers: &Carriers,
        now: Time,
    ) -> Option<(Remote, Vec<u8>)> {
        let has_work = self.has_work(class);
        let mut faster = 0.0;
        for Turn { path: i, role, is_spare } in self.turns(class, lead, carriers) {
            if self.paths[i].blocked {
                continue;
            }
            let role = match role {
                Role::Help { .. } => self.help(class, i, carriers.paths[0].0, faster, is_spare),
                role => role,
            };
            let repeats = role.has_data() && self.is_idle(class) && self.overtake(class, i, now);
            if role != Role::None
                && (has_work || repeats)
                && let Some(packet) = self.next_packet_on(class, i, role, repeats, carriers, now)
            {
                return Some((self.paths[i].remote, packet));
            }
            if role.has_data() {
                faster += self.capacity(i);
            }
        }
        None
    }

    fn next_packet_on(
        &mut self,
        class: usize,
        i: usize,
        role: Role,
        repeats: bool,
        carriers: &Carriers,
        now: Time,
    ) -> Option<Vec<u8>> {
        if i != 0 && role != Role::Control {
            self.paths[i].resume(now);
        }
        self.copied.clear();
        self.coding.take_current();
        let protects = !repeats && self.protects(class, i, role, carriers);
        let mut next = self.next_payload(Some(class), i, role, !repeats, protects, now);
        if repeats && next.is_none() {
            // The peer has it already.
            next = self.next_payload(Some(class), i, role, true, false, now);
        }
        let (payload, content) = next?;
        let other = carriers.paths.iter().find(|(o, _)| carriers.twice && *o != i);
        let twice = other.filter(|_| role.has_data() && !repeats).map(|(o, _)| self.paths[*o].id);
        let unit = self.coding.take_current();
        let sent = if twice.is_some() || unit.is_some() { content.clone() } else { None };
        let packet = self.send_payload(i, &payload, content, true, now)?;
        if role != Role::Control {
            self.flows[class].sent_at = Some(now);
        }
        if repeats {
            self.paths[i].last_repeats();
        }
        if role == Role::Probe {
            let lost = self.paths[i].copy_last();
            self.process(Outcome { lost, ..Outcome::default() }, now);
        }
        if let (Some(unit), Some(content)) = (unit, sent.clone()) {
            self.on_unit_sent(class, i, unit, &payload, content, now);
        } else if let (Some(other), Some(content)) = (twice, sent)
            && let Some(number) = self.paths[i].last_number()
        {
            let datagrams = std::mem::take(&mut self.copied);
            let of = (self.paths[i].id, number);
            self.queue_copy(class, other, of, &content, datagrams, now);
        }
        Some(packet)
    }

    /// Encrypts a packet. `content` is what the peer has to acknowledge.
    fn send_payload(
        &mut self,
        i: usize,
        payload: &[u8],
        content: Option<Vec<Content>>,
        has_data: bool,
        now: Time,
    ) -> Option<Vec<u8>> {
        let id = self.paths[i].id;
        let number = self.session.next_number(id)?;
        let packet = match self.session.seal(id, payload, now) {
            Ok(p) => p,
            Err(_) => {
                self.end(ConnectionError::Expired, None);
                return None;
            }
        };
        if let Some(content) = content {
            let class_of = |c: &Content| match c {
                Content::Stream { id, .. } => self.streams.get(id).map(|s| s.load.class),
                _ => None,
            };
            debug_assert!(
                content.iter().filter_map(class_of).all(|c| self.may_carry(c, &self.paths[i])),
                "the policy denies this path"
            );
            let is_data = |c: &Content| {
                matches!(c, Content::Stream { .. } | Content::Datagram | Content::Repair(_))
            };
            if has_data && content.iter().any(is_data) {
                self.use_slot(i, now);
                self.last_data = now;
                self.paths[i].carried_at = Some(now);
            }
            self.paths[i].on_sent(number, packet.len(), content, now);
            self.last_activity = now;
        }
        Some(packet)
    }

    fn count(&mut self, to: &Remote, packet: Vec<u8>, now: Time) -> Vec<u8> {
        self.spend(to, packet.len(), now);
        self.stats.sent_packets += 1;
        self.stats.sent_bytes += packet.len() as u64;
        packet
    }

    fn on_timers(&mut self, now: Time) {
        if self.session.is_closed(now) {
            return self.end(ConnectionError::Expired, None);
        }
        if now >= self.last_received + self.idle_timeout {
            return self.end(ConnectionError::TimedOut, Some(0));
        }
        if now >= self.last_activity + self.settings.keep_alive {
            self.last_activity = now;
            self.controls.insert(Control::Ping);
        }
        self.on_path_timers(now);
        if self.coding.check_at().is_some_and(|at| now >= at) {
            self.process(Outcome::default(), now);
        }
    }

    // Packets

    /// Builds the content of a packet, and what to remember about it if it needs an
    /// acknowledgement. What is repeated only fits without acknowledgements, and a rest
    /// would be taken by the path that is too slow. If `protects`, the data becomes a unit.
    fn next_payload(
        &mut self,
        class: Option<usize>,
        i: usize,
        role: Role,
        with_acks: bool,
        protects: bool,
        now: Time,
    ) -> Option<(Vec<u8>, Option<Vec<Content>>)> {
        let ack_due = self.is_ack_due(i, now);
        let mut has_data = class.is_some_and(|c| match role {
            Role::Lead | Role::Data => self.has_work(c),
            Role::Help { .. } => !self.flows[c].ready.is_empty(),
            _ => false,
        });
        let mut limit = None;
        let has_room = match class {
            Some(c) => self.has_room(c, i, now),
            None => self.paths[i].has_room(),
        };
        if has_data && has_room {
            limit = self.allowed_at(i, now).filter(|at| now < *at);
            has_data = limit.is_none();
        }
        let wants = has_data || role.has_controls() && !self.controls.is_empty();
        let path = &mut self.paths[i];
        let mut ping = path.is_probe_due();
        let mut may_send = false;
        if (wants || ping) && has_room {
            path.send_at = path.paced_until(now);
            may_send = path.send_at.is_none();
        }
        path.wanted |= wants;
        if class.is_none() && !path.wanted {
            path.on_nothing_to_send();
        }
        path.send_at = path.send_at.or(limit);
        if !may_send && !(with_acks && ack_due) {
            return None;
        }
        let mut out = Vec::with_capacity(MAX_PAYLOAD);
        let mut content = Vec::new();
        if with_acks {
            // The peer confirms the acknowledgement together with it.
            if self.put_acks(i, &mut out, &mut content, now) && self.paths[i].in_flight() == 0 {
                (ping, may_send) = (true, true);
            }
        }
        let acks = content.len();
        if may_send {
            if role.has_controls() || role == Role::Probe {
                self.put_controls(&mut out, &mut content, now);
            }
            let before = out.len();
            if let Some(class) = class.filter(|_| protects && has_data) {
                self.start_unit(class, &mut out);
            }
            if has_data && matches!(role, Role::Lead | Role::Data) {
                self.put_datagrams(class, &mut out, &mut content);
            }
            if let Some(class) = class.filter(|_| has_data || role == Role::Probe) {
                let only_new = role == Role::Help { only_new: true };
                self.put_streams(class, only_new, &mut out, &mut content);
            }
            self.cancel_empty_unit(before, &mut out);
            if content.len() == acks {
                match ping {
                    true => {
                        Frame::Ping.encode(&mut out);
                        // Nothing has to be repeated if it gets lost.
                        content.push(Content::Datagram);
                    }
                    false => self.paths[i].on_idle(),
                }
            }
        }
        let eliciting = content.len() > acks;
        (!out.is_empty()).then(|| (out, eliciting.then_some(content)))
    }

    /// Acknowledges what arrived this way. Returns whether the peer should confirm that, so
    /// that later acknowledgements can be shorter.
    fn put_acks(
        &mut self,
        i: usize,
        out: &mut Vec<u8>,
        content: &mut Vec<Content>,
        now: Time,
    ) -> bool {
        let mut crowded = false;
        let mut is_first = true;
        let mut from = Some(0);
        while let Some(path) = from.and_then(|from| {
            let mut rest = self.receiving.range(from..);
            rest.find(|(_, r)| self.ack_path(r) == Some(i)).map(|(path, _)| *path)
        }) {
            from = path.checked_add(1);
            let is_due = self.receiving.get(&path).is_some_and(Receiving::is_unanswered);
            if is_due && std::mem::take(&mut is_first) {
                // Before the peer learns what was lost.
                self.put_reports(out);
            }
            let Some(r) = self.receiving.get_mut(&path) else { continue };
            if is_due && out.len() < MAX_PAYLOAD / 2 {
                crowded |= r.is_crowded();
                if let Some((ranges, newest, delay)) = r.acknowledge(now) {
                    put_ack(out, path, ranges, delay.as_micros() as u64);
                    content.push(Content::Ack { path, newest });
                }
            }
        }
        crowded
    }

    /// Bytes in streams of a class to be sent again, and those with new ones that the peer
    /// allows to send. Stops counting when there is more than enough to be sent again.
    fn waiting(&self, class: usize, enough: u64) -> (u64, u64) {
        let credit = self.max_data_sent - self.data_sent;
        let (mut lost, mut all) = (0, 0);
        for s in self.flows[class].ready.iter().filter_map(|id| self.streams.get(id)) {
            let limit = s.send.limit.min(s.send.buffer.sent().saturating_add(credit));
            if s.send.reset.is_some() {
                continue;
            }
            lost += s.send.buffer.lost();
            all += s.send.buffer.lost() + s.send.buffer.unsent(limit);
            all += u64::from(s.send.end == End::Due);
            if lost > enough {
                break;
            }
        }
        (lost, all)
    }

    fn put_controls(&mut self, out: &mut Vec<u8>, content: &mut Vec<Content>, now: Time) {
        let rtt = self.longest_round_trip(now);
        while out.len() + 32 <= MAX_PAYLOAD
            && let Some(c) = self.controls.pop_first()
        {
            let frame = match c {
                Control::Candidates => {
                    if out.len() + 3 + self.candidates.len() > MAX_PAYLOAD {
                        self.controls.insert(c);
                        return;
                    }
                    Frame::Candidates(&self.candidates)
                }
                Control::Ping => Frame::Ping,
                Control::MaxData => {
                    self.max_data_received = self.data_consumed + self.window.renew(rtt, now);
                    Frame::MaxData(self.max_data_received)
                }
                Control::MaxStreams => {
                    self.max_peer_opened = self.peer_closed + self.settings.max_streams;
                    Frame::MaxStreams(self.max_peer_opened)
                }
                Control::MaxStreamData(id) => {
                    let Some(s) = self.streams.get_mut(&id) else { continue };
                    if s.recv.buffer.size().is_some() || s.recv.stopped.is_some() {
                        continue;
                    }
                    s.recv.limit = s.recv.buffer.start() + s.recv.window.renew(rtt, now);
                    Frame::MaxStreamData { id, max: s.recv.limit }
                }
                Control::Reset(id) => {
                    let Some(s) = self.streams.get_mut(&id) else { continue };
                    let Some(code) = s.send.reset.filter(|_| s.send.end != End::Acked) else {
                        continue;
                    };
                    s.send.end = End::Sent;
                    Frame::Reset { id, code, size: s.send.buffer.sent() }
                }
                Control::Stop(id) => {
                    let Some(s) = self.streams.get(&id) else { continue };
                    let Some(code) = s.recv.stopped.filter(|_| s.recv.buffer.size().is_none())
                    else {
                        continue;
                    };
                    Frame::Stop { id, code }
                }
            };
            frame.encode(out);
            content.push(Content::Control(c));
        }
    }

    fn put_datagrams(
        &mut self,
        class: Option<usize>,
        out: &mut Vec<u8>,
        content: &mut Vec<Content>,
    ) {
        let Some(class) = class.filter(|c| self.has_datagrams(*c)) else { return };
        let twice = self.sends_twice(class);
        let end = self.end_of_packet();
        let mut is_large = false;
        while let Some(d) = self.datagrams_out.front()
            && out.len() + 5 + number_len(d.len() as u64) + d.len() <= end
        {
            self.flows[class].bytes += d.len() as u64;
            is_large |= self.datagram_load.count(d.len() as u64);
            match &mut self.next_datagram {
                Some(number) => {
                    Frame::Numbered { number: *number, data: d }.encode(out);
                    if twice {
                        self.copied.push((*number, d.clone()));
                    }
                    *number = number.wrapping_add(1);
                }
                None => Frame::Datagram(d).encode(out),
            }
            self.datagrams_out.pop_front();
            content.push(Content::Datagram);
        }
        if is_large {
            self.classify(None);
        }
    }

    fn put_streams(
        &mut self,
        class: usize,
        only_new: bool,
        out: &mut Vec<u8>,
        content: &mut Vec<Content>,
    ) {
        let end = self.end_of_packet();
        let flow = &mut self.flows[class];
        let mut large = Vec::new();
        for _ in 0..flow.ready.len() {
            let Some(id) = flow.ready.pop_front() else { break };
            let Some(s) = self.streams.get_mut(&id) else { continue };
            s.queued = false;
            if s.send.reset.is_some() {
                continue;
            }
            let buffer = &mut s.send.buffer;
            let credit = self.max_data_sent - self.data_sent;
            let limit = s.send.limit.min(buffer.sent().saturating_add(credit));
            let next = match only_new {
                true => buffer.next_new_offset(limit),
                false => buffer.next_offset(limit),
            };
            if only_new && next.is_none() {
                s.queued = true;
                flow.ready.push_back(id);
                continue;
            }
            // The end alone, if all data was sent already.
            let only_end =
                next.is_none() && s.send.end == End::Due && buffer.sent() == buffer.end();
            let Some(offset) = next.or(only_end.then_some(buffer.end())) else { continue };
            let space = end - out.len();
            let overhead = stream_overhead(id, offset, space);
            if space < overhead + if only_end { 0 } else { MIN_FRAGMENT } {
                s.queued = true;
                flow.ready.push_front(id);
                break;
            }
            let before = buffer.sent();
            let range: Range<u64> = match only_end {
                true => offset..offset,
                false => {
                    let next = match only_new {
                        true => buffer.next_new(space - overhead, limit),
                        false => buffer.next(space - overhead, limit),
                    };
                    let Some(r) = next else { continue };
                    r
                }
            };
            self.data_sent += buffer.sent() - before;
            flow.bytes += buffer.sent() - before;
            if s.load.count(buffer.sent() - before) {
                large.push(id);
            }
            let fin = s.send.end != End::Open && range.end == buffer.end();
            if fin && s.send.end == End::Due {
                s.send.end = End::Sent;
            }
            put_stream_header(out, id, offset, (range.end - range.start) as usize, fin);
            buffer.copy(range.clone(), out);
            if buffer.next_offset(limit).is_some() || s.send.end == End::Due {
                s.queued = true;
                flow.ready.push_back(id);
            }
            content.push(Content::Stream { id, range, fin });
        }
        large.into_iter().for_each(|id| self.classify(Some(id)));
    }

    /// When to call [`poll`](Self::poll) next.
    pub fn next_wakeup(&self, now: Time) -> Option<Time> {
        let session = self.session.next_wakeup();
        if self.error.is_some() {
            return session;
        }
        let probes = match self.answers.is_empty() {
            true => self.prober.next_wakeup(|r, is_new| self.is_wanted(r, is_new, now)),
            false => Some(Time::ZERO),
        };
        let tcp = self.tcp.iter().map(|t| t.next).min().filter(|_| self.wants_tcp());
        let spare = &self.paths[1..];
        let always = (spare.iter().filter(|p| !p.blocked).filter_map(Path::next_timeout))
            .chain(spare.iter().filter_map(|p| self.measure_at(p, now)))
            .chain(self.paths.iter().filter_map(|p| p.send_at))
            .chain(self.overtake_at(now))
            .chain(self.repair_at(now))
            .chain(self.coding.check_at())
            .chain(probes)
            .chain(tcp)
            .chain(self.punching.next)
            .chain([self.last_received + self.idle_timeout])
            .chain([self.last_activity + self.settings.keep_alive]);
        let timeout = self.main().next_timeout();
        if self.main().blocked {
            return always.chain(timeout.filter(|_| self.fallback(now).is_some())).min();
        }
        let is_free = |i: usize| self.paths[i].send_at.is_none() && !self.paths[i].blocked;
        let can_send = |class: usize, i: usize| is_free(i) && self.has_room(class, i, now);
        let lead = self.lead(now);
        let send_now = !self.controls.is_empty() && is_free(lead) && self.paths[lead].has_room()
            || (0..self.flows.len()).any(|c| self.can_send(c, lead, |i| can_send(c, i), now));
        self.receiving
            .values()
            .filter_map(Receiving::ack_at)
            .chain(session)
            .chain(timeout)
            .chain(send_now.then_some(Time::ZERO))
            .chain(always)
            .min()
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("session", &self.session)
            .field("path", self.main())
            .field("streams", &self.streams.len())
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

//! Ends TCP connections of this computer, so that their content can be carried in another way.
//!
//! The other side is always the system of the same computer. There are nearly no losses and no
//! delays, so this does without congestion control and selective acknowledgements.

use std::collections::VecDeque;
use std::hash::{BuildHasher, RandomState};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::packet::{Packet, header, wrap};
use crate::{MTU, TCP, checksum};

/// What each direction can hold. The system is near, so this is enough for many Gbit/s. More
/// would overrun the queue of the interface.
const BUFFER: usize = 256 * 1024;
/// Windows are announced in units of 2 to the power of this many bytes.
const SCALE: u8 = 3;
/// Packets that [`Tcp::poll`] hands out at most, so that they can be written in between.
const MAX_OUT: usize = 128;
/// Parts that are kept until those before them arrive.
const MAX_LATER: usize = 256;
/// Until something that was not acknowledged is sent again. Doubles each time.
const RESEND: [Duration; 2] = [Duration::from_millis(200), Duration::from_secs(10)];
/// After this many attempts, the system is not there any more.
const MAX_ATTEMPTS: u32 = 10;
/// If nothing happens for this long, the system is asked whether it still knows the connection,
/// because its last packet may have been lost.
const QUIET: Duration = Duration::from_secs(60);
const ASK_AGAIN: Duration = Duration::from_secs(5);
const MAX_QUESTIONS: u32 = 4;
/// What everybody has to accept, without an option that says more.
const MIN_SEGMENT: usize = 536;

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;

/// Source and destination of a TCP packet, and what it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    /// Where its content belongs. Connections start with random ones.
    pub number: u32,
    flags: u8,
}

impl Segment {
    /// Nothing if this is not TCP, or only a part of a packet.
    pub fn of(packet: &Packet<'_>) -> Option<Self> {
        let content = packet.content().filter(|_| packet.protocol() == TCP && !packet.is_part())?;
        let [a, b, c, d, e, f, g, h, .., flags] = *content.first_chunk::<14>()?;
        Some(Self {
            source: (packet.source(), u16::from_be_bytes([a, b])).into(),
            destination: (packet.destination(), u16::from_be_bytes([c, d])).into(),
            number: u32::from_be_bytes([e, f, g, h]),
            flags,
        })
    }

    /// This is the first packet of a connection.
    pub fn is_start(&self) -> bool {
        self.flags & (SYN | ACK | RST | FIN) == SYN
    }
}

/// The answer to a packet of a connection that does not exist, or that nobody accepts. Nothing
/// if there must not be one.
pub fn refusal(packet: &Packet<'_>) -> Option<Vec<u8>> {
    let segment = Segment::of(packet).filter(|s| s.flags & RST == 0)?;
    let ack = segment.number.wrapping_add(1).to_be_bytes();
    let (number, ack, flags) = match segment.flags & ACK {
        0 if segment.is_start() => ([0; 4], ack, RST | ACK),
        0 => return None,
        // What the other side expects next.
        _ => (*packet.content()?.get(8..)?.first_chunk()?, [0; 4], RST),
    };
    let mut tcp = Vec::with_capacity(20);
    tcp.extend(segment.destination.port().to_be_bytes());
    tcp.extend(segment.source.port().to_be_bytes());
    tcp.extend(number);
    tcp.extend(ack);
    tcp.extend([0x50, flags, 0, 0, 0, 0, 0, 0]);
    wrap(packet.destination(), packet.source(), TCP, tcp, 16)
}

/// How far a connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Connecting,
    Open,
    /// Everything was exchanged. Only a lost packet could still matter.
    Done,
    /// The system does not want the connection, or has given it up.
    Reset,
}

/// How far `a` is after `b`. Numbers start again after the largest one.
fn distance(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b).cast_signed()
}

/// The header of a segment, and what follows.
struct Arrived<'a> {
    flags: u8,
    number: u32,
    ack: u32,
    window: usize,
    options: &'a [u8],
    content: &'a [u8],
}

impl<'a> Arrived<'a> {
    fn read(tcp: &'a [u8]) -> Option<Self> {
        let word = |at: usize| Some(u32::from_be_bytes(*tcp.get(at..)?.first_chunk()?));
        let (sizes, _) = (word(12)?, word(16)?);
        let header = (sizes >> 28) as usize * 4;
        Some(Self {
            flags: (sizes >> 16) as u8,
            number: word(4)?,
            ack: word(8)?,
            window: (sizes & 0xffff) as usize,
            options: tcp.get(20..header)?,
            content: tcp.get(header..)?,
        })
    }

    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// The largest segment that the system wants, and how it scales windows.
    fn wishes(&self) -> (usize, Option<u8>) {
        let (mut segment, mut scale, mut rest) = (MIN_SEGMENT, None, self.options);
        while let [kind, others @ ..] = rest {
            rest = others;
            match kind {
                0 => break,
                1 => continue,
                _ => {}
            }
            let Some(len) = rest.first().and_then(|n| usize::from(*n).checked_sub(2)) else {
                break;
            };
            let Some(value) = rest.get(1..1 + len) else { break };
            match (kind, value) {
                (2, [a, b]) => segment = u16::from_be_bytes([*a, *b]).into(),
                // Larger ones are not allowed.
                (3, [n]) => scale = Some((*n).min(14)),
                _ => {}
            }
            rest = &rest[1 + len..];
        }
        (segment, scale)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The system has not answered the first packet yet, or not the answer to it.
    Connecting,
    Accepting,
    Open,
    /// One side has given up.
    Gone,
}

/// The end of what this side sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum End {
    Open,
    /// After what is waiting.
    Wanted,
    Sent,
    Received,
}

/// A connection with a program on this computer, which believes to talk to somebody else.
///
/// It has neither a clock nor access to the interface: the caller hands over packets, and gets
/// others in return.
pub struct Tcp {
    here: SocketAddr,
    system: SocketAddr,
    state: State,

    /// What the system has not acknowledged yet, starting with this number.
    outgoing: VecDeque<u8>,
    first: u32,
    /// Everything before this was sent. After a loss, it goes back to `first`.
    next: u32,
    /// The highest that `next` ever was.
    top: u32,
    end: End,
    /// How much after `first` the system can take, and the packet that has said so.
    window: usize,
    window_from: (u32, u32),
    scale: Option<u8>,
    segment: usize,
    /// How often the system has asked for `first` again.
    repeats: u32,
    /// Until everything before this is acknowledged, more may be missing.
    recover: Option<u32>,
    must_repeat: bool,
    resend_at: Option<Instant>,
    delay: Duration,
    attempts: u32,

    /// What the caller has not read yet. The system goes on with this number.
    incoming: VecDeque<u8>,
    expected: u32,
    /// Those that have arrived too early, and whether they are the end.
    later: Vec<(u32, Vec<u8>, bool)>,
    has_ended: bool,
    /// The system knows that it can send everything before this.
    announced: u32,

    /// Acknowledgements to send, and a refusal with this number.
    answers: usize,
    refusal: Option<(u8, u32)>,
    /// When something has arrived, and how often the system was asked since then.
    heard: Instant,
    questions: u32,
    packet: Vec<u8>,
}

impl Tcp {
    fn new(here: SocketAddr, system: SocketAddr, state: State, now: Instant) -> Self {
        // Others must not be able to guess it.
        let first = RandomState::new().hash_one((here, system)) as u32;
        Self {
            here,
            system,
            state,
            outgoing: VecDeque::new(),
            first,
            next: first,
            top: first,
            end: End::Open,
            window: 0,
            window_from: (0, first),
            scale: None,
            segment: MIN_SEGMENT,
            repeats: 0,
            recover: None,
            must_repeat: false,
            resend_at: Some(now),
            delay: RESEND[0],
            attempts: 0,
            incoming: VecDeque::new(),
            expected: 0,
            later: Vec::new(),
            has_ended: false,
            announced: 0,
            answers: 0,
            refusal: None,
            heard: now,
            questions: 0,
            packet: Vec::with_capacity(MTU),
        }
    }

    /// Accepts a connection that a program starts with this packet, instead of its destination.
    /// The answer comes from [`poll`](Self::poll). Nothing if the packet does not start a
    /// connection.
    pub fn accept(packet: &Packet<'_>, now: Instant) -> Option<Self> {
        let segment = Segment::of(packet).filter(Segment::is_start)?;
        let arrived = Arrived::read(packet.content()?)?;
        let mut this = Self::new(segment.destination, segment.source, State::Accepting, now);
        this.meet(&arrived);
        Some(this)
    }

    /// Connects to a program at `to`, which only sees `from`. Both must be of the same kind.
    pub fn connect(from: SocketAddr, to: SocketAddr, now: Instant) -> Self {
        Self::new(from, to, State::Connecting, now)
    }

    /// Learns what the first packet of the system says.
    fn meet(&mut self, arrived: &Arrived<'_>) {
        self.expected = arrived.number.wrapping_add(1);
        self.announced = self.expected;
        let (segment, scale) = arrived.wishes();
        let headers = if self.here.is_ipv4() { 40 } else { 60 };
        self.segment = segment.clamp(64, MTU - headers);
        self.scale = scale;
        self.window = arrived.window;
        self.window_from = (arrived.number, self.first);
    }

    /// Takes packets of the system for this connection, and passes those to `out` that the
    /// system must get. Returns whether there may be more of them at once.
    pub fn poll<'a>(
        &mut self,
        now: Instant,
        packets: impl IntoIterator<Item = &'a [u8]>,
        out: &mut dyn FnMut(&[u8]),
    ) -> bool {
        for bytes in packets {
            let Ok(packet) = Packet::parse(bytes) else { continue };
            let Some(segment) = Segment::of(&packet) else { continue };
            if (segment.source, segment.destination) == (self.system, self.here)
                && let Some(arrived) = packet.content().and_then(Arrived::read)
            {
                self.arrive(&arrived, now);
            }
        }
        self.send(now, out)
    }

    fn arrive(&mut self, s: &Arrived<'_>, now: Instant) {
        (self.heard, self.questions) = (now, 0);
        match self.state {
            State::Gone => {
                if s.has(ACK) && !s.has(RST) {
                    self.refusal = Some((RST, s.ack));
                }
                return;
            }
            State::Connecting => {
                let is_answer = s.has(ACK) && s.ack == self.first.wrapping_add(1);
                if s.has(RST) {
                    if is_answer {
                        self.state = State::Gone;
                    }
                } else if s.has(ACK) && !is_answer {
                    // The system still has an old connection with these ports.
                    self.refusal = Some((RST, s.ack));
                } else if is_answer && s.has(SYN) {
                    self.meet(s);
                    self.open(now);
                    self.answers = 1;
                }
                return;
            }
            State::Accepting if s.has(SYN) && !s.has(ACK) => {
                if s.number.wrapping_add(1) == self.expected {
                    // The answer was lost.
                    self.resend_at = Some(now);
                } else {
                    self.state = State::Gone;
                }
                return;
            }
            State::Accepting | State::Open => {}
        }
        let early = distance(s.number, self.expected);
        if s.has(RST) {
            if early == 0 {
                self.state = State::Gone;
            } else if early > 0 && early as usize <= BUFFER {
                // The system repeats it with the right number, if it is from there.
                self.answers += 1;
            }
            return;
        }
        if s.has(SYN) || !s.has(ACK) {
            self.answers += usize::from(s.has(SYN));
            return;
        }
        if self.state == State::Accepting {
            if s.ack != self.first.wrapping_add(1) {
                self.refusal = Some((RST, s.ack));
                return;
            }
            self.open(now);
        }
        if self.acknowledge(s, now) {
            self.receive(s, early);
        }
    }

    fn open(&mut self, now: Instant) {
        self.state = State::Open;
        self.first = self.first.wrapping_add(1);
        (self.next, self.top) = (self.first, self.first);
        self.window_from.1 = self.first;
        self.progressed(now);
    }

    /// The system has something new, so nothing is wrong.
    fn progressed(&mut self, now: Instant) {
        (self.repeats, self.attempts, self.delay) = (0, 0, RESEND[0]);
        self.resend_at = (self.first != self.top).then(|| now + self.delay);
    }

    /// Looks at what the system has received, and how much more it can take. Returns whether
    /// this makes sense.
    fn acknowledge(&mut self, s: &Arrived<'_>, now: Instant) -> bool {
        if distance(s.ack, self.top) > 0 {
            self.answers += 1;
            return false;
        }
        let len = distance(s.ack, self.first);
        if len < 0 {
            return true;
        }
        let window = s.window << self.scale.unwrap_or(0);
        let is_update = window != self.window;
        let (number, ack) = self.window_from;
        // Not from an older packet.
        if distance(s.number, number) > 0 || (s.number == number && distance(s.ack, ack) >= 0) {
            let had_room = std::mem::replace(&mut self.window, window) > 0;
            self.window_from = (s.number, s.ack);
            if len == 0 && window == 0 {
                // There is somebody, only without room.
                self.attempts = 0;
            } else if len == 0 && !had_room {
                // What was sent in the meantime was not taken.
                self.next = self.first;
                self.progressed(now);
            }
        }
        if len > 0 {
            let content = (len as usize).min(self.outgoing.len());
            self.outgoing.drain(..content);
            if len as usize > content {
                self.end = End::Received;
            }
            self.first = s.ack;
            if distance(self.next, self.first) < 0 {
                self.next = self.first;
            }
            self.progressed(now);
            match self.recover {
                Some(end) if distance(self.first, end) < 0 => self.must_repeat = true,
                _ => self.recover = None,
            }
        } else if self.first != self.top && s.content.is_empty() && !s.has(FIN) && !is_update {
            self.repeats += 1;
            if self.repeats == 3 && self.recover.is_none() {
                self.recover = Some(self.top);
                self.must_repeat = true;
            }
        }
        true
    }

    /// Takes the content, which is so much earlier than expected.
    fn receive(&mut self, s: &Arrived<'_>, early: i32) {
        let is_end = s.has(FIN);
        if s.content.is_empty() && !is_end {
            // A question whether this side is still there. Those that are too early must not be
            // answered, because both sides could go on with that forever.
            self.answers += usize::from(early < 0);
            return;
        }
        self.answers += 1;
        if early > 0 {
            let is_near = early as usize + s.content.len() <= BUFFER - self.incoming.len();
            let is_new =
                |(n, c, _): &(u32, Vec<u8>, bool)| *n != s.number || c.len() < s.content.len();
            if is_near && self.later.len() < MAX_LATER && self.later.iter().all(is_new) {
                self.later.push((s.number, s.content.to_vec(), is_end));
            }
            return;
        }
        if !self.take(s.number, s.content, is_end) {
            return;
        }
        // One acknowledgement is enough for everything in the right order.
        self.answers = 1;
        while let Some(i) = self.later.iter().position(|l| distance(l.0, self.expected) <= 0) {
            let (number, content, is_end) = self.later.swap_remove(i);
            self.take(number, &content, is_end);
        }
    }

    /// Takes what is new. Returns whether there was anything.
    fn take(&mut self, number: u32, content: &[u8], is_end: bool) -> bool {
        let known = distance(self.expected, number) as usize;
        if self.has_ended || known > content.len() || (known == content.len() && !is_end) {
            return false;
        }
        let new = &content[known..];
        let len = new.len().min(BUFFER - self.incoming.len());
        self.incoming.extend(&new[..len]);
        self.expected = self.expected.wrapping_add(len as u32);
        if is_end && len == new.len() {
            self.has_ended = true;
            self.expected = self.expected.wrapping_add(1);
            self.later.clear();
        }
        true
    }

    /// Sends what is due. Returns whether there is more.
    fn send(&mut self, now: Instant, out: &mut dyn FnMut(&[u8])) -> bool {
        if let Some((flags, number)) = self.refusal.take() {
            self.put(flags, number, 0..0, out);
        }
        if self.state == State::Gone {
            return false;
        }
        let is_late = self.resend_at.is_some_and(|at| at <= now);
        if is_late && self.attempts >= MAX_ATTEMPTS {
            self.reset();
            return self.send(now, out);
        }
        if matches!(self.state, State::Connecting | State::Accepting) {
            if is_late {
                let flags = if self.state == State::Connecting { SYN } else { SYN | ACK };
                self.put(flags, self.first, 0..0, out);
                self.wait_longer(now);
            }
            return false;
        }
        if is_late {
            self.next = self.first;
            (self.repeats, self.recover, self.must_repeat) = (0, None, false);
            self.wait_longer(now);
        }
        let mut room = MAX_OUT;
        if std::mem::take(&mut self.must_repeat) && self.first != self.top {
            // Not more than was sent, because the answer to that would not make sense.
            let sent = distance(self.top, self.first) as usize;
            let len = self.segment.min(sent).min(self.outgoing.len());
            let is_end = self.end == End::Sent && len == self.outgoing.len();
            self.put_content(self.first, len, is_end, out);
            room -= 1;
        }
        // If there is no room at the system, one byte asks whether this has changed.
        let window = if is_late { self.window.max(1) } else { self.window };
        while room > 0 {
            let sent = distance(self.next, self.first) as usize;
            let waiting = self.outgoing.len().saturating_sub(sent);
            let len = waiting.min(self.segment).min(window.saturating_sub(sent));
            let has_end = matches!(self.end, End::Wanted | End::Sent);
            let is_end = has_end && len == waiting && sent <= self.outgoing.len();
            // Not many small ones if there is little room, because more comes soon.
            let is_worth = len == self.segment || len == waiting || sent == 0;
            if !(len > 0 && is_worth || is_end) {
                break;
            }
            self.put_content(self.next, len, is_end, out);
            room -= 1;
            self.next = self.next.wrapping_add(len as u32 + u32::from(is_end));
            if distance(self.next, self.top) > 0 {
                self.top = self.next;
            }
            if is_end {
                self.end = self.end.max(End::Sent);
            }
        }
        let has_more = room == 0;
        let is_waiting = self.first != self.top || !self.outgoing.is_empty();
        if is_waiting && self.resend_at.is_none() {
            self.resend_at = Some(now + self.delay);
        }
        // Enough was read since the system was told how much it can send.
        let known = distance(self.announced, self.expected).max(0) as usize;
        let most = usize::from(u16::MAX) << self.shift();
        if !self.has_ended && self.free() >= known + most.min(BUFFER) / 4 {
            self.answers = self.answers.max(1);
        }
        for _ in 0..std::mem::take(&mut self.answers).min(MAX_OUT) {
            self.put(ACK, self.edge(), 0..0, out);
        }
        if self.ask_at().is_some_and(|at| at <= now) {
            if self.questions >= MAX_QUESTIONS {
                self.reset();
                return self.send(now, out);
            }
            self.questions += 1;
            self.put(ACK, self.first.wrapping_sub(1), 0..0, out);
            // Nobody needs the memory at the moment.
            self.outgoing.shrink_to_fit();
            self.incoming.shrink_to_fit();
        }
        has_more
    }

    fn wait_longer(&mut self, now: Instant) {
        self.resend_at = Some(now + self.delay);
        self.delay = (2 * self.delay).min(RESEND[1]);
        self.attempts += 1;
    }

    /// When to ask whether the system still knows the connection.
    fn ask_at(&self) -> Option<Instant> {
        let is_quiet = self.progress() == Progress::Open && self.resend_at.is_none();
        is_quiet.then(|| self.heard + QUIET + ASK_AGAIN * self.questions)
    }

    /// The end of what was sent and what the system could take.
    fn edge(&self) -> u32 {
        let sent = distance(self.top, self.first) as usize;
        self.first.wrapping_add(sent.min(self.window) as u32)
    }

    /// How much more can arrive.
    fn free(&self) -> usize {
        let free = BUFFER - self.incoming.len();
        free.min(usize::from(u16::MAX) << self.shift())
    }

    /// How windows of this side are scaled, which only works if both can do it.
    fn shift(&self) -> u8 {
        if self.scale.is_some() { SCALE } else { 0 }
    }

    /// Sends this much from there.
    fn put_content(&mut self, number: u32, len: usize, is_end: bool, out: &mut dyn FnMut(&[u8])) {
        let start = distance(number, self.first) as usize;
        let range = start..start + len;
        let mut flags = ACK;
        if range.end == self.outgoing.len() {
            flags |= PSH;
        }
        if is_end {
            flags |= FIN;
        }
        self.put(flags, number, range, out);
        if self.later.is_empty() {
            // It has acknowledged everything. Otherwise the system has to notice that
            // something is missing, and does not count those with content.
            self.answers = 0;
        }
    }

    fn put(
        &mut self,
        flags: u8,
        number: u32,
        content: std::ops::Range<usize>,
        out: &mut dyn FnMut(&[u8]),
    ) {
        // Without it, the system would not understand a scaled window.
        let scale = self.state == State::Connecting || self.scale.is_some();
        let options: &[u8] = match flags & SYN {
            0 => &[],
            _ if scale => &[1, 3, 3, SCALE],
            _ => &[],
        };
        let size = if flags & SYN == 0 { 20 } else { 24 + options.len() };
        // Never scaled in the first packets.
        let shift = if flags & SYN == 0 { self.shift() } else { 0 };
        let window = (self.free() >> shift).min(usize::from(u16::MAX));
        let packet = &mut self.packet;
        let len = size + content.len();
        if header(packet, self.here.ip(), self.system.ip(), TCP, len).is_none() {
            return;
        }
        let start = packet.len();
        packet.extend(self.here.port().to_be_bytes());
        packet.extend(self.system.port().to_be_bytes());
        packet.extend(number.to_be_bytes());
        packet.extend(if flags & ACK == 0 { 0 } else { self.expected }.to_be_bytes());
        if flags & (ACK | RST) == ACK {
            self.announced = self.expected.wrapping_add((window << shift) as u32);
        }
        packet.extend([(size as u8 / 4) << 4, flags]);
        packet.extend((window as u16).to_be_bytes());
        packet.extend([0; 4]);
        if flags & SYN != 0 {
            let headers = if self.here.is_ipv4() { 40 } else { 60 };
            packet.extend([2, 4]);
            packet.extend(((MTU - headers) as u16).to_be_bytes());
            packet.extend(options);
        }
        let (a, b) = self.outgoing.as_slices();
        let middle = a.len();
        packet.extend(&a[content.start.min(middle)..content.end.min(middle)]);
        packet.extend(&b[content.start.max(middle) - middle..content.end.max(middle) - middle]);
        let tcp = &packet[start..];
        let sum = checksum::pseudo(self.here.ip(), self.system.ip(), TCP, tcp.len());
        let sum = checksum::finish(sum + checksum::sum(&[tcp]));
        packet[start + 16..][..2].copy_from_slice(&sum.to_be_bytes());
        out(packet);
    }

    /// When [`poll`](Self::poll) has something to do even without packets.
    pub fn next(&self) -> Option<Instant> {
        match self.state {
            State::Gone => None,
            _ => self.resend_at.into_iter().chain(self.ask_at()).min(),
        }
    }

    pub fn progress(&self) -> Progress {
        match self.state {
            State::Connecting | State::Accepting => Progress::Connecting,
            _ if self.has_ended && self.end == End::Received => Progress::Done,
            State::Open => Progress::Open,
            State::Gone => Progress::Reset,
        }
    }

    /// Hands over what the program has sent and nobody has taken yet, until `f` takes nothing.
    /// It returns how much it has taken.
    pub fn read(&mut self, mut f: impl FnMut(&[u8]) -> usize) {
        while !self.incoming.is_empty() {
            let part = self.incoming.as_slices().0;
            let len = f(part).min(part.len());
            if len == 0 {
                return;
            }
            self.incoming.drain(..len);
        }
    }

    /// The program has sent everything that it wanted to, and all of it was read.
    pub fn is_at_end(&self) -> bool {
        self.has_ended && self.incoming.is_empty()
    }

    /// How much can be written.
    pub fn room(&self) -> usize {
        let is_open = self.state == State::Open && self.end == End::Open;
        if is_open { BUFFER - self.outgoing.len() } else { 0 }
    }

    /// Sends this to the program, or only the beginning if there is not enough
    /// [`room`](Self::room). Returns how much.
    pub fn write(&mut self, data: &[u8]) -> usize {
        let len = data.len().min(self.room());
        self.outgoing.extend(&data[..len]);
        len
    }

    /// Tells the program after everything that was written that nothing else follows.
    pub fn finish(&mut self) {
        self.end = self.end.max(End::Wanted);
    }

    /// Tells the program with the next [`poll`](Self::poll) that the connection is gone.
    pub fn reset(&mut self) {
        match (self.progress(), self.state) {
            (Progress::Done | Progress::Reset, _) => return,
            // It may have answered already.
            (_, State::Connecting) => self.refusal = Some((RST, self.first.wrapping_add(1))),
            (_, State::Accepting) => {
                self.refusal = Some((RST | ACK, self.first.wrapping_add(1)));
            }
            _ => self.refusal = Some((RST | ACK, self.edge())),
        }
        self.state = State::Gone;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: [&str; 2] = ["10.0.0.1:5000", "[fd00::1]:5000"];
    const SERVICE: [&str; 2] = ["10.0.0.2:80", "[fd00::2]:80"];

    /// Small and fast, and always the same.
    struct Random(u64);

    impl Random {
        fn next(&mut self, below: u64) -> u64 {
            self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            (self.0 >> 33) % below
        }

        fn is(&mut self, percent: u64) -> bool {
            self.next(100) < percent
        }
    }

    /// One end, and packets on the way to it. Usually, the other end would be a real system.
    struct End {
        tcp: Tcp,
        inbox: VecDeque<Vec<u8>>,
        /// What it still has to send.
        rest: Vec<u8>,
        received: Vec<u8>,
        at_end: bool,
        finished: bool,
    }

    impl End {
        fn new(tcp: Tcp, rest: Vec<u8>) -> Self {
            let (inbox, received) = (VecDeque::new(), Vec::new());
            Self { tcp, inbox, rest, received, at_end: false, finished: false }
        }

        /// Returns what it sends.
        fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
            let (packets, mut out) = (std::mem::take(&mut self.inbox), Vec::new());
            let packets = packets.iter().map(|p| &p[..]);
            if self.tcp.poll(now, packets, &mut |p| out.push(p.to_vec())) {
                self.tcp.poll(now, [], &mut |p| out.push(p.to_vec()));
            }
            for p in &out {
                assert!(p.len() <= MTU && Segment::of(&Packet::parse(p).unwrap()).is_some());
            }
            out
        }

        fn exchange(&mut self, most: usize) {
            let n = self.tcp.write(&self.rest[..most.min(self.rest.len())]);
            self.rest.drain(..n);
            if self.rest.is_empty() && !self.finished && self.tcp.progress() == Progress::Open {
                self.tcp.finish();
                self.finished = true;
            }
            let (received, mut left) = (&mut self.received, most);
            self.tcp.read(|data| {
                let n = data.len().min(left);
                received.extend_from_slice(&data[..n]);
                left -= n;
                n
            });
            self.at_end |= self.tcp.is_at_end();
        }
    }

    /// The beginning of a connection: who connects, and who accepts it.
    fn pair(kind: usize, now: Instant) -> (Tcp, Tcp, Vec<Vec<u8>>) {
        let (from, to) = (PROGRAM[kind].parse().unwrap(), SERVICE[kind].parse().unwrap());
        let mut a = Tcp::connect(from, to, now);
        let mut first = Vec::new();
        a.poll(now, [], &mut |p| first.push(p.to_vec()));
        assert_eq!((first.len(), a.progress()), (1, Progress::Connecting));
        let packet = Packet::parse(&first[0]).unwrap();
        let segment = Segment::of(&packet).unwrap();
        assert!(segment.is_start());
        assert_eq!((segment.source, segment.destination), (from, to));
        let mut answers = Vec::new();
        let mut b = Tcp::accept(&packet, now).unwrap();
        b.poll(now, [], &mut |p| answers.push(p.to_vec()));
        assert_eq!(answers.len(), 1);
        (a, b, answers)
    }

    fn content(random: &mut Random, len: u64) -> Vec<u8> {
        (0..len).map(|_| random.next(256) as u8).collect()
    }

    /// Lets both exchange everything over a bad line, with pauses of the readers.
    fn run(seed: u64) {
        let mut random = Random(seed);
        let mut now = Instant::now();
        let start = now;
        let (a, b, answers) = pair((seed % 2) as usize, now);
        // Real lines to the system lose nothing, which is only for finding mistakes.
        let loss = [0, 0, 1, 3][random.next(4) as usize];
        let len = [0, 1, 5_000, 600_000];
        let [to_b, to_a] = [(); 2].map(|()| {
            let len = len[random.next(4) as usize];
            content(&mut random, len)
        });
        let mut ends = [End::new(a, to_b.clone()), End::new(b, to_a.clone())];
        ends[0].inbox.extend(answers);
        while ends.iter().any(|e| e.tcp.progress() != Progress::Done) {
            assert!(now - start < Duration::from_secs(600), "stuck with seed {seed}");
            let mut is_quiet = true;
            for i in 0..2 {
                let most = random.next(100_000) as usize;
                if random.is(70) {
                    ends[i].exchange(most);
                }
                for p in ends[i].poll(now) {
                    is_quiet = false;
                    if random.is(loss) {
                        continue;
                    }
                    let inbox = &mut ends[1 - i].inbox;
                    if random.is(loss) {
                        // Twice, or before others.
                        inbox.push_front(p.clone());
                    }
                    inbox.push_back(p);
                }
                assert_ne!(ends[i].tcp.progress(), Progress::Reset, "seed {seed}");
            }
            if is_quiet {
                now += Duration::from_millis(1 + random.next(50));
            }
        }
        for (end, expected) in ends.iter_mut().zip([&to_a, &to_b]) {
            end.exchange(usize::MAX);
            assert!(end.at_end && end.received == *expected, "seed {seed}");
        }
    }

    #[test]
    fn content_arrives_in_any_case() {
        (0..300).for_each(run);
    }

    /// Without loss and pauses, until nothing happens any more.
    fn settle(ends: &mut [&mut End; 2], now: Instant) {
        loop {
            let mut is_quiet = true;
            for i in 0..2 {
                let out = ends[i].poll(now);
                is_quiet &= out.is_empty();
                ends[1 - i].inbox.extend(out);
            }
            if is_quiet {
                return;
            }
        }
    }

    fn open(kind: usize, now: Instant) -> [End; 2] {
        let (a, b, answers) = pair(kind, now);
        let (mut a, mut b) = (End::new(a, Vec::new()), End::new(b, Vec::new()));
        a.inbox.extend(answers);
        settle(&mut [&mut a, &mut b], now);
        assert_eq!([a.tcp.progress(), b.tcp.progress()], [Progress::Open; 2]);
        [a, b]
    }

    #[test]
    fn one_direction_can_end_before_the_other() {
        let now = Instant::now();
        for kind in [0, 1] {
            let [mut a, mut b] = open(kind, now);
            a.tcp.write(b"question");
            a.tcp.finish();
            settle(&mut [&mut a, &mut b], now);
            // Only after everything was read.
            assert!(!b.tcp.is_at_end());
            b.tcp.read(|data| data.len().min(3));
            assert!(b.tcp.is_at_end() && b.tcp.progress() == Progress::Open);
            assert_eq!(a.tcp.room(), 0);
            b.tcp.write(b"answer");
            settle(&mut [&mut a, &mut b], now);
            let mut answer = Vec::new();
            a.tcp.read(|data| {
                answer.extend_from_slice(data);
                data.len()
            });
            assert!(answer == b"answer" && !a.tcp.is_at_end());
            b.tcp.finish();
            settle(&mut [&mut a, &mut b], now);
            assert!(a.tcp.is_at_end());
            assert_eq!([a.tcp.progress(), b.tcp.progress()], [Progress::Done; 2]);
        }
    }

    /// The other end takes everything only after a while.
    #[test]
    fn the_rest_arrives_after_a_pause() {
        let now = Instant::now();
        for kind in [0, 1] {
            let [mut a, mut b] = open(kind, now);
            // The direction to the slow one is still open.
            b.tcp.finish();
            settle(&mut [&mut a, &mut b], now);
            let data: Vec<u8> = (0..2 * BUFFER).map(|i| (i % 251) as u8).collect();
            a.rest.clone_from(&data);
            while !a.finished {
                a.exchange(usize::MAX);
                settle(&mut [&mut a, &mut b], now);
                if !a.finished {
                    // Its buffer stays nearly full.
                    b.exchange(50_000);
                    settle(&mut [&mut a, &mut b], now);
                }
            }
            while !b.at_end {
                b.exchange(50_000);
                settle(&mut [&mut a, &mut b], now);
            }
            assert!(b.received == data);
            assert_eq!([a.tcp.progress(), b.tcp.progress()], [Progress::Done; 2]);
        }
    }

    #[test]
    fn giving_up_is_not_a_proper_end() {
        let now = Instant::now();
        for kind in [0, 1] {
            for i in [0, 1] {
                let mut ends = open(kind, now);
                ends[1 - i].tcp.write(b"half of");
                ends[i].tcp.reset();
                let [a, b] = &mut ends;
                settle(&mut [a, b], now);
                assert_eq!([a.tcp.progress(), b.tcp.progress()], [Progress::Reset; 2]);
                assert!(!ends[1 - i].tcp.is_at_end());
            }
            // Also if one direction has ended already.
            let [mut a, mut b] = open(kind, now);
            a.tcp.finish();
            settle(&mut [&mut a, &mut b], now);
            a.tcp.reset();
            settle(&mut [&mut a, &mut b], now);
            assert_eq!([a.tcp.progress(), b.tcp.progress()], [Progress::Reset; 2]);
        }
    }

    #[test]
    fn refusals_are_noticed() {
        let now = Instant::now();
        for kind in [0, 1] {
            let (from, to) = (PROGRAM[kind].parse().unwrap(), SERVICE[kind].parse().unwrap());
            let mut a = Tcp::connect(from, to, now);
            let mut packets = Vec::new();
            a.poll(now, [], &mut |p| packets.push(p.to_vec()));
            // What the system says if nobody listens.
            let answer = refusal(&Packet::parse(&packets[0]).unwrap()).unwrap();
            a.poll(now, [&answer[..]], &mut |_| {});
            assert_eq!(a.progress(), Progress::Reset);
            // The program changes its mind.
            let (mut a, mut b, answers) = pair(kind, now);
            a.reset();
            let mut packets = Vec::new();
            a.poll(now, answers.iter().map(|p| &p[..]), &mut |p| packets.push(p.to_vec()));
            b.poll(now, packets.iter().map(|p| &p[..]), &mut |_| {});
            assert_eq!(b.progress(), Progress::Reset);

            // The other side has forgotten the connection.
            let (mut a, _, answers) = pair(kind, now);
            a.write(b"hello");
            let mut packets = Vec::new();
            a.poll(now, answers.iter().map(|p| &p[..]), &mut |p| packets.push(p.to_vec()));
            let answer = refusal(&Packet::parse(&packets[0]).unwrap()).unwrap();
            assert!(refusal(&Packet::parse(&answer).unwrap()).is_none());
            a.poll(now, [&answer[..]], &mut |_| {});
            assert_eq!(a.progress(), Progress::Reset);
        }
    }

    #[test]
    fn lost_ends_are_noticed() {
        let mut now = Instant::now();
        let [mut a, b] = open(0, now);
        // The system has forgotten the connection, and its last packet was lost.
        drop(b);
        let mut asked = 0;
        while a.tcp.progress() == Progress::Open {
            now = a.tcp.next().unwrap().max(now + Duration::from_millis(1));
            asked += a.poll(now).len();
        }
        assert!((1..100).contains(&asked), "{asked}");
        assert_eq!(a.tcp.progress(), Progress::Reset);
    }

    #[test]
    fn only_first_packets_start_connections() {
        let now = Instant::now();
        let mut a = Tcp::connect(PROGRAM[0].parse().unwrap(), SERVICE[0].parse().unwrap(), now);
        let mut packet = Vec::new();
        a.poll(now, [], &mut |p| packet = p.to_vec());
        for (flags, is_start) in [(SYN, true), (SYN | ACK, false), (SYN | FIN, false), (0, false)] {
            packet[33] = flags;
            let packet = Packet::parse(&packet).unwrap();
            assert_eq!(Segment::of(&packet).unwrap().is_start(), is_start);
            assert_eq!(Tcp::accept(&packet, now).is_some(), is_start);
        }
        // A part of a packet.
        packet[33] = SYN;
        packet[6] = 0x20;
        assert_eq!(Segment::of(&Packet::parse(&packet).unwrap()), None);
    }

    /// Another implementation, which exchanges content with this one.
    mod other {
        use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
        use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
        use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
        use smoltcp::time::Instant as Time;
        use smoltcp::wire::{HardwareAddress, IpCidr};

        use super::*;

        /// Packets to it, and from it.
        #[derive(Default)]
        struct Wire(VecDeque<Vec<u8>>, Vec<Vec<u8>>);

        struct In(Vec<u8>);
        struct Out<'a>(&'a mut Vec<Vec<u8>>);

        impl phy::RxToken for In {
            fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
                f(&self.0)
            }
        }

        impl phy::TxToken for Out<'_> {
            fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
                self.0.push(vec![0; len]);
                f(self.0.last_mut().unwrap())
            }
        }

        impl Device for Wire {
            type RxToken<'a> = In;
            type TxToken<'a> = Out<'a>;

            fn receive(&mut self, _: Time) -> Option<(In, Out<'_>)> {
                Some((In(self.0.pop_front()?), Out(&mut self.1)))
            }

            fn transmit(&mut self, _: Time) -> Option<Out<'_>> {
                Some(Out(&mut self.1))
            }

            // It checks all sums.
            fn capabilities(&self) -> DeviceCapabilities {
                let mut c = DeviceCapabilities::default();
                (c.medium, c.max_transmission_unit) = (Medium::Ip, MTU);
                c
            }
        }

        struct Other {
            wire: Wire,
            interface: Interface,
            sockets: SocketSet<'static>,
            socket: SocketHandle,
        }

        impl Other {
            fn new(here: SocketAddr, buffer: usize) -> Self {
                let mut wire = Wire::default();
                let config = Config::new(HardwareAddress::Ip);
                let mut interface = Interface::new(config, &mut wire, Time::ZERO);
                interface
                    .update_ip_addrs(|all| all.push(IpCidr::new(here.ip().into(), 0)).unwrap());
                let buffers = [(); 2].map(|()| SocketBuffer::new(vec![0; buffer]));
                let [receive, send] = buffers;
                let mut sockets = SocketSet::new(Vec::new());
                let socket = sockets.add(Socket::new(receive, send));
                Self { wire, interface, sockets, socket }
            }

            fn socket(&mut self) -> &mut Socket<'static> {
                self.sockets.get_mut(self.socket)
            }
        }

        /// Without losses, because the other one has mistakes that would matter then.
        fn run(seed: u64) {
            let mut random = Random(seed);
            let start = Instant::now();
            let mut now = start;
            let kind = (seed % 2) as usize;
            let (program, service) =
                (PROGRAM[kind].parse().unwrap(), SERVICE[kind].parse().unwrap());
            // Its windows are only scaled if the buffer is large enough.
            let buffer = [3_000, 60_000, 500_000][random.next(3) as usize];
            let mut other = Other::new(program, buffer);
            let mut packets = Vec::new();
            let is_accepting = random.is(50);
            let mut tcp = if is_accepting {
                let Other { interface, sockets, socket, wire } = &mut other;
                let socket = sockets.get_mut::<Socket<'_>>(*socket);
                socket.connect(interface.context(), service, program).unwrap();
                interface.poll(Time::ZERO, wire, sockets);
                Tcp::accept(&Packet::parse(&wire.1.remove(0)).unwrap(), now).unwrap()
            } else {
                other.socket().listen(program).unwrap();
                Tcp::connect(service, program, now)
            };
            let len = [0, 1, 5_000, 600_000];
            let [to_other, to_us] = [(); 2].map(|()| {
                let len = len[random.next(4) as usize];
                content(&mut random, len)
            });
            let (mut rest, mut received) = (&to_us[..], Vec::new());
            let mut has_closed = false;
            tcp.poll(now, [], &mut |p| packets.push(p.to_vec()));
            let mut end = End::new(tcp, to_other.clone());
            loop {
                assert!(now - start < Duration::from_secs(600), "stuck with seed {seed}");
                other.wire.0.extend(packets.drain(..));
                let time = Time::from_micros((now - start).as_micros() as i64);
                other.interface.poll(time, &mut other.wire, &mut other.sockets);
                let most = random.next(100_000) as usize;
                let program = other.socket();
                if random.is(70) {
                    if program.may_send() && !rest.is_empty() {
                        let n = program.send_slice(&rest[..most.min(rest.len())]).unwrap();
                        rest = &rest[n..];
                    }
                    while program.can_recv() {
                        program.recv(|d| (d.len(), received.extend_from_slice(d))).unwrap();
                    }
                    // It would ignore after that how much more this side can take.
                    if rest.is_empty() && program.send_queue() == 0 && program.may_send() {
                        program.close();
                        has_closed = true;
                    }
                }
                let state = program.state();
                assert!(!matches!(state, State::Closed) || has_closed, "seed {seed}");
                let is_quiet = other.wire.1.is_empty();
                end.inbox.extend(other.wire.1.drain(..));
                if random.is(70) {
                    end.exchange(most);
                }
                packets.extend(end.poll(now));
                assert_ne!(end.tcp.progress(), Progress::Reset, "seed {seed}");
                let is_over = matches!(state, State::Closed | State::TimeWait);
                if is_over && end.tcp.progress() == Progress::Done {
                    break;
                }
                if is_quiet && packets.is_empty() {
                    now += Duration::from_millis(1 + random.next(50));
                }
            }
            end.exchange(usize::MAX);
            let program = other.socket();
            while program.can_recv() {
                program.recv(|d| (d.len(), received.extend_from_slice(d))).unwrap();
            }
            assert!(end.received == to_us && received == to_other, "seed {seed}");
        }

        #[test]
        fn others_understand_it() {
            (0..300).for_each(run);
        }
    }
}

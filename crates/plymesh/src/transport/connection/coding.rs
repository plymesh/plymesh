//! Repairs, from which the peer can restore what gets lost, see [`coding`](crate::coding).
//!
//! While a class is protected, the data in every packet is a unit. When nothing more follows
//! for now, the encoder makes repairs, and another path carries them. If there is only one, it
//! has to take them, too, but only while packets get lost.
//!
//! If a unit gets lost, it is not sent again as long as there are enough repairs that can
//! replace it and arrive as early. The peer reports what it restored together with the next
//! acknowledgements. Without such a report in time, the data is sent again after all, so
//! nothing depends on what a code or the peer does.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::carrier::Remote;
use plymesh_proto::session::{MAX_PAYLOAD, PathId};
use plymesh_proto::{MAX_PACKET, Time, hash_of_name, params};

use super::super::congestion::MAX_ACK_DELAY;
use super::super::frame::{CodeId, Frame, MAX_CHANNELS, Violation, put_restored};
use super::super::path::{Content, Outcome, PacketId, Path, UnitId};
use super::super::ranges::RangeSet;
use super::paths::Role;
use super::traffic::Carriers;
use super::{Connection, NUMBERED_OVERHEAD};
use crate::coding::{
    Code, Context, Decoder, Encoder, MAX_REPAIR, MAX_UNIT, ReedSolomon, Repair, Wanted, are_allowed,
};
use crate::policy::Mode;

/// Codes that a node tells its peers about.
pub const MAX_CODES: usize = 4;
/// Codes of the peer that a frame can refer to.
pub const MAX_PEER_CODES: usize = 16;
/// Units after which there are repairs, even if more follow.
const MAX_GROUP: usize = 32;
/// The same after this time.
const MAX_WAIT: Duration = Duration::from_millis(20);
/// Later the peer has noticed that something is missing.
const MAX_AGE: Duration = Duration::from_millis(100);
const MAX_WAITING: usize = 256;
/// Datagrams are worthless after that.
const DATAGRAM_AGE: Duration = Duration::from_millis(150);
/// If repairs have to take the same path as the data, they come this much later at most, so
/// that not both get lost at the same time.
const MAX_PAUSE: Duration = Duration::from_millis(20);
/// What a packet with a unit or a repair needs in addition.
const OVERHEAD: usize = MAX_PACKET - MAX_PAYLOAD + 4;
/// Kind, code and number of a unit.
const UNIT_HEADER: usize = 10;
/// A unit has at least this much space.
const MIN_UNIT: usize = 64;
/// Acknowledgements that report what was restored. If all get lost, the data is sent again.
const REPORTS: u8 = 3;
/// Restored units that are reported.
const MAX_REPORTED: u64 = 128;

/// What stands for the name of a code in the handshake.
pub type CodeHash = [u8; 8];

/// Codes of this node, the preferred ones first.
#[derive(Clone)]
pub struct Codes(Arc<[(CodeHash, Arc<dyn Code>)]>);

impl Default for Codes {
    fn default() -> Self {
        Self::new([]).expect("there is space for one")
    }
}

impl Codes {
    /// Adds the one that is always there. The error says what is wrong.
    pub fn new(codes: impl IntoIterator<Item = Arc<dyn Code>>) -> Result<Self, &'static str> {
        let mut all: Vec<(CodeHash, Arc<dyn Code>)> = Vec::new();
        for code in codes.into_iter().chain([Arc::new(ReedSolomon) as Arc<dyn Code>]) {
            let id = hash_of_name(code.name());
            // Which one is meant would be unclear.
            if all.iter().any(|(i, _)| *i == id) {
                return Err("two codes have the same name");
            }
            all.push((id, code));
        }
        if all.len() > MAX_CODES {
            return Err("at most three codes can be added");
        }
        Ok(Self(all.into()))
    }

    /// Adds them to [`Settings::encode`](super::Settings::encode).
    pub fn encode(&self, out: &mut Vec<u8>) {
        let ids: Vec<_> = self.0.iter().flat_map(|(id, _)| *id).collect();
        params::put(out, super::key::CODES, &ids);
    }

    /// The first one that the peer also has, and its place in the list of the peer.
    fn choose(&self, peer: &[CodeHash]) -> Option<(u8, Arc<dyn Code>)> {
        self.0.iter().find_map(|(id, code)| {
            let place = peer.iter().position(|p| p == id)?;
            Some((place as u8, code.clone()))
        })
    }
}

/// What was sent in one unit.
struct Unit {
    /// Only streams. Datagrams are never sent again.
    content: Vec<Content>,
    sent_at: Time,
    packet: PacketId,
    /// If it is lost, it is sent again unless it was restored by then.
    until: Option<Time>,
    /// There is a repair for it.
    protected: bool,
}

/// Repairs that wait to be sent.
struct Queued {
    on: PathId,
    repair: Repair,
    from: Time,
    until: Time,
}

/// Units and repairs of one class.
struct Sender {
    encoder: Box<dyn Encoder>,
    next: u64,
    /// Those that the peer does not have, as far as is known.
    units: BTreeMap<u64, Unit>,
    /// Lost ones that the peer can probably restore.
    lost: BTreeSet<u64>,
    /// Where the units since the last repairs were sent, and when the first one was.
    pending: Vec<PathId>,
    since: Time,
    /// Taken from the allowance for the repairs.
    paid: usize,
    queue: VecDeque<Queued>,
}

impl Sender {
    fn forget(&mut self, number: u64) -> Vec<Content> {
        self.lost.remove(&number);
        self.units.remove(&number).map(|u| u.content).unwrap_or_default()
    }
}

/// A repair that arrives at the peer, or did so a short time ago.
struct OnWay {
    id: u64,
    channel: u8,
    covers: Range<u64>,
    path: PathId,
    acked: bool,
    arrives: Time,
    /// The peer has reported by then what it could restore.
    reported: Time,
}

struct Receiver {
    code: u8,
    decoder: Box<dyn Decoder>,
    restored: RangeSet,
    reports: u8,
}

/// The unit in the packet that is being built.
#[derive(Clone, Copy)]
pub(super) struct Current {
    id: UnitId,
    pub start: usize,
}

pub(super) struct Coding {
    codes: Codes,
    /// For sending, with its place in the list of the peer.
    code: Option<(u8, Arc<dyn Code>)>,
    senders: BTreeMap<u8, Sender>,
    receivers: BTreeMap<u8, Receiver>,
    on_way: Vec<OnWay>,
    next_repair: u64,
    current: Option<Current>,
    /// When to look again whether something has to be sent again.
    check_at: Option<Time>,
    /// How many units were restored here.
    pub restored: u64,
}

impl Coding {
    pub fn new(codes: Codes, peer: &[CodeHash]) -> Self {
        Self {
            code: codes.choose(peer),
            codes,
            senders: BTreeMap::new(),
            receivers: BTreeMap::new(),
            on_way: Vec::new(),
            next_repair: 0,
            current: None,
            check_at: None,
            restored: 0,
        }
    }

    #[cfg(test)]
    pub fn name(&self) -> Option<&str> {
        self.code.as_ref().map(|(_, code)| code.name())
    }

    pub fn check_at(&self) -> Option<Time> {
        self.check_at
    }

    /// Begins anew, except for what was lost.
    pub fn forget_waiting(&mut self) {
        for s in self.senders.values_mut() {
            s.encoder.expired(0..s.next);
            s.paid = 0;
            s.pending.clear();
            s.queue.clear();
        }
    }

    fn sender(&mut self, class: usize) -> Option<&mut Sender> {
        self.senders.get_mut(&(class as u8))
    }

    fn receiver(&mut self, id: CodeId) -> Result<&mut Receiver, Violation> {
        let (_, code) = self.codes.0.get(usize::from(id.code)).ok_or(Violation("unknown code"))?;
        let r = self.receivers.entry(id.channel).or_insert_with(|| Receiver {
            code: id.code,
            decoder: code.decoder(&Context::default()),
            restored: RangeSet::default(),
            reports: 0,
        });
        match r.code == id.code {
            true => Ok(r),
            false => Err(Violation("another code")),
        }
    }

    pub fn is_unit(&self) -> bool {
        self.current.is_some()
    }

    pub fn take_current(&mut self) -> Option<Current> {
        self.current.take()
    }

    /// The peer has a unit.
    pub fn on_known(&mut self, id: UnitId) -> Vec<Content> {
        let Some(s) = self.senders.get_mut(&id.channel) else { return Vec::new() };
        if s.units.contains_key(&id.number) {
            s.encoder.received(id.number..id.number + 1);
        }
        s.forget(id.number)
    }

    pub fn on_lost(&mut self, id: UnitId) {
        if let Some(s) = self.senders.get_mut(&id.channel)
            && s.units.contains_key(&id.number)
        {
            s.lost.insert(id.number);
        }
    }

    pub fn on_repair_acked(&mut self, id: u64) {
        self.on_way.iter_mut().filter(|r| r.id == id).for_each(|r| r.acked = true);
    }

    fn has_lost(&self) -> bool {
        self.senders.values().any(|s| !s.lost.is_empty())
    }
}

fn check_restored(restored: Vec<(u64, Vec<u8>)>) -> Result<Vec<(u64, Vec<u8>)>, Violation> {
    match are_allowed(&restored, &Context::default()) {
        true => Ok(restored),
        false => Err(Violation("too much was restored")),
    }
}

impl Connection {
    // Sending

    /// Whether to protect the data that is sent next on a path.
    pub(super) fn protects(&self, class: usize, i: usize, role: Role, carriers: &Carriers) -> bool {
        let is_small = |d: &Vec<u8>| d.len() + NUMBERED_OVERHEAD <= MAX_UNIT;
        let first = self.datagrams_out.front().filter(|_| self.has_datagrams(class));
        let stream = self.flows[class].ready.front().and_then(|id| self.streams.get(id));
        let rate = match first {
            Some(_) => self.datagram_load.rate,
            None => stream.map_or(0.0, |s| s.load.rate),
        };
        self.coding.code.is_some()
            && self.rule(class).mode == Mode::Protect
            && class < MAX_CHANNELS.into()
            && matches!(role, Role::Lead | Role::Data)
            && (carriers.paths.len() > 1 || self.paths[i].is_lossy())
            && first.is_none_or(is_small)
            && self.flows[class].extra.is_enough(rate)
    }

    /// Starts a unit in a packet, if there is space for it.
    pub(super) fn start_unit(&mut self, class: usize, out: &mut Vec<u8>) {
        let Some((code, _)) = self.coding.code else { return };
        if out.len() + UNIT_HEADER + MIN_UNIT > MAX_PAYLOAD {
            return;
        }
        let channel = class as u8;
        let number = self.coding.sender(class).map_or(0, |s| s.next);
        Frame::Unit { code: CodeId { channel, code }, number }.encode(out);
        let id = UnitId { channel, number };
        self.coding.current = Some(Current { id, start: out.len() });
    }

    /// How long the packet can get.
    pub(super) fn end_of_packet(&self) -> usize {
        self.coding.current.map_or(MAX_PAYLOAD, |c| MAX_PAYLOAD.min(c.start + MAX_UNIT))
    }

    /// There was nothing to put into the unit.
    pub(super) fn cancel_empty_unit(&mut self, before: usize, out: &mut Vec<u8>) {
        if self.coding.current.is_some_and(|c| c.start == out.len()) {
            self.coding.current = None;
            out.truncate(before);
        }
    }

    pub(super) fn on_unit_sent(
        &mut self,
        class: usize,
        i: usize,
        unit: Current,
        payload: &[u8],
        mut content: Vec<Content>,
        now: Time,
    ) {
        let Some((_, code)) = &self.coding.code else { return };
        let path = &mut self.paths[i];
        path.last_is_unit(unit.id);
        let packet = (path.id, path.last_number().unwrap_or_default());
        let s = self.coding.senders.entry(unit.id.channel).or_insert_with(|| Sender {
            encoder: code.encoder(&Context::default()),
            next: 0,
            units: BTreeMap::new(),
            lost: BTreeSet::new(),
            pending: Vec::new(),
            since: now,
            paid: 0,
            queue: VecDeque::new(),
        });
        let data = &payload[unit.start..];
        content.retain(|c| matches!(c, Content::Stream { .. }));
        s.encoder.sent(unit.id.number, data);
        s.units.insert(
            unit.id.number,
            Unit { content, sent_at: now, packet, until: None, protected: false },
        );
        s.next = unit.id.number + 1;
        if s.pending.is_empty() {
            s.since = now;
        }
        s.pending.push(path.id);
        s.paid += data.len() + OVERHEAD;
        self.flows[class].extra.take((data.len() + OVERHEAD) as f64);
    }

    /// Whether repairs of a class are to be made or sent.
    pub(super) fn has_repairs(&self, class: usize) -> bool {
        let s = self.coding.senders.get(&(class as u8));
        s.is_some_and(|s| !s.pending.is_empty() || !s.queue.is_empty())
    }

    /// Makes repairs for what was sent, if nothing follows for now.
    pub(super) fn make_repairs(&mut self, class: usize, carriers: &Carriers, now: Time) {
        let has_work = self.has_work(class);
        let Some(s) = self.coding.senders.get_mut(&(class as u8)) else { return };
        let is_due = !has_work || s.pending.len() >= MAX_GROUP || now >= s.since + MAX_WAIT;
        if s.pending.is_empty() || !is_due {
            return;
        }
        let is_old = |u: &Unit| u.content.is_empty() && now > u.sent_at + DATAGRAM_AGE;
        let old: Vec<_> = s.units.iter().filter(|(_, u)| is_old(u)).map(|(n, _)| *n).collect();
        for n in old {
            s.encoder.expired(n..n + 1);
            s.forget(n);
        }
        let (units, paid) = (std::mem::take(&mut s.pending), std::mem::take(&mut s.paid));
        let max = units.len();
        let same_path = carriers.paths.len() < 2;
        let last = units.last().and_then(|id| self.paths.iter().find(|p| p.id == *id));
        let Some(last) = last.filter(|p| !same_path || p.is_lossy()) else {
            self.flows[class].extra.give(paid as f64);
            return s.encoder.expired(s.next - max as u64..s.next);
        };
        let pause = if same_path { (last.rtt.get() / 8).min(MAX_PAUSE) } else { Duration::ZERO };
        let from = now + pause;
        let mut cost = 0;
        let mut repairs = s.encoder.repair(Wanted { max, same_path });
        debug_assert!(repairs.len() <= max, "the code violates the interface");
        repairs.truncate(max);
        let count = repairs.len();
        for (n, repair) in repairs.into_iter().enumerate() {
            let is_valid = repair.data.len() <= MAX_REPAIR && repair.covers.end <= s.next;
            debug_assert!(is_valid, "the code violates the interface");
            if !is_valid {
                continue;
            }
            cost += repair.data.len() + OVERHEAD;
            if s.queue.len() == MAX_WAITING {
                s.queue.pop_front();
            }
            // If a path fails, the other one has as many repairs as there were units on it.
            let unit = units[n * max / count];
            let mut others = carriers.paths.iter().map(|(i, _)| self.paths[*i].id);
            let on = others.find(|id| *id != unit).unwrap_or(last.id);
            s.queue.push_back(Queued { on, repair, from, until: from + MAX_AGE });
        }
        self.flows[class].extra.give(paid as f64 - cost as f64);
    }

    /// The next packet with a repair.
    pub(super) fn next_repair(&mut self, class: usize, now: Time) -> Option<(Remote, Vec<u8>)> {
        let mut at = 0;
        while let Some(s) = self.coding.senders.get_mut(&(class as u8))
            && let Some(q) = s.queue.get(at)
        {
            if now < q.from {
                at += 1;
                continue;
            }
            let on = q.on;
            // The peer may have everything meanwhile.
            let is_useful = now < q.until && s.units.range(q.repair.covers.clone()).count() > 0;
            let path = self.paths.iter().position(|p| p.id == on);
            let works = |i: &usize| {
                let p = &self.paths[*i];
                p.usable && !p.is_suspicious() && self.may_carry(class, p)
            };
            let path = path.filter(works).filter(|_| is_useful);
            if let Some(i) = path
                && !self.may_send(class, i, now)
            {
                at += 1;
                continue;
            }
            let (_, repair) =
                self.coding.sender(class)?.queue.remove(at).map(|q| (q.on, q.repair))?;
            let Some(i) = path else {
                self.flows[class].extra.give((repair.data.len() + OVERHEAD) as f64);
                continue;
            };
            return self.send_repair(class, i, repair, now);
        }
        None
    }

    fn send_repair(
        &mut self,
        class: usize,
        i: usize,
        repair: Repair,
        now: Time,
    ) -> Option<(Remote, Vec<u8>)> {
        let (code, _) = self.coding.code.as_ref()?;
        let mut out = Vec::with_capacity(MAX_PAYLOAD);
        let channel = class as u8;
        Frame::Repair { code: CodeId { channel, code: *code }, data: &repair.data }
            .encode(&mut out);
        let id = self.coding.next_repair;
        self.coding.next_repair += 1;
        let mut content = vec![Content::Repair(id)];
        if i != 0 {
            self.paths[i].resume(now);
        }
        if out.len() < MAX_PAYLOAD / 2 {
            self.put_acks(i, &mut out, &mut content, now);
        }
        let packet = self.send_payload(i, &out, Some(content), true, now)?;
        // Otherwise this path may have failed.
        if !self.paths[i].is_probing() {
            self.protect_next(channel, repair.covers.clone(), true);
            let p = &self.paths[i];
            self.coding.on_way.retain(|r| now < r.reported);
            self.coding.on_way.push(OnWay {
                id,
                channel,
                covers: repair.covers,
                path: p.id,
                acked: false,
                arrives: now + p.delay(),
                reported: now + p.rtt.loss_delay() + MAX_ACK_DELAY,
            });
        }
        Some((self.paths[i].remote, packet))
    }

    /// One more unit in this range has a repair, or one less.
    fn protect_next(&mut self, channel: u8, covers: Range<u64>, protected: bool) {
        let Some(s) = self.coding.senders.get_mut(&channel) else { return };
        let next = s.units.range_mut(covers).map(|(_, u)| u).find(|u| u.protected != protected);
        let Some(unit) = next else { return };
        unit.protected = protected;
        let (path, number) = unit.packet;
        if let Some(p) = self.paths.iter_mut().find(|p| p.id == path) {
            p.protect(number, protected);
        }
    }

    pub(super) fn on_repair_lost(&mut self, id: u64) {
        let on_way = &mut self.coding.on_way;
        if let Some(i) = on_way.iter().position(|r| r.id == id) {
            let r = on_way.remove(i);
            self.protect_next(r.channel, r.covers, false);
        }
    }

    /// Whether a repair waits that a path can take which is free now.
    pub(super) fn can_repair(
        &self,
        class: usize,
        is_free: impl Fn(usize) -> bool,
        now: Time,
    ) -> bool {
        let Some(s) = self.coding.senders.get(&(class as u8)) else { return false };
        let is_free = |id: PathId| self.paths.iter().position(|p| p.id == id).is_none_or(&is_free);
        s.queue.iter().any(|q| now >= q.from && is_free(q.on))
    }

    /// When the next repair may be sent that has to wait.
    pub(super) fn repair_at(&self, now: Time) -> Option<Time> {
        let all = self.coding.senders.values().flat_map(|s| &s.queue);
        all.map(|q| q.from).filter(|at| *at > now).min()
    }

    /// The lost units that the peer probably cannot restore in time.
    pub(super) fn not_restored(&mut self, now: Time) -> Vec<Content> {
        self.coding.check_at = None;
        if !self.coding.has_lost() {
            return Vec::new();
        }
        let working = self.paths.iter().filter(|p| p.usable && !p.is_probing());
        let soon = now + working.map(Path::delay).min().unwrap_or(self.main().delay());
        let works =
            |id: PathId| self.paths.iter().any(|p| p.id == id && p.usable && !p.is_probing());
        self.coding.on_way.retain(|r| now < r.reported);
        let is_near = |r: &&OnWay| r.acked || r.arrives <= soon && works(r.path);
        let near: Vec<_> = self.coding.on_way.iter().filter(is_near).collect();
        let mut used = BTreeSet::new();
        let mut out = Vec::new();
        for (channel, s) in &mut self.coding.senders {
            for n in std::mem::take(&mut s.lost) {
                let covers = |r: &&&OnWay| r.channel == *channel && r.covers.contains(&n);
                let latest = near.iter().filter(covers).map(|r| r.reported).max();
                // More repairs may follow all the time, but the peer had its chance.
                let until = s.units.get_mut(&n).and_then(|u| {
                    u.until = u.until.or(latest);
                    u.until.filter(|at| now < *at)
                });
                // Each makes up for one that is lost.
                let repair = near.iter().filter(covers).find(|r| !used.contains(&r.id));
                match (repair, until) {
                    (Some(r), Some(until)) => {
                        used.insert(r.id);
                        s.lost.insert(n);
                        let check_at = self.coding.check_at.map_or(until, |at| at.min(until));
                        self.coding.check_at = Some(check_at);
                    }
                    _ => {
                        out.extend(s.forget(n));
                        s.encoder.expired(n..n + 1);
                    }
                }
            }
        }
        out
    }

    /// The peer has restored these.
    pub(super) fn on_restored(
        &mut self,
        channel: u8,
        ranges: &[Range<u64>],
        now: Time,
    ) -> Result<(), Violation> {
        let next = self.coding.senders.get(&channel).map_or(0, |s| s.next);
        if ranges[0].end > next {
            return Err(Violation("restored a unit that was never sent"));
        }
        let mut acked = Vec::new();
        for r in ranges {
            let Some(s) = self.coding.senders.get(&channel) else { continue };
            let known: Vec<_> = s.units.range(r.clone()).map(|(n, _)| *n).collect();
            for number in known {
                acked.extend(self.coding.on_known(UnitId { channel, number }));
            }
        }
        self.process(Outcome { acked, ..Outcome::default() }, now);
        Ok(())
    }

    // Receiving

    /// Returns what can be restored with this, to be passed to
    /// [`on_restored_unit`](Self::on_restored_unit).
    pub(super) fn on_unit(
        &mut self,
        code: CodeId,
        number: u64,
        data: &[u8],
    ) -> Result<Vec<(u64, Vec<u8>)>, Violation> {
        if data.len() > MAX_UNIT {
            return Err(Violation("unit too large"));
        }
        let restored = self.coding.receiver(code)?.decoder.unit(number, data);
        check_restored(restored)
    }

    pub(super) fn on_repair(
        &mut self,
        code: CodeId,
        data: &[u8],
    ) -> Result<Vec<(u64, Vec<u8>)>, Violation> {
        let restored = self.coding.receiver(code)?.decoder.repair(data);
        check_restored(restored.map_err(|_| Violation("invalid repair"))?)
    }

    /// Something was restored, and will be reported.
    pub(super) fn report(&mut self, channel: u8, number: u64) {
        self.coding.restored += 1;
        if let Some(r) = self.coding.receivers.get_mut(&channel) {
            r.restored.insert(number..number + 1);
            let end = r.restored.iter().next_back().map_or(0, |r| r.end);
            r.restored.remove(0..end.saturating_sub(MAX_REPORTED));
            r.reports = REPORTS;
        }
    }

    /// Reports what was restored, together with an acknowledgement.
    pub(super) fn put_reports(&mut self, out: &mut Vec<u8>) {
        for (channel, r) in self.coding.receivers.iter_mut().filter(|(_, r)| r.reports > 0) {
            // There are usually one or two ranges, and rarely more than ten.
            if out.len() + 8 * r.restored.len().min(32) > MAX_PAYLOAD / 2 {
                return;
            }
            put_restored(out, *channel, &r.restored);
            r.reports -= 1;
            if r.reports == 0 {
                r.restored = RangeSet::default();
            }
        }
    }
}

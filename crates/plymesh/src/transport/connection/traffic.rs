//! Which paths the data of the application may take, according to the policy.
//!
//! The main path of a connection is always the best one that works. Control frames use it even
//! if the policy sends all data elsewhere.

use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::carrier::Remote;
use plymesh_proto::identity::NodeId;
use plymesh_proto::session::{MAX_PAYLOAD, PathId};
use plymesh_proto::{Relayed, Time};

use super::super::path::Path;
use super::Connection;
use super::classes::{HIGH, PERIOD};
use super::copies::{Allowance, Copy, Protection};
use super::datagrams::FlowId;
use super::paths::rank;
use crate::policy::{LineSet, Mode, Rule, Rules};

/// A tier that was left sooner than this was not worth it.
const BRIEF: Duration = Duration::from_secs(10);
/// Large amounts leave room for small ones for this long after the last of those.
const RECENT: Duration = Duration::from_secs(1);
/// How long to wait before the next attempt then. Doubles each time.
const FIRST_PENALTY: Duration = Duration::from_secs(1);
const MAX_PENALTY: Duration = Duration::from_secs(60);
/// Lines take too little if more than this is waiting for them, in time they need for it.
const OVERFLOW: Duration = Duration::from_millis(100);
/// Remotes whose lines are remembered.
const MAX_KNOWN: usize = 256;
/// Reserved for one packet, including what is added to the payload.
const RESERVED: usize = MAX_PAYLOAD + 64;

/// Why a connection uses another tier now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TierChange {
    /// There is more to send.
    RateRose,
    /// There was less to send for some time.
    RateFell,
    NewPolicy,
}

/// What a connection does with one class of the data of the application, see
/// [`Policy`](crate::Policy).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Traffic {
    pub class: String,
    /// Number of the tier in use, starting with 0.
    pub tier: usize,
    /// The data rate during the last tenth of a second, without anything that was repeated.
    pub mbit: f64,
    /// Lines of this tier, and how much is sent over each of them. This includes everything
    /// that was sent there. A path can belong to several lines.
    pub lines: Vec<(String, f64)>,
    /// None of these lines works. The data takes another way, or waits.
    pub lines_fail: bool,
    /// The lines cannot take everything, but the next tier begins at a higher rate than they
    /// can take. [`Tier::overflow`](crate::Tier::overflow) would use more of them.
    pub is_full: bool,
    /// If the data is sent twice, how much this helps.
    pub protection: Option<Protection>,
    /// Why this tier was chosen last, and how long ago.
    pub changed: Option<(TierChange, Duration)>,
}

#[derive(Debug)]
pub(super) struct Selection {
    pub rules: Arc<Rules>,
    /// Lines of remotes, until something changes.
    known: RefCell<HashMap<Remote, LineSet>>,
    /// Start of the period in which rates are measured now.
    period: Time,
}

/// The data of one class.
#[derive(Debug)]
pub(super) struct Flow {
    /// Streams that have something to send.
    pub ready: VecDeque<u64>,
    /// Datagrams, too.
    pub datagrams: VecDeque<FlowId>,
    /// Which of both had the last packet, if there are both.
    pub streams_next: bool,
    pub copies: VecDeque<Copy>,
    pub extra: Allowance,
    /// New data sent in the current period.
    pub bytes: u64,
    /// When something was sent last.
    pub sent_at: Option<Time>,
    /// Bytes per second in the last one.
    rate: f64,
    tier: usize,
    entered_at: Time,
    changed: Option<(TierChange, Time)>,
    /// Since when the rate is too low for this tier, and the highest one it was enough for.
    low: Option<(Time, usize)>,
    penalty: Duration,
    /// No higher tier before this.
    held_until: Time,
    /// The path that comes first for data.
    lead: Option<PathId>,
}

/// Paths for data in the order in which they are used.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Carriers {
    /// Index of the path, and whether it is only for what others cannot take.
    pub paths: Vec<(usize, bool)>,
    /// These are not what the policy asks for.
    is_fallback: bool,
    /// Each of the two gets everything.
    pub twice: bool,
}

impl Selection {
    pub fn new(rules: Arc<Rules>, now: Time) -> Self {
        Self { rules, known: RefCell::default(), period: now }
    }
}

impl Flow {
    pub fn new(now: Time) -> Self {
        Self {
            ready: VecDeque::new(),
            datagrams: VecDeque::new(),
            streams_next: false,
            copies: VecDeque::new(),
            extra: Allowance::new(now),
            bytes: 0,
            sent_at: None,
            rate: 0.0,
            tier: 0,
            entered_at: now,
            changed: None,
            low: None,
            penalty: Duration::ZERO,
            held_until: now,
            lead: None,
        }
    }

    /// Whether anything may be sent twice now.
    pub fn may_copy(&self) -> bool {
        self.extra.is_enough(0.0)
    }

    /// A period of this length is over.
    fn on_period(&mut self, tiers: &[Rule], rules: &Rules, time: Duration, now: Time) {
        self.rate = std::mem::take(&mut self.bytes) as f64 / time.as_secs_f64();
        let highest = |factor: f64| {
            let enough = tiers.iter().rposition(|t| t.from * factor <= self.rate);
            enough.unwrap_or(0)
        };
        let (higher, kept) = (highest(1.0), highest(rules.keep));
        if higher > self.tier && now >= self.held_until {
            self.enter(higher, TierChange::RateRose, now);
        } else if kept >= self.tier {
            self.low = None;
        } else {
            // There may have been nothing at all for long.
            let (since, best) = self.low.unwrap_or((now - time + PERIOD, 0));
            let best = best.max(kept);
            self.low = Some((since, best));
            if now >= since + rules.delay {
                let was_brief = now < self.entered_at + BRIEF + rules.delay;
                self.penalty = match was_brief {
                    true => (2 * self.penalty).clamp(FIRST_PENALTY, MAX_PENALTY),
                    false => Duration::ZERO,
                };
                self.held_until = now + self.penalty;
                self.enter(best, TierChange::RateFell, now);
            }
        }
    }

    fn enter(&mut self, tier: usize, why: TierChange, now: Time) {
        (self.tier, self.entered_at, self.low) = (tier, now, None);
        self.changed = Some((why, now));
    }
}

impl Connection {
    /// Which paths to use for data from now on.
    pub fn set_policy(&mut self, rules: Arc<Rules>, now: Time) {
        let old = std::mem::replace(&mut self.selection, Selection::new(rules, now));
        self.selection.period = old.period;
        self.forget_lines();
        self.classify_all();
        let rules = self.selection.rules.clone();
        let mut flows: Vec<_> = rules.classes.iter().map(|_| Flow::new(now)).collect();
        for f in &self.flows {
            for id in &f.ready {
                if let Some(s) = self.streams.get(id) {
                    flows[s.load.class].ready.push_back(*id);
                }
            }
        }
        for (id, q) in self.datagrams.iter().filter(|(_, q)| !q.is_empty()) {
            flows[q.load.class].datagrams.push_back(*id);
        }
        let loads = self.streams.values().map(|s| &s.load);
        let loads = loads.chain(self.datagrams.values().map(|q| &q.load));
        loads.for_each(|l| flows[l.class].rate += l.rate);
        for (new, class) in flows.iter_mut().zip(&rules.classes) {
            let mut before = old.rules.classes.iter().zip(&self.flows);
            new.lead = before.find(|(c, _)| c.name == class.name).and_then(|(_, f)| f.lead);
            let tier = class.tiers.iter().rposition(|t| t.from <= new.rate).unwrap_or(0);
            new.enter(tier, TierChange::NewPolicy, now);
        }
        self.flows = flows;
        self.coding.forget_waiting();
        self.paths.iter_mut().for_each(|p| p.slot = None);
        self.forget_trials();
    }

    /// Relays that the policy needs even if there is another one.
    pub fn named_relays(&self) -> &[NodeId] {
        &self.selection.rules.named
    }

    /// Whether the policy wants the peer to be found at another relay than the one of this
    /// node, and does not say how to get there.
    pub fn seeks_exit(&self) -> bool {
        self.selection.rules.seeks_exit
    }

    /// Must be called when paths may belong to other lines now.
    pub(super) fn forget_lines(&mut self) {
        self.selection.known.get_mut().clear();
        self.paths.iter_mut().for_each(|p| p.lines = Cell::default());
    }

    /// The lines of a path. This is needed several times for each packet.
    fn lines(&self, p: &Path) -> LineSet {
        p.lines.get().unwrap_or_else(|| {
            let lines = self.lines_of(&p.remote);
            p.lines.set(Some(lines));
            lines
        })
    }

    fn lines_of(&self, remote: &Remote) -> LineSet {
        let mut known = self.selection.known.borrow_mut();
        if let Some(lines) = known.get(remote) {
            return *lines;
        }
        if known.len() >= MAX_KNOWN {
            known.clear();
        }
        let lines = self.selection.rules.lines_of(remote, &self.nics);
        known.insert(*remote, lines);
        lines
    }

    /// Whether the policy needs this path because it has no other one for some line.
    pub(super) fn is_sought(&self, remote: &Remote) -> bool {
        let sought = self.selection.rules.sought;
        if sought == 0 {
            return false;
        }
        let lines = self.lines_of(remote);
        let has = |p: &Path| if p.usable { self.lines(p) } else { 0 };
        lines & self.selection.rules.denied == 0
            && lines & sought & !self.paths.iter().fold(0, |all, p| all | has(p)) != 0
    }

    /// What the policy says about a class now.
    pub(super) fn rule(&self, class: usize) -> &Rule {
        &self.selection.rules.classes[class].tiers[self.flows[class].tier]
    }

    /// Whether data of a class may be sent there to find out if it works.
    pub(super) fn may_carry(&self, class: usize, p: &Path) -> bool {
        let lines = self.lines(p);
        let rule = self.rule(class);
        lines & self.selection.rules.denied == 0
            && (!rule.waits || rule.lines.iter().any(|l| lines >> l & 1 == 1))
    }

    /// The paths for data of a class. `lead` is the one for control frames.
    pub(super) fn carriers(&self, class: usize, lead: usize, now: Time) -> Carriers {
        let rules = &self.selection.rules;
        let rule = self.rule(class);
        let lines = |i: usize| self.lines(&self.paths[i]);
        let is_usable = |i: usize| i == lead || self.is_fresh(&self.paths[i], now);
        let is_allowed = |i: usize| is_usable(i) && lines(i) & rules.denied == 0;
        let all = || (0..self.paths.len()).filter(|i| is_allowed(*i));
        let works = |i: &usize| !self.paths[*i].is_probing();
        let rank = |i: usize| rank(&self.paths[i].remote);

        let twice = rule.mode.needs_two();
        let mut found: Vec<(usize, bool)> = Vec::with_capacity(self.paths.len());
        for (n, line) in rule.lines.iter().enumerate() {
            let before = found.len();
            for i in all().filter(|i| lines(*i) >> line & 1 == 1 && works(i)) {
                if !found.iter().any(|(f, _)| *f == i) {
                    found.push((i, n > 0 && rule.mode == Mode::Overflow));
                }
            }
            // TCP is for networks without UDP.
            if found[before..].iter().any(|(i, _)| rank(*i) == 0) {
                let mut n = 0;
                found.retain(|(i, _)| {
                    n += 1;
                    n <= before || rank(*i) != 1
                });
            }
        }
        if twice && found.len() == 1 {
            // It costs nothing to go on until it is certain that a path has failed.
            let listed = rule.lines.iter().fold(0, |all: LineSet, l| all | 1 << l);
            let may_work = |i: &usize| lines(*i) & listed != 0 && !self.paths[*i].is_suspicious();
            found.extend(all().filter(|i| !works(i)).filter(may_work).map(|i| (i, false)));
        }
        let mut out = Carriers { paths: found, is_fallback: false, twice };
        if out.paths.is_empty() {
            out.is_fallback = true;
            // The best ones of what is left. Several relays rarely help, but several ways to
            // one do.
            let is_lead = |i: &usize| *i == lead;
            let best = all()
                .filter(works)
                .filter(|_| !rule.waits)
                .min_by_key(|i| (!is_lead(i), rank(*i), self.paths[*i].rtt.min()));
            if let Some(best) = best {
                let relay = |i: usize| match self.paths[i].remote {
                    Remote::Relayed { relay, .. } => Some(relay),
                    _ => None,
                };
                let same = |i: &usize| rank(*i) == rank(best) && relay(*i) == relay(best);
                out.paths.extend(all().filter(works).filter(same).map(|i| (i, false)));
            } else {
                // Nothing works for sure, but one of these might.
                let may_work = all().filter(|i| self.may_carry(class, &self.paths[*i]));
                out.paths.extend(may_work.min_by_key(|i| !is_lead(i)).map(|i| (i, false)));
            }
        }
        // Of the first line, the best comes first.
        let first = out.paths.iter().filter(|(_, spare)| !spare).map(|(i, _)| *i);
        let current =
            self.flows[class].lead.and_then(|id| self.paths.iter().position(|p| p.id == id));
        let contains = |i: &usize| first.clone().any(|f| f == *i);
        let chosen = match rule.mode {
            Mode::Fastest if !out.is_fallback => {
                let rtt = |i: usize| self.paths[i].rtt.min();
                let best = first.clone().min_by_key(|i| rtt(*i));
                let current = current.filter(contains).or(Some(lead).filter(contains));
                match (best, current) {
                    (Some(best), Some(old))
                        if rtt(best) + rtt(old) / 5 + Duration::from_millis(1) >= rtt(old) =>
                    {
                        Some(old)
                    }
                    _ => best,
                }
            }
            _ => Some(lead)
                .filter(contains)
                .or(current.filter(contains))
                .or_else(|| first.clone().min_by_key(|i| self.paths[*i].rtt.min())),
        };
        let delay = |i: usize| self.paths[i].delay();
        out.paths.sort_by_key(|(i, spare)| (Some(*i) != chosen, *spare, delay(*i)));
        match rule.mode {
            Mode::Fastest => out.paths.truncate(1),
            _ if twice => self.keep_two(rule, &mut out.paths),
            _ => {}
        }
        out
    }

    /// Of all paths, leaves the first one and that which has the least in common with it.
    fn keep_two(&self, rule: &Rule, paths: &mut Vec<(usize, bool)>) {
        let Some((first, _)) = paths.first().copied() else { return };
        let listed = rule.lines.iter().fold(0, |all: LineSet, l| all | 1 << l);
        let lines = |i: usize| self.lines(&self.paths[i]) & listed;
        let ip = |i: usize| self.paths[i].remote.addr().map(|a| a.ip());
        let family = |i: usize| ip(i).map(|ip| ip.is_ipv4());
        let common = |i: usize| {
            let protection = self.protection(first, i);
            let has_other_peer = match (&self.paths[first].remote, &self.paths[i].remote) {
                (
                    Remote::Relayed { relay: a, peer: x, .. },
                    Remote::Relayed { relay, peer, .. },
                ) => a != relay || x != peer,
                _ => family(i) == family(first) && ip(i) != ip(first),
            };
            (
                lines(i) & lines(first) != 0,
                Reverse(protection),
                !has_other_peer,
                rank(&self.paths[i].remote),
                self.paths[i].delay(),
            )
        };
        let second = paths[1..].iter().copied().min_by_key(|(i, _)| common(*i));
        paths.truncate(1);
        paths.extend(second);
    }

    /// Measures how much is sent, and chooses the tiers according to that.
    pub(super) fn on_period(&mut self, now: Time) {
        let time = now.saturating_sub(self.selection.period);
        for (class, f) in self.selection.rules.classes.iter().zip(&mut self.flows) {
            f.extra.update(class.tiers[f.tier].extra, now);
        }
        if time < PERIOD {
            return;
        }
        self.selection.period = now;
        let rules = &self.selection.rules;
        for (class, f) in rules.classes.iter().zip(&mut self.flows) {
            f.on_period(&class.tiers, rules, time, now);
        }
        self.measure_loads(time, now);
        for p in &mut self.paths {
            p.start_period(now);
        }
    }

    /// Chooses the paths for data of a class.
    pub(super) fn select(&mut self, class: usize, lead: usize, now: Time) -> Carriers {
        let carriers = self.carriers(class, lead, now);
        let first = carriers.paths.first().map(|(i, _)| self.paths[*i].id);
        let flow = &mut self.flows[class];
        if first.is_some() && first != flow.lead {
            flow.lead = first;
            if !carriers.twice {
                self.forget_trials();
            }
        }
        carriers
    }

    /// Whether a class has something for a path that is free now.
    pub(super) fn can_send(
        &self,
        class: usize,
        lead: usize,
        is_free: impl Fn(usize) -> bool,
        now: Time,
    ) -> bool {
        if self.can_copy(class, &is_free) || self.can_repair(class, &is_free, now) {
            return true;
        }
        if !self.has_work(class) {
            return false;
        }
        let carriers = self.carriers(class, lead, now);
        let count = if carriers.twice && self.flows[class].may_copy() { 2 } else { 1 };
        carriers.paths.iter().take(count).any(|(i, _)| is_free(*i))
    }

    /// Whether a path has room for data of a class. Large amounts must not delay small ones of
    /// a class that comes before.
    pub(super) fn has_room(&self, class: usize, i: usize, now: Time) -> bool {
        let is_small = |f: &Flow| f.rate < HIGH && f.sent_at.is_some_and(|at| now < at + RECENT);
        match self.flows[..class].iter().any(is_small) {
            true => self.paths[i].has_room_beside_others(),
            false => self.paths[i].has_room(),
        }
    }

    /// How much has to be waiting before a path takes what others cannot.
    pub(super) fn overflow(&self, faster: f64) -> u64 {
        (OVERFLOW.as_secs_f64() * faster) as u64
    }

    /// When the policy allows the next packet with data on a path, if there is a limit.
    pub(super) fn allowed_at(&mut self, i: usize, now: Time) -> Option<Time> {
        if self.paths[i].slot.is_none() {
            let p = &self.paths[i];
            let slot = self.selection.rules.reserve((&p.remote, self.lines(p)), RESERVED, now);
            self.paths[i].slot = slot;
        }
        self.paths[i].slot
    }

    /// The time from [`allowed_at`](Self::allowed_at) was used.
    pub(super) fn use_slot(&mut self, i: usize, now: Time) {
        if self.paths[i].slot.take().is_some() {
            // Every packet is counted when it is sent.
            let p = &self.paths[i];
            self.selection.rules.correct((&p.remote, self.lines(p)), -(RESERVED as i64), now);
        }
    }

    /// Counts a packet for the limits of lines and relays.
    pub(super) fn spend(&self, to: &Remote, mut bytes: usize, now: Time) {
        if matches!(to, Remote::Relayed { .. }) {
            bytes += Relayed::OVERHEAD;
        }
        self.selection.rules.correct((to, self.lines_of(to)), bytes as i64, now);
    }

    /// Bytes per second that a path can take and may take.
    pub(super) fn capacity(&self, i: usize) -> f64 {
        let p = &self.paths[i];
        p.bandwidth().min(self.selection.rules.limit((&p.remote, self.lines(p))))
    }

    /// What happens to the data of the application, for each class.
    pub fn traffic(&self, now: Time) -> Vec<Traffic> {
        (0..self.flows.len()).map(|c| self.traffic_of(c, now)).collect()
    }

    fn traffic_of(&self, class: usize, now: Time) -> Traffic {
        let rules = &self.selection.rules;
        let (flow, rule) = (&self.flows[class], self.rule(class));
        // Nothing was sent since then.
        let is_old = now > self.selection.period + 2 * PERIOD;
        let mbit = |rate: f64| if is_old { 0.0 } else { rate * 8e-6 };
        let rate = |line: usize| {
            let on_line = self.paths.iter().filter(|p| self.lines(p) >> line & 1 == 1);
            mbit(on_line.map(Path::sent_rate).sum())
        };
        let carriers = self.carriers(class, self.lead(now), now);
        let capacity: f64 = carriers.paths.iter().map(|(i, _)| self.capacity(*i)).sum();
        let enough = self.overflow(capacity).max(1);
        let protection = || match carriers.paths[..] {
            [(a, _), (b, _)] => self.protection(a, b),
            _ => Protection::None,
        };
        Traffic {
            class: rules.classes[class].name.clone(),
            tier: flow.tier,
            mbit: mbit(flow.rate),
            lines: rule.lines.iter().map(|l| (rules.name(*l).to_owned(), rate(*l))).collect(),
            lines_fail: carriers.is_fallback,
            is_full: flow.tier + 1 < rules.classes[class].tiers.len()
                && now >= flow.held_until
                && self.waiting(class, enough).1 >= enough,
            protection: carriers.twice.then(protection),
            changed: flow.changed.map(|(why, at)| (why, now.saturating_sub(at))),
        }
    }
}

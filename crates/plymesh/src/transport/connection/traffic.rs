//! Which paths the data of the application may take, according to the policy.
//!
//! The main path of a connection is always the best one that works. Control frames use it even
//! if the policy sends all data elsewhere.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::carrier::Remote;
use plymesh_proto::identity::NodeId;
use plymesh_proto::session::{MAX_PAYLOAD, PathId};

use super::super::path::Path;
use super::Connection;
use super::paths::rank;
use crate::policy::{LineSet, Mode, Rules};

/// Time over which the data rate is measured.
const PERIOD: Duration = Duration::from_millis(100);
/// A tier that was left sooner than this was not worth it.
const BRIEF: Duration = Duration::from_secs(10);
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

/// What a connection does with the data of the application, see
/// [`Policy`](crate::Policy).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Traffic {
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
    /// Why this tier was chosen last, and how long ago.
    pub changed: Option<(TierChange, Duration)>,
}

#[derive(Debug)]
pub(super) struct Selection {
    pub rules: Arc<Rules>,
    /// Lines of remotes, until something changes.
    known: RefCell<HashMap<Remote, LineSet>>,
    tier: usize,
    entered_at: Time,
    changed: Option<(TierChange, Time)>,
    /// Start of the current period, and new data of the application sent in it.
    period: Time,
    bytes: u64,
    /// Bytes per second in the last one.
    rate: f64,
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
}

impl Selection {
    pub fn new(rules: Arc<Rules>, now: Time) -> Self {
        Self {
            rules,
            known: RefCell::default(),
            tier: 0,
            entered_at: now,
            changed: None,
            period: now,
            bytes: 0,
            rate: 0.0,
            low: None,
            penalty: Duration::ZERO,
            held_until: now,
            lead: None,
        }
    }

    /// New data was sent.
    pub fn count(&mut self, bytes: u64) {
        self.bytes += bytes;
    }

    pub fn forget_lines(&mut self) {
        self.known.get_mut().clear();
    }

    /// Returns whether a period is over.
    fn update(&mut self, now: Time) -> bool {
        let time = now.saturating_sub(self.period);
        if time < PERIOD {
            return false;
        }
        self.rate = self.bytes as f64 / time.as_secs_f64();
        (self.period, self.bytes) = (now, 0);
        let highest = |factor: f64| {
            let enough = self.rules.tiers.iter().rposition(|t| t.from * factor <= self.rate);
            enough.unwrap_or(0)
        };
        let (higher, kept) = (highest(1.0), highest(self.rules.keep));
        if higher > self.tier && now >= self.held_until {
            self.enter(higher, TierChange::RateRose, now);
        } else if kept >= self.tier {
            self.low = None;
        } else {
            // There may have been nothing at all for long.
            let (since, best) = self.low.unwrap_or((now - time + PERIOD, 0));
            let best = best.max(kept);
            self.low = Some((since, best));
            if now >= since + self.rules.delay {
                let was_brief = now < self.entered_at + BRIEF + self.rules.delay;
                self.penalty = match was_brief {
                    true => (2 * self.penalty).clamp(FIRST_PENALTY, MAX_PENALTY),
                    false => Duration::ZERO,
                };
                self.held_until = now + self.penalty;
                self.enter(best, TierChange::RateFell, now);
            }
        }
        true
    }

    fn enter(&mut self, tier: usize, why: TierChange, now: Time) {
        (self.tier, self.entered_at, self.low) = (tier, now, None);
        self.changed = Some((why, now));
    }
}

impl Connection {
    /// Which paths to use for data from now on.
    pub fn set_policy(&mut self, rules: Arc<Rules>, now: Time) {
        let old = &self.selection;
        let mut new = Selection::new(rules, now);
        (new.rate, new.lead) = (old.rate, old.lead);
        let tier = new.rules.tiers.iter().rposition(|t| t.from <= new.rate).unwrap_or(0);
        new.enter(tier, TierChange::NewPolicy, now);
        self.selection = new;
        self.paths.iter_mut().for_each(|p| p.slot = None);
        self.forget_trials();
    }

    /// Relays that the policy needs even if there is another one.
    pub fn named_relays(&self) -> &[NodeId] {
        &self.selection.rules.named
    }

    pub(super) fn lines_of(&self, remote: &Remote) -> LineSet {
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
        let has = |p: &Path| if p.usable { self.lines_of(&p.remote) } else { 0 };
        lines & self.selection.rules.denied == 0
            && lines & sought & !self.paths.iter().fold(0, |all, p| all | has(p)) != 0
    }

    /// Whether data may be sent there to find out if it works.
    pub(super) fn may_carry(&self, p: &Path) -> bool {
        let lines = self.lines_of(&p.remote);
        let rule = &self.selection.rules.tiers[self.selection.tier];
        lines & self.selection.rules.denied == 0
            && (!rule.waits || rule.lines.iter().any(|l| lines >> l & 1 == 1))
    }

    /// The paths for data. `lead` is the one for control frames.
    pub(super) fn carriers(&self, lead: usize, now: Time) -> Carriers {
        let rules = &self.selection.rules;
        let rule = &rules.tiers[self.selection.tier];
        let lines: Vec<_> = self.paths.iter().map(|p| self.lines_of(&p.remote)).collect();
        let is_usable = |i: usize| i == lead || self.is_fresh(&self.paths[i], now);
        let is_allowed = |i: usize| is_usable(i) && lines[i] & rules.denied == 0;
        let all = || (0..self.paths.len()).filter(|i| is_allowed(*i));
        let works = |i: &usize| !self.paths[*i].is_probing();
        let rank = |i: usize| rank(&self.paths[i].remote);

        let mut found: Vec<(usize, bool)> = Vec::new();
        for (n, line) in rule.lines.iter().enumerate() {
            let is_new = |i: &usize| {
                lines[*i] >> line & 1 == 1 && works(i) && !found.iter().any(|(f, _)| f == i)
            };
            let mut new: Vec<_> = all().filter(is_new).collect();
            // TCP is for networks without UDP.
            if new.iter().any(|i| rank(*i) == 0) {
                new.retain(|i| rank(*i) != 1);
            }
            found.extend(new.into_iter().map(|i| (i, n > 0 && rule.mode == Mode::Overflow)));
        }
        let mut out = Carriers { paths: found, is_fallback: false };
        if out.paths.is_empty() {
            out.is_fallback = true;
            // The best ones of what is left. Several relays rarely help.
            let is_lead = |i: &usize| *i == lead;
            let best = all()
                .filter(works)
                .filter(|_| !rule.waits)
                .min_by_key(|i| (!is_lead(i), rank(*i), self.paths[*i].rtt.min()));
            if let Some(best) = best {
                let same = |i: &usize| *i == best || rank(*i) == rank(best) && rank(best) < 2;
                out.paths.extend(all().filter(works).filter(same).map(|i| (i, false)));
            } else {
                // Nothing works for sure, but one of these might.
                let may_work = all().filter(|i| self.may_carry(&self.paths[*i]));
                out.paths.extend(may_work.min_by_key(|i| !is_lead(i)).map(|i| (i, false)));
            }
        }
        // Of the first line, the best comes first.
        let first = out.paths.iter().filter(|(_, spare)| !spare).map(|(i, _)| *i);
        let current = self.selection.lead.and_then(|id| self.paths.iter().position(|p| p.id == id));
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
        if rule.mode == Mode::Fastest {
            out.paths.truncate(1);
        }
        out
    }

    /// Chooses the tier and the paths for data.
    pub(super) fn select(&mut self, lead: usize, now: Time) -> Carriers {
        if self.selection.update(now) {
            for p in &mut self.paths {
                p.start_period(now);
            }
        }
        let carriers = self.carriers(lead, now);
        let first = carriers.paths.first().map(|(i, _)| self.paths[*i].id);
        if first.is_some() && first != self.selection.lead {
            self.selection.lead = first;
            self.forget_trials();
        }
        carriers
    }

    /// How much has to be waiting before a path takes what others cannot.
    pub(super) fn overflow(&self, faster: f64) -> u64 {
        (OVERFLOW.as_secs_f64() * faster) as u64
    }

    /// When the policy allows the next packet with data on a path, if there is a limit.
    pub(super) fn allowed_at(&mut self, i: usize, now: Time) -> Option<Time> {
        if self.paths[i].slot.is_none() {
            let lines = self.lines_of(&self.paths[i].remote);
            self.paths[i].slot = self.selection.rules.reserve(lines, RESERVED, now);
        }
        self.paths[i].slot
    }

    /// The time from [`allowed_at`](Self::allowed_at) was used.
    pub(super) fn use_slot(&mut self, i: usize, now: Time) {
        if self.paths[i].slot.take().is_some() {
            // Every packet is counted when it is sent.
            let lines = self.lines_of(&self.paths[i].remote);
            self.selection.rules.correct(lines, -(RESERVED as i64), now);
        }
    }

    /// Counts a packet for the limits of lines.
    pub(super) fn spend(&self, to: &Remote, bytes: usize, now: Time) {
        self.selection.rules.correct(self.lines_of(to), bytes as i64, now);
    }

    /// Bytes per second that a path can take and may take.
    pub(super) fn capacity(&self, i: usize) -> f64 {
        let limit = self.selection.rules.limit(self.lines_of(&self.paths[i].remote));
        self.paths[i].bandwidth().min(limit)
    }

    /// What happens to the data of the application.
    pub fn traffic(&self, now: Time) -> Traffic {
        let s = &self.selection;
        let rule = &s.rules.tiers[s.tier];
        // Nothing was sent since then.
        let is_old = now > s.period + 2 * PERIOD;
        let mbit = |rate: f64| if is_old { 0.0 } else { rate * 8e-6 };
        let rate = |line: usize| {
            let on_line = self.paths.iter().filter(|p| self.lines_of(&p.remote) >> line & 1 == 1);
            mbit(on_line.map(Path::sent_rate).sum())
        };
        let carriers = self.carriers(self.lead(now), now);
        let capacity: f64 = carriers.paths.iter().map(|(i, _)| self.capacity(*i)).sum();
        let enough = self.overflow(capacity).max(1);
        Traffic {
            tier: s.tier,
            mbit: mbit(s.rate),
            lines: rule.lines.iter().map(|l| (s.rules.name(*l).to_owned(), rate(*l))).collect(),
            lines_fail: carriers.is_fallback,
            is_full: s.tier + 1 < s.rules.tiers.len()
                && now >= s.held_until
                && self.waiting(enough).1 >= enough,
            changed: s.changed.map(|(why, at)| (why, now.saturating_sub(at))),
        }
    }
}

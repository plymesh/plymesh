//! Which paths the application's data takes.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use plymesh_proto::carrier::Remote;
use plymesh_proto::identity::NodeId;
use plymesh_proto::{RelayTag, Time};

use crate::nics::{Nics, in_network};

mod budget;
mod relays;
#[cfg(feature = "toml")]
mod text;

use budget::Budget;
pub use relays::Relays;

/// Lines that need no definition.
const BUILT_IN: [&str; 3] = ["direct", "relay", "all"];
/// Lines are numbered, and sets of them are bits of a number.
const MAX_LINES: usize = 64;
const MAX_CLASSES: usize = 32;

/// Names of classes with a meaning.
pub const INTERACTIVE: &str = "interactive";
pub const BULK: &str = "bulk";
pub const ALL: &str = "all";

/// Which paths the data of the application takes, depending on how much there is.
///
/// This only concerns what this node sends. Whoever wants to control which way data arrives
/// has to set the policy of the other node.
///
/// ```
/// use plymesh::{Line, Policy, Tier};
///
/// let policy = Policy::new()
///     .line("wired", Line::direct().interface("en0"))
///     .line("mobile", Line::direct().interface("en5").max_mbit(20.0))
///     .tiers([
///         Tier::fastest(["wired"]),
///         // From 50 Mbit/s on, both at the same time.
///         Tier::aggregate(["wired", "mobile"]).from_mbit(50.0),
///     ]);
/// ```
///
/// Without a policy, small amounts are protected: a second path, which may be a relay, carries
/// repairs, so that the data arrives even if one of them fails. If there is only one path, that
/// is only done while packets get lost. This costs at most about 2 Mbit/s, see
/// [`Tier::protect`].
/// For large amounts, all direct paths are used at the same time if there is more to send than
/// one can take, and a relay if there is no direct path.
///
/// Each stream has a class. By default, it is `interactive` or `bulk`, depending on how much
/// is sent, see [`traffic`](Self::traffic).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct Policy {
    lines: Vec<(String, Line)>,
    /// By class.
    traffic: Vec<(String, Vec<Tier>)>,
    denied: Vec<String>,
    keep: f64,
    delay: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

impl Policy {
    /// The policy of nodes that have none.
    pub fn new() -> Self {
        Self {
            lines: Vec::new(),
            traffic: Vec::new(),
            denied: Vec::new(),
            keep: 0.7,
            delay: Duration::from_millis(2500),
        }
    }

    /// Gives some paths a name. `direct`, `relay` and `all` are always there.
    pub fn line(mut self, name: impl Into<String>, line: Line) -> Self {
        self.lines.push((name.into(), line));
        self
    }

    /// What to do from which data rate on. The first one has to begin at zero, and the others
    /// follow in ascending order.
    ///
    /// The rate is what the application sends over one connection. It cannot be higher than
    /// what the lines of the current tier can take, so use [`Tier::overflow`] to add a line
    /// when others are full.
    ///
    /// This is for all data, no matter how much one stream sends. Use
    /// [`traffic`](Self::traffic) to tell them apart.
    pub fn tiers(self, tiers: impl IntoIterator<Item = Tier>) -> Self {
        self.traffic(ALL, tiers)
    }

    /// The same for one class of streams.
    ///
    /// - `interactive`: streams that send little, and datagrams if they are not many. They come
    ///   before all others.
    /// - `bulk`: streams that send more than 2 Mbit/s, or have 64 KiB waiting. They become
    ///   `interactive` again some time after they have less.
    /// - `all`: streams without a class of their own. Cannot be used together with the above.
    /// - Any other name: streams for which the application has chosen it, see
    ///   [`SendStream::set_class`](crate::SendStream::set_class).
    pub fn traffic(
        mut self,
        class: impl Into<String>,
        tiers: impl IntoIterator<Item = Tier>,
    ) -> Self {
        self.traffic.push((class.into(), tiers.into_iter().collect()));
        self
    }

    /// Never sends data of the application over these lines. If nothing else is left, it has
    /// to wait. Relays are still used for finding other nodes.
    pub fn deny<S: Into<String>>(mut self, lines: impl IntoIterator<Item = S>) -> Self {
        self.denied = lines.into_iter().map(Into::into).collect();
        self
    }

    /// When to return to a lower tier: after the rate was below this share of what the tier
    /// begins at, for this long. By default 0.7 and 2.5 seconds.
    pub fn step_down(mut self, share: f64, delay: Duration) -> Self {
        (self.keep, self.delay) = (share, delay);
        self
    }
}

/// Some of the ways to a node. All conditions have to be met.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct Line {
    via: Via,
    interface: Option<String>,
    relay: Option<NodeId>,
    exit_relay: Option<NodeId>,
    peer_network: Option<(IpAddr, u8)>,
    max_mbit: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    Any,
    Direct,
    Udp,
    Tcp,
    Relay,
}

impl Line {
    fn new(via: Via) -> Self {
        Self {
            via,
            interface: None,
            relay: None,
            exit_relay: None,
            peer_network: None,
            max_mbit: None,
        }
    }

    /// Every path.
    pub fn any() -> Self {
        Self::new(Via::Any)
    }

    /// Without a relay, over UDP or TCP.
    pub fn direct() -> Self {
        Self::new(Via::Direct)
    }

    pub fn direct_udp() -> Self {
        Self::new(Via::Udp)
    }

    pub fn direct_tcp() -> Self {
        Self::new(Via::Tcp)
    }

    /// Through any relay.
    pub fn relay() -> Self {
        Self::new(Via::Relay)
    }

    /// Through the relay with this ID.
    pub fn through(relay: NodeId) -> Self {
        Self { relay: Some(relay), ..Self::relay() }
    }

    /// Through a relay, where the other node is connected to the one with this ID. That can be
    /// the same as the one this node uses, or another one that exchanges packets with it.
    pub fn exit_relay(mut self, relay: NodeId) -> Self {
        self.exit_relay = Some(relay);
        self
    }

    /// Over this local network interface, where `*` stands for any characters. For a relay, it
    /// is the one that leads there. If the interface does not exist now, there are no such
    /// paths.
    pub fn interface(mut self, name: impl Into<String>) -> Self {
        self.interface = Some(name.into());
        self
    }

    /// To an address of the other node in this network, for example `100.64.0.0` with a
    /// prefix length of 10.
    pub fn peer_network(mut self, network: IpAddr, prefix_len: u8) -> Self {
        self.peer_network = Some((network, prefix_len));
        self
    }

    /// This node sends at most this many megabits per second here, with all connections that
    /// have the same policy together. What other nodes send is not limited.
    pub fn max_mbit(mut self, max: f64) -> Self {
        self.max_mbit = Some(max);
        self
    }

    fn matches(&self, remote: &Remote, nics: &Nics, relays: &Relays) -> bool {
        let via = match (self.via, remote) {
            (Via::Any, _) => true,
            (Via::Relay, Remote::Relayed { relay, .. }) => {
                self.relay.is_none_or(|r| relays.get(*relay) == Some(r))
            }
            (_, Remote::Relayed { .. }) | (Via::Relay, _) => false,
            (Via::Udp, r) => r.is_udp(),
            (Via::Tcp, r) => !r.is_udp(),
            (Via::Direct, _) => true,
        };
        let ip = remote.addr().map(|a: SocketAddr| a.ip().to_canonical());
        let has_exit = |r: NodeId| relays.exit(remote) == Some(RelayTag::from(&r));
        via && self.exit_relay.is_none_or(has_exit)
            && self
                .peer_network
                .is_none_or(|(net, len)| ip.is_some_and(|ip| len == 0 || in_network(ip, net, len)))
            && self.interface.as_ref().is_none_or(|pattern| {
                let link = relays.link(remote).unwrap_or(*remote);
                nics.interface_of(&link).is_some_and(|name| matches_glob(pattern, &name))
            })
    }
}

fn matches_glob(pattern: &str, name: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else { return pattern == name };
    let Some(name) = name.strip_prefix(start) else { return false };
    (0..=name.len()).filter(|i| name.is_char_boundary(*i)).any(|i| matches_glob(rest, &name[i..]))
}

/// How to use lines if there are several, or several paths in one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mode {
    /// Only the path with the lowest delay.
    Fastest,
    /// The first line as long as it can take everything, then also the next one.
    Overflow,
    /// All at the same time, each as much as it can take.
    Aggregate,
    /// The same data on two paths.
    Duplicate,
    /// Repairs in addition to the data, from which the peer can restore what gets lost. On a
    /// second path if there is one, so nothing is lost if one of them fails.
    Protect,
}

impl Mode {
    /// Whether two paths together carry everything, so that one of them may fail.
    pub(crate) fn needs_two(self) -> bool {
        matches!(self, Self::Duplicate | Self::Protect)
    }
}

/// What to do from a certain data rate on.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct Tier {
    from_mbit: f64,
    lines: Vec<String>,
    mode: Mode,
    waits: bool,
    max_extra_mbit: f64,
}

impl Tier {
    fn new<S: Into<String>>(mode: Mode, lines: impl IntoIterator<Item = S>) -> Self {
        let lines = lines.into_iter().map(Into::into).collect();
        Self { from_mbit: 0.0, lines, mode, waits: false, max_extra_mbit: 2.0 }
    }

    /// Uses only the path with the lowest delay among these lines.
    pub fn fastest<S: Into<String>>(lines: impl IntoIterator<Item = S>) -> Self {
        Self::new(Mode::Fastest, lines)
    }

    /// Uses the first of these lines, and others only for what does not fit there.
    pub fn overflow<S: Into<String>>(lines: impl IntoIterator<Item = S>) -> Self {
        Self::new(Mode::Overflow, lines)
    }

    /// Uses these lines at the same time if there is more to send than one can take.
    pub fn aggregate<S: Into<String>>(lines: impl IntoIterator<Item = S>) -> Self {
        Self::new(Mode::Aggregate, lines)
    }

    /// Sends everything on two paths, so that it arrives even if one of them fails. They are
    /// chosen to have as little as possible in common, and from different lines if there are
    /// several.
    pub fn duplicate<S: Into<String>>(lines: impl IntoIterator<Item = S>) -> Self {
        Self::new(Mode::Duplicate, lines)
    }

    /// Like [`duplicate`](Self::duplicate), but the second path carries repairs instead of the
    /// same data, see [`coding`](crate::coding). This needs as much bandwidth, but if several
    /// packets are sent at once, more of them can be lost, on both paths.
    ///
    /// If there is only one path, it adds repairs if more than 1 % of the packets get lost. If
    /// the peer has none of the codes, everything is sent twice instead.
    pub fn protect<S: Into<String>>(lines: impl IntoIterator<Item = S>) -> Self {
        Self::new(Mode::Protect, lines)
    }

    /// How many megabits per second [`protect`](Self::protect) and
    /// [`duplicate`](Self::duplicate) may add for each connection, 2 by default. What exceeds
    /// this is sent once, without repairs.
    pub fn max_extra_mbit(mut self, max: f64) -> Self {
        self.max_extra_mbit = max;
        self
    }

    /// Begins at this many megabits per second instead of zero.
    pub fn from_mbit(mut self, rate: f64) -> Self {
        self.from_mbit = rate;
        self
    }

    /// Waits if none of the lines works. Otherwise any other one is used then, except for
    /// those that are denied.
    pub fn or_wait(mut self) -> Self {
        self.waits = true;
        self
    }
}

/// A [`Policy`] that makes no sense.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidPolicy(String);

impl fmt::Display for InvalidPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid policy: {}", self.0)
    }
}

impl std::error::Error for InvalidPolicy {}

/// A set of lines.
pub type LineSet = u64;

#[derive(Debug)]
pub struct Rule {
    /// Bytes per second.
    pub from: f64,
    /// In the order of the policy.
    pub lines: Vec<usize>,
    pub mode: Mode,
    pub waits: bool,
    /// Bytes per second that may be sent twice, or as repairs.
    pub extra: f64,
}

/// What to do with some of the streams.
#[derive(Debug)]
pub struct Class {
    pub name: String,
    pub tiers: Vec<Rule>,
}

/// A policy that was checked, for all connections that have it.
#[derive(Debug)]
pub struct Rules {
    lines: Vec<(String, Line, Option<Mutex<Budget>>)>,
    /// `interactive` comes first if it exists, and `bulk` or `all` last.
    pub classes: Vec<Class>,
    pub denied: LineSet,
    /// Lines of tiers that are not denied, except for those that are always looked for.
    pub sought: LineSet,
    /// Relays of these lines, which are needed even if there is another one.
    pub named: Vec<NodeId>,
    /// One of these lines only names the relay of the peer, so any other may lead there.
    pub seeks_exit: bool,
    limited: LineSet,
    pub keep: f64,
    pub delay: Duration,
    pub relays: Arc<Relays>,
}

#[cfg(any(test, fuzzing))]
impl Default for Rules {
    fn default() -> Self {
        Self::usual(Arc::default())
    }
}

impl Rules {
    /// Those of [`Policy::default`].
    pub fn usual(relays: Arc<Relays>) -> Self {
        Self::new(&Policy::new(), relays).expect("it is valid")
    }

    pub fn new(policy: &Policy, relays: Arc<Relays>) -> Result<Self, InvalidPolicy> {
        let error = |text: String| Err(InvalidPolicy(text));
        let built_in = BUILT_IN.map(str::to_owned).into_iter();
        let built_in = built_in.zip([Line::direct(), Line::relay(), Line::any()]);
        let named: Vec<_> = built_in.chain(policy.lines.iter().cloned()).collect();
        if named.len() > MAX_LINES {
            return error(format!("more than {} lines", MAX_LINES - BUILT_IN.len()));
        }
        for (i, (name, line)) in named.iter().enumerate() {
            if named[..i].iter().any(|(other, _)| other == name) {
                return error(format!("the line {name:?} exists already"));
            }
            if line.max_mbit.is_some_and(|max| !max.is_finite() || max <= 0.0) {
                return error(format!("the line {name:?} has no valid limit"));
            }
            if line
                .peer_network
                .is_some_and(|(net, len)| len > if net.is_ipv4() { 32 } else { 128 })
            {
                return error(format!("the line {name:?} has no valid network"));
            }
        }
        let find = |name: &String, place: &str| {
            let i = named.iter().position(|(n, _)| n == name);
            i.ok_or_else(|| InvalidPolicy(format!("{place}: there is no line {name:?}")))
        };
        let mut traffic = policy.traffic.clone();
        let has = |traffic: &[(String, _)], class: &str| traffic.iter().any(|(n, _)| n == class);
        if !has(&traffic, ALL) {
            if !has(&traffic, INTERACTIVE) {
                traffic.push((INTERACTIVE.into(), vec![Tier::protect(["all"])]));
            }
            if !has(&traffic, BULK) {
                traffic.push((BULK.into(), vec![Tier::aggregate(["direct"])]));
            }
        } else if has(&traffic, INTERACTIVE) || has(&traffic, BULK) {
            return error("the class \"all\" already contains \"interactive\" and \"bulk\"".into());
        }
        traffic.sort_by_key(|(name, _)| match name.as_str() {
            INTERACTIVE => 0,
            BULK | ALL => 2,
            _ => 1,
        });
        if traffic.len() > MAX_CLASSES {
            return error(format!("more than {MAX_CLASSES} classes"));
        }
        let mut classes: Vec<Class> = Vec::new();
        for (name, tiers) in &traffic {
            if classes.iter().any(|c| c.name == *name) {
                return error(format!("the class {name:?} exists already"));
            }
            let tiers = Self::tiers(name, tiers, find)?;
            classes.push(Class { name: name.clone(), tiers });
        }
        if !(0.0..=1.0).contains(&policy.keep) {
            return error("the share for returning to a lower tier must be from 0 to 1".into());
        }
        let denied = policy.denied.iter().map(|l| find(l, "deny"));
        let denied = denied.collect::<Result<Vec<_>, _>>()?.iter().fold(0, |all, i| all | 1 << i);
        let tiers = classes.iter().flat_map(|c| &c.tiers);
        let used = tiers.flat_map(|t| &t.lines).fold(0, |all, i| all | 1 << i);
        let sought = used & !denied & !((1 << BUILT_IN.len()) - 1);
        let is_sought = |(i, _): &(usize, _)| sought >> i & 1 == 1;
        let relays_sought = named.iter().enumerate().filter(is_sought);
        let sought_lines: Vec<_> = relays_sought.map(|(_, (_, l))| l).collect();
        let seeks_exit = sought_lines.iter().any(|l| l.exit_relay.is_some() && l.relay.is_none());
        let mut relay_ids: Vec<_> = sought_lines.iter().filter_map(|l| l.relay).collect();
        relay_ids.sort_unstable();
        relay_ids.dedup();
        let lines: Vec<_> = named
            .into_iter()
            .map(|(name, line)| {
                let budget = line.max_mbit.map(|max| Mutex::new(Budget::new(max * 1e6 / 8.0)));
                (name, line, budget)
            })
            .collect();
        let limited = lines.iter().enumerate().filter(|(_, l)| l.2.is_some());
        Ok(Self {
            limited: limited.fold(0, |all, (i, _)| all | 1 << i),
            lines,
            classes,
            denied,
            sought,
            named: relay_ids,
            seeks_exit,
            keep: policy.keep,
            delay: policy.delay,
            relays,
        })
    }

    fn tiers(
        class: &str,
        tiers: &[Tier],
        find: impl Fn(&String, &str) -> Result<usize, InvalidPolicy>,
    ) -> Result<Vec<Rule>, InvalidPolicy> {
        let mut out: Vec<Rule> = Vec::new();
        for (i, t) in tiers.iter().enumerate() {
            let place = format!("tier {} of {class:?}", i + 1);
            let error = |text: &str| Err(InvalidPolicy(format!("{place} {text}")));
            let lines: Vec<_> =
                t.lines.iter().map(|l| find(l, &place)).collect::<Result<_, _>>()?;
            if lines.is_empty() {
                return error("has no lines");
            }
            if (0..lines.len()).any(|i| lines[..i].contains(&lines[i])) {
                return error("has the same line twice");
            }
            if !t.max_extra_mbit.is_finite() || t.max_extra_mbit <= 0.0 {
                return error("has no valid limit for what is sent twice");
            }
            let from = t.from_mbit * 1e6 / 8.0;
            match out.last().map(|t| t.from) {
                None if from != 0.0 => return error("must begin at 0"),
                Some(before) if !from.is_finite() || from <= before => {
                    return error("must begin at a higher rate than the last");
                }
                _ => {}
            }
            let extra = t.max_extra_mbit * 1e6 / 8.0;
            out.push(Rule { from, lines, mode: t.mode, waits: t.waits, extra });
        }
        match out.is_empty() {
            true => Err(InvalidPolicy(format!("the class {class:?} has no tiers"))),
            false => Ok(out),
        }
    }

    /// The class of a stream for which the application has chosen a name or not, and which
    /// sends much or not.
    pub fn class_of(&self, name: Option<&str>, is_bulk: bool) -> usize {
        let find = |name: &str| self.classes.iter().position(|c| c.name == name);
        name.and_then(find)
            .or_else(|| find(if is_bulk { BULK } else { INTERACTIVE }))
            .unwrap_or(self.classes.len() - 1)
    }

    pub fn name(&self, line: usize) -> &str {
        &self.lines[line].0
    }

    pub fn lines_of(&self, remote: &Remote, nics: &Nics) -> LineSet {
        let matching =
            |(_, l): &(usize, &(String, Line, _))| l.1.matches(remote, nics, &self.relays);
        self.lines.iter().enumerate().filter(matching).fold(0, |all, (i, _)| all | 1 << i)
    }

    fn budgets(&self, lines: LineSet) -> impl Iterator<Item = &Mutex<Budget>> {
        let limited = lines & self.limited;
        let all = self.lines.iter().enumerate();
        all.filter(move |(i, _)| limited >> i & 1 == 1).filter_map(|(_, l)| l.2.as_ref())
    }

    /// When a packet may be sent on a path that belongs to these lines, if there is a limit.
    /// Nobody else gets this time.
    pub fn reserve(&self, to: (&Remote, LineSet), size: usize, now: Time) -> Option<Time> {
        let lines = self.budgets(to.1).map(|b| lock(b).reserve(size, now)).max();
        lines.max(self.relays.reserve(to.0, size, now))
    }

    /// More, or less, was sent than reserved.
    pub fn correct(&self, to: (&Remote, LineSet), bytes: i64, now: Time) {
        self.budgets(to.1).for_each(|b| lock(b).correct(bytes, now));
        self.relays.correct(to.0, bytes, now);
    }

    /// Bytes per second that may be sent on a path that belongs to these lines.
    pub fn limit(&self, to: (&Remote, LineSet)) -> f64 {
        let relay = self.relays.limit(to.0).unwrap_or(f64::INFINITY);
        self.budgets(to.1).map(|b| lock(b).rate).fold(relay, f64::min)
    }
}

fn lock(budget: &Mutex<Budget>) -> std::sync::MutexGuard<'_, Budget> {
    budget.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn problem(policy: Policy) -> String {
        Rules::new(&policy, Arc::default()).unwrap_err().0
    }

    fn remote(addr: &str) -> Remote {
        Remote::Udp(addr.parse().unwrap())
    }

    #[test]
    fn mistakes_are_found() {
        let line = |l: Line| problem(Policy::new().line("x", l));
        let tiers = |t: &[Tier]| problem(Policy::new().tiers(t.iter().cloned()));
        let any = || Tier::fastest(["all"]);
        assert_eq!(tiers(&[]), "the class \"all\" has no tiers");
        assert_eq!(tiers(&[any().from_mbit(1.0)]), "tier 1 of \"all\" must begin at 0");
        let unknown = "tier 1 of \"all\": there is no line \"x\"";
        assert_eq!(tiers(&[Tier::fastest(["x"])]), unknown);
        assert_eq!(tiers(&[Tier::fastest([""; 0])]), "tier 1 of \"all\" has no lines");
        let twice = "tier 1 of \"all\" has the same line twice";
        assert_eq!(tiers(&[Tier::fastest(["all", "all"])]), twice);
        let extra = "tier 1 of \"all\" has no valid limit for what is sent twice";
        assert_eq!(tiers(&[Tier::duplicate(["all"]).max_extra_mbit(0.0)]), extra);
        let late = "tier 3 of \"all\" must begin at a higher rate than the last";
        let with = |class: &str| Policy::new().tiers([any()]).traffic(class, [any()]);
        let contained = "the class \"all\" already contains \"interactive\" and \"bulk\"";
        assert_eq!(problem(with("bulk")), contained);
        assert_eq!(problem(with("all")), "the class \"all\" exists already");
        for from in [2.0, 1.0, f64::NAN, f64::INFINITY] {
            let all = [any(), any().from_mbit(2.0), any().from_mbit(from)];
            assert_eq!(tiers(&all), late);
        }
        for max in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(line(Line::any().max_mbit(max)), "the line \"x\" has no valid limit");
        }
        let network = Line::any().peer_network([1, 2, 3, 4].into(), 33);
        assert_eq!(line(network), "the line \"x\" has no valid network");
        let twice = Policy::new().line("relay", Line::any());
        assert_eq!(problem(twice), "the line \"relay\" exists already");
        assert_eq!(problem(Policy::new().deny(["x"])), "deny: there is no line \"x\"");
        let share = "the share for returning to a lower tier must be from 0 to 1";
        assert_eq!(problem(Policy::new().step_down(1.1, MS)), share);
        assert_eq!(problem(Policy::new().step_down(f64::NAN, MS)), share);
        let many = |n: usize| (0..n).fold(Policy::new(), |p, i| p.line(i.to_string(), Line::any()));
        assert_eq!(problem(many(62)), "more than 61 lines");
        assert!(Rules::new(&many(61), Arc::default()).is_ok());
    }

    #[test]
    fn every_stream_has_a_class() {
        let names = |p: &Policy, all: &[(Option<&str>, bool)]| {
            let rules = Rules::new(p, Arc::default()).unwrap();
            let name = |(name, is_bulk): &(_, _)| {
                rules.classes[rules.class_of(*name, *is_bulk)].name.clone()
            };
            all.iter().map(name).collect::<Vec<_>>().join(" ")
        };
        let all = [(None, false), (None, true), (Some("x"), true), (Some("bulk"), false)];
        assert_eq!(names(&Policy::new(), &all), "interactive bulk bulk bulk");
        let any = || [Tier::fastest(["all"])];
        let own = Policy::new().traffic("x", any());
        assert_eq!(names(&own, &all), "interactive bulk x bulk");
        assert_eq!(names(&own.tiers(any()), &all), "all all x all");
        assert_eq!(
            names(&Policy::new().traffic("bulk", any()), &all),
            "interactive bulk bulk bulk"
        );
    }

    #[test]
    fn names_of_interfaces_can_have_wildcards() {
        for (pattern, name, expected) in [
            ("en0", "en0", true),
            ("en0", "en01", false),
            ("en*", "en0", true),
            ("en*", "en", true),
            ("en*", "wlan0", false),
            ("*", "", true),
            ("*0", "en0", true),
            ("*0", "en1", false),
            ("以太网*", "以太网 2", true),
            ("*网*2", "以太网 2", true),
            ("w*n*1", "wlan0", false),
        ] {
            assert_eq!(matches_glob(pattern, name), expected, "{pattern} {name}");
        }
    }

    #[test]
    fn lines_contain_the_paths_they_describe() {
        let relays = Arc::new(Relays::default());
        let node = |i: u8| NodeId::from_bytes([i; 32]);
        relays.add(5, node(1));
        relays.add(6, node(2));
        let through = |relay| {
            let (local, peer) = (plymesh_proto::RelayAddress(1), plymesh_proto::RelayAddress(2));
            Remote::Relayed { relay, local, peer }
        };
        let tcp = Remote::Stream { addr: "9.9.9.9:1".parse().unwrap(), connection: 1 };
        let policy = Policy::new()
            .line("udp", Line::direct_udp())
            .line("tcp", Line::direct_tcp())
            .line("hk", Line::through(node(2)))
            .line("vpn", Line::direct().peer_network([100, 64, 0, 0].into(), 10))
            .line("to-hk", Line::any().exit_relay(node(2)))
            .line("both", Line::through(node(1)).exit_relay(node(2)))
            .line("wifi", Line::any().interface("wl*"));
        let rules = Rules::new(&policy, relays).unwrap();
        let ip = |i: u8| IpAddr::from([10, 0, i, 1]);
        let nics = Nics {
            list: Vec::new(),
            source_of: Arc::new(move |to| Some(ip(u8::from(to == IpAddr::from([9, 9, 9, 9]))))),
            names: vec![(ip(0), "eth0".into()), (ip(1), "wlan0".into())],
            excluded: Vec::new(),
        };
        let of = |r: Remote| {
            let set = rules.lines_of(&r, &nics);
            let names = (0..10).filter(|i| set >> i & 1 == 1).map(|i| rules.name(i));
            names.collect::<Vec<_>>().join(" ")
        };
        assert_eq!(of(remote("100.64.1.2:1")), "direct all udp vpn");
        assert_eq!(of(remote("[::ffff:100.64.1.2]:1")), "direct all udp vpn");
        assert_eq!(of(remote("100.128.1.2:1")), "direct all udp");
        assert_eq!(of(remote("9.9.9.9:1")), "direct all udp wifi");
        assert_eq!(of(tcp), "direct all tcp wifi");
        assert_eq!(of(through(5)), "relay all");
        assert_eq!(of(through(6)), "relay all hk to-hk");
        let address = |i| plymesh_proto::RelayAddress::new((&node(i)).into(), [0; 5]);
        let forwarded = Remote::Relayed { relay: 5, local: address(1), peer: address(2) };
        assert_eq!(of(forwarded), "relay all to-hk both");
        assert_eq!(of(through(7)), "relay all");
    }

    #[test]
    fn a_budget_is_shared_and_kept() {
        let rules = Policy::new().line("x", Line::any().max_mbit(8.0)).line("y", Line::any());
        let rules = Rules::new(&rules, Arc::default()).unwrap();
        let to = remote("10.0.0.1:1");
        let [x, y, both] = [1 << 3, 1 << 4, 3 << 3].map(|lines| (&to, lines));
        assert_eq!(rules.reserve(y, 1000, MS), None);
        assert_eq!((rules.limit(both), rules.limit(y)), (1e6, f64::INFINITY));
        // One packet each millisecond, after what is made up for.
        let start = 1000 * MS;
        let times: Vec<_> = (0..40).map(|_| rules.reserve(both, 1000, start).unwrap()).collect();
        assert_eq!((times[0], times[20], times[39]), (980 * MS, start, 1019 * MS));
        // Nothing else fits before.
        rules.correct(x, 5000, start);
        assert_eq!(rules.reserve(x, 1000, start), Some(1025 * MS));
        rules.correct(x, -1000, start);
        assert_eq!(rules.reserve(x, 1000, start), Some(1025 * MS));
    }
}

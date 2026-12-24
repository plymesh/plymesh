//! Decides which way packets take between several relays.
//!
//! Relays report how good their links are. From that the controller derives a [`Plan`] for
//! each of them. A route is only replaced by a better one if it stays better for a while,
//! because every change can reorder packets.

use std::collections::HashMap;
use std::time::Duration;

use plymesh_proto::identity::NodeId;
use plymesh_proto::mesh::{LinkPlan, LinkReport, Other, Plan, Quality, plan_id};
use plymesh_proto::{RelayTag, Time};
use tracing::info;

/// Time for relays to report after the start, so that a restart does not change routes.
const PATIENCE: Duration = Duration::from_secs(10);
/// Relays report more often.
const REPORT_LIFETIME: Duration = Duration::from_secs(20);
/// Between looking for better routes.
const PAUSE: Duration = Duration::from_millis(200);
const INTERVAL: Duration = Duration::from_secs(1);
/// A better route has to be better by this much for some time.
const MUCH_BETTER: f64 = 0.8;
const MIN_GAIN: f64 = 2.0;
const HOLD: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(5);

// Costs are in milliseconds.
const COST_OF_RELAY: f64 = 1.0;
const COST_OF_PERCENT_LOST: f64 = 10.0;
/// More than any route that is known to work.
const COST_OF_UNKNOWN: f64 = 1e4;
const COST_OF_BROKEN: f64 = 1e6;

/// A relay that belongs to the mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshRelay {
    /// For logs and metrics.
    pub name: String,
    pub node: NodeId,
    /// Host names or IP addresses, each with a port. If there are none, it has to connect.
    pub hosts: Vec<String>,
    /// Bytes per second that it passes on for others, or zero for no limit.
    pub transit_rate: u64,
}

/// Two relays that connect to each other, by their positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshLink {
    pub between: (usize, usize),
    /// Bytes per second in each direction, or zero for no limit.
    pub rate: u64,
    /// Added to the delay, in milliseconds.
    pub cost: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControllerSettings {
    pub relays: Vec<MeshRelay>,
    /// If there are none, all relays connect to each other.
    pub links: Vec<MeshLink>,
}

struct Edge {
    rate: u64,
    cost: f64,
    /// What each end said last, and when.
    reports: [Option<(Option<Quality>, Time)>; 2],
}

impl Edge {
    fn is_broken(&self, now: Time) -> bool {
        let mut reports = self.reports.iter().flatten();
        reports.any(|(quality, at)| quality.is_none() && now < *at + REPORT_LIFETIME)
    }

    /// The worse one counts, so that a relay can only make its links look bad.
    fn quality(&self) -> Option<Quality> {
        let all = self.reports.iter().flatten().filter_map(|(quality, _)| *quality);
        all.reduce(|a, b| Quality { micros: a.micros.max(b.micros), loss: a.loss.max(b.loss) })
    }

    fn total_cost(&self, now: Time) -> f64 {
        let delay = match self.quality() {
            _ if self.is_broken(now) => COST_OF_BROKEN,
            Some(q) => {
                let lost = f64::from(q.loss) / 100.0;
                f64::from(q.micros) / 2000.0 + lost * COST_OF_PERCENT_LOST
            }
            None => COST_OF_UNKNOWN,
        };
        delay + self.cost + COST_OF_RELAY
    }
}

/// Positions of the relays between the first and the last one.
type Between = Vec<usize>;

/// Two relays, and the ways between them. By their positions.
pub type RoutesOfPair<'a> = ((usize, usize), Vec<&'a [usize]>);

#[derive(Default)]
struct Choice {
    between: Option<Between>,
    /// Until then it is replaced at once by a better one, because links often come up one
    /// after another.
    guess_until: Option<Time>,
    /// Since when there is a much better one.
    better_since: Option<Time>,
}

impl Choice {
    /// `routes` are possible ones with their costs. The current one is replaced at once if it
    /// is not among them, or does not work.
    fn update(&mut self, routes: &[(f64, Between)], now: Time) {
        let best = routes.iter().min_by(|a, b| a.0.total_cmp(&b.0));
        let current = routes.iter().find(|(_, r)| Some(r) == self.between.as_ref());
        if current.is_none_or(|(cost, _)| *cost >= COST_OF_UNKNOWN) {
            self.guess_until = Some(now + SETTLE);
        }
        let is_better = |cost: f64, best: f64| best < cost * MUCH_BETTER && cost - best > MIN_GAIN;
        let since = match (current, best) {
            (Some((cost, _)), Some((best, _))) if !is_better(*cost, *best) => {
                self.better_since = None;
                return;
            }
            (Some(_), Some(_)) => *self.better_since.get_or_insert(now),
            _ => now,
        };
        if current.is_none() || now >= since + HOLD || self.guess_until.is_some_and(|at| now < at) {
            self.between = best.map(|(_, r)| r.clone());
            self.better_since = None;
        }
    }
}

/// What the controller knows about a link, for metrics. By the positions of the relays.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkState {
    pub between: (usize, usize),
    pub is_up: bool,
    pub quality: Option<Quality>,
}

pub struct Controller {
    settings: ControllerSettings,
    tags: Vec<RelayTag>,
    /// The lower position comes first.
    edges: HashMap<(usize, usize), Edge>,
    /// The best route and another one, for the same pairs.
    choices: HashMap<(usize, usize), [Choice; 2]>,
    plans: Vec<(u64, Vec<u8>)>,
    seen: Vec<Option<Time>>,
    start: Time,
    /// Something was reported that may matter now.
    has_news: bool,
    updated: Option<Time>,
}

fn sorted(a: usize, b: usize) -> (usize, usize) {
    (a.min(b), a.max(b))
}

impl Controller {
    pub fn new(settings: ControllerSettings, now: Time) -> Self {
        let count = settings.relays.len();
        let edge = |rate, cost| Edge { rate, cost: f64::from(cost), reports: [None; 2] };
        let pairs = || (0..count).flat_map(|a| (a + 1..count).map(move |b| (a, b)));
        let edges = match settings.links.is_empty() {
            true => pairs().map(|pair| (pair, edge(0, 0))).collect(),
            false => {
                let links = settings.links.iter();
                links.map(|l| (sorted(l.between.0, l.between.1), edge(l.rate, l.cost))).collect()
            }
        };
        Self {
            tags: settings.relays.iter().map(|r| (&r.node).into()).collect(),
            edges,
            choices: pairs().map(|pair| (pair, Default::default())).collect(),
            plans: Vec::new(),
            seen: vec![None; count],
            settings,
            start: now,
            has_news: false,
            updated: None,
        }
    }

    pub fn relays(&self) -> &[MeshRelay] {
        &self.settings.relays
    }

    /// The state of the links of one relay.
    pub fn on_report(&mut self, from: RelayTag, links: &[LinkReport], now: Time) {
        let Some(i) = self.tags.iter().position(|t| *t == from) else { return };
        self.seen[i] = Some(now);
        for l in links {
            let Some(j) = self.tags.iter().position(|t| *t == l.relay) else { continue };
            let Some(e) = self.edges.get_mut(&sorted(i, j)) else { continue };
            let was_broken = e.is_broken(now);
            let old = e.reports[usize::from(i > j)].replace((l.quality, now));
            self.has_news |= e.is_broken(now) != was_broken || old.is_none();
        }
    }

    /// A relay has disconnected.
    pub fn on_lost(&mut self, relay: RelayTag) {
        if let Some(i) = self.tags.iter().position(|t| *t == relay) {
            self.seen[i] = None;
        }
    }

    /// The plan for a relay, encoded and with its ID. There is none shortly after the start.
    pub fn plan(&self, relay: RelayTag) -> Option<&(u64, Vec<u8>)> {
        self.plans.get(self.tags.iter().position(|t| *t == relay)?)
    }

    /// Returns whether there are new plans.
    pub fn on_timers(&mut self, now: Time) -> bool {
        if now < self.next_wakeup() {
            return false;
        }
        self.updated = Some(now);
        self.has_news = false;
        self.choose(now);
        let plans = (0..self.tags.len()).map(|i| self.make_plan(i));
        let plans = plans.collect::<Option<Vec<_>>>().unwrap_or_default();
        let has_changed = plans != self.plans;
        self.plans = plans;
        has_changed
    }

    pub fn next_wakeup(&self) -> Time {
        match self.updated {
            Some(at) => at + if self.has_news { PAUSE } else { INTERVAL },
            // They have told everything they know.
            None if self.seen.iter().all(Option::is_some) => self.start,
            None => self.start + PATIENCE,
        }
    }

    fn choose(&mut self, now: Time) {
        let count = self.tags.len();
        let mut costs = vec![vec![None; count]; count];
        for ((a, b), e) in &self.edges {
            let cost = Some(e.total_cost(now));
            (costs[*a][*b], costs[*b][*a]) = (cost, cost);
        }
        for ((a, b), [main, backup]) in &mut self.choices {
            let routes = routes(&costs, *a, *b);
            let before = main.between.clone();
            main.update(&routes, now);
            let Some(chosen) = &main.between else { continue };
            if before.is_some_and(|b| b != *chosen) {
                let name = |i: &usize| self.settings.relays[*i].name.as_str();
                let between = chosen.iter().map(name).collect::<Vec<_>>().join(",");
                info!(from = name(a), to = name(b), %between, "changed the route");
            }
            let shares = |r: &Between| r.iter().any(|x| chosen.contains(x));
            let others = routes.iter().filter(|(_, r)| r != chosen);
            let mut apart: Vec<_> = others.clone().filter(|(_, r)| !shares(r)).cloned().collect();
            if apart.iter().all(|(cost, _)| *cost >= COST_OF_BROKEN) {
                apart = others.cloned().collect();
            }
            backup.update(&apart, now);
        }
    }

    fn make_plan(&self, i: usize) -> Option<(u64, Vec<u8>)> {
        let other = |j: usize| {
            let r = &self.settings.relays[j];
            let link = self.edges.get(&sorted(i, j));
            let link = link.map(|e| LinkPlan { hosts: r.hosts.join(","), rate: e.rate });
            let choices = self.choices.get(&sorted(i, j)).into_iter().flatten();
            let route = |between: &Between| {
                let mut tags: Vec<_> = between.iter().map(|x| self.tags[*x]).collect();
                if i > j {
                    tags.reverse();
                }
                tags
            };
            let routes = choices.filter_map(|c| c.between.as_ref()).map(route).collect();
            Other { name: r.name.clone(), node: r.node, link, routes }
        };
        let others = (0..self.tags.len()).filter(|j| *j != i).map(other).collect();
        let transit_rate = self.settings.relays[i].transit_rate;
        let encoded = Plan { transit_rate, others }.encode().ok()?;
        Some((plan_id(&encoded), encoded))
    }

    // For metrics

    /// Whether each relay is connected to the controller, apart from the controller itself.
    pub fn seen(&self, now: Time) -> impl Iterator<Item = (&MeshRelay, bool)> {
        let is_seen = move |at: &Option<Time>| at.is_some_and(|at| now < at + REPORT_LIFETIME);
        self.settings.relays.iter().zip(self.seen.iter().map(is_seen))
    }

    pub fn links(&self, now: Time) -> Vec<LinkState> {
        let state = |(between, e): (&(usize, usize), &Edge)| {
            let quality = e.quality();
            let is_up = quality.is_some() && !e.is_broken(now);
            LinkState { between: *between, is_up, quality: quality.filter(|_| is_up) }
        };
        let mut all: Vec<_> = self.edges.iter().map(state).collect();
        all.sort_by_key(|l| l.between);
        all
    }

    /// The routes between each two relays, the best one first.
    pub fn routes(&self) -> Vec<RoutesOfPair<'_>> {
        let all = self.choices.iter().map(|(pair, chosen)| {
            (*pair, chosen.iter().filter_map(|c| c.between.as_deref()).collect())
        });
        let mut all: Vec<_> = all.collect();
        all.sort_by_key(|(pair, _)| *pair);
        all
    }
}

/// All ways from one relay to another through at most two others, with their costs.
fn routes(costs: &[Vec<Option<f64>>], from: usize, to: usize) -> Vec<(f64, Between)> {
    let direct = costs[from][to].map(|cost| (cost, Vec::new()));
    let mut all: Vec<_> = direct.into_iter().collect();
    let others = |x: &usize| *x != from && *x != to;
    for x in (0..costs.len()).filter(others) {
        let Some(first) = costs[from][x] else { continue };
        if let Some(last) = costs[x][to] {
            all.push((first + last, vec![x]));
        }
        for y in (0..costs.len()).filter(others).filter(|y| *y != x) {
            if let (Some(middle), Some(last)) = (costs[x][y], costs[y][to]) {
                all.push((first + middle + last, vec![x, y]));
            }
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn tag(i: usize) -> RelayTag {
        RelayTag([i as u8 + 1; 3])
    }

    struct Mesh {
        now: Time,
        c: Controller,
        /// Round-trip time in milliseconds and loss in percent, or nothing if it is broken.
        links: HashMap<(usize, usize), Option<(u32, u16)>>,
        silent: Vec<usize>,
    }

    impl Mesh {
        fn new(count: usize, links: &[MeshLink], start: &[(usize, usize, u32, u16)]) -> Self {
            let relay = |i: usize| MeshRelay {
                name: format!("r{i}"),
                node: NodeId::from_bytes([i as u8 + 1; 32]),
                hosts: vec![format!("r{i}:1")],
                transit_rate: i as u64,
            };
            let relays = (0..count).map(relay).collect();
            let now = 100 * SECOND;
            let c = Controller::new(ControllerSettings { relays, links: links.to_vec() }, now);
            let links = start.iter().map(|(a, b, ms, lost)| ((*a, *b), Some((*ms, *lost))));
            Self { now, c, links: links.collect(), silent: Vec::new() }
        }

        fn report(&mut self) {
            for i in (0..self.c.tags.len()).filter(|i| !self.silent.contains(i)) {
                let own = self.links.iter().filter(|((a, b), _)| *a == i || *b == i);
                let report = |((a, b), state): (&(usize, usize), &Option<(u32, u16)>)| {
                    let quality = |(ms, lost)| Quality { micros: ms * 1000, loss: lost * 100 };
                    LinkReport { relay: tag(a + b - i), quality: state.map(quality) }
                };
                let all: Vec<_> = own.map(report).collect();
                self.c.on_report(tag(i), &all, self.now);
            }
        }

        /// Returns how often plans have changed.
        fn wait(&mut self, seconds: u32) -> usize {
            let mut changes = 0;
            for i in 0..seconds {
                if i % 5 == 0 {
                    self.report();
                }
                for _ in 0..10 {
                    changes += usize::from(self.c.on_timers(self.now));
                    self.now += SECOND / 10;
                }
            }
            changes
        }

        fn routes(&self, a: usize, b: usize) -> Vec<Vec<usize>> {
            let plan = Plan::decode(&self.c.plan(tag(a)).unwrap().1).unwrap();
            let other = plan.others.iter().find(|o| o.name == format!("r{b}")).unwrap();
            let between = |r: &Vec<RelayTag>| r.iter().map(|t| usize::from(t.0[0]) - 1).collect();
            other.routes.iter().map(between).collect()
        }
    }

    #[test]
    fn the_best_route_and_one_apart_from_it_are_chosen() {
        let start = [
            (0, 1, 200, 0),
            (0, 2, 40, 0),
            (1, 2, 40, 0),
            (0, 3, 60, 0),
            (1, 3, 60, 0),
            (2, 3, 10, 0),
        ];
        let mut m = Mesh::new(4, &[], &start);
        m.wait(1);
        assert_eq!(m.routes(0, 1), [vec![2], vec![3]]);
        assert_eq!(m.routes(1, 0), [vec![2], vec![3]]);
        assert_eq!(m.routes(0, 2), [vec![], vec![3]]);
        // Every relay takes some time.
        let mut m = Mesh::new(3, &[], &[(0, 1, 41, 0), (0, 2, 20, 0), (1, 2, 20, 0)]);
        m.wait(1);
        assert_eq!(m.routes(0, 1), [vec![], vec![2]]);
        // Loss counts, too.
        let mut m = Mesh::new(3, &[], &[(0, 1, 60, 5), (0, 2, 40, 0), (1, 2, 40, 0)]);
        m.wait(1);
        assert_eq!(m.routes(0, 1), [vec![2], vec![]]);
        // Both directions of a longer route.
        let start = [(0, 1, 500, 0), (0, 2, 10, 0), (2, 3, 10, 0), (1, 3, 10, 0)];
        let mut m = Mesh::new(4, &[], &start);
        m.wait(11);
        assert_eq!(m.routes(0, 1)[0], [2, 3]);
        assert_eq!(m.routes(1, 0)[0], [3, 2]);
    }

    #[test]
    fn only_configured_links_are_used() {
        let link = |a, b, cost| MeshLink { between: (a, b), rate: 9, cost };
        let links = [link(1, 0, 0), link(2, 1, 0), link(2, 0, 100)];
        let start = [(0, 1, 40, 0), (1, 2, 40, 0), (0, 2, 40, 0)];
        let mut m = Mesh::new(4, &links, &start);
        m.wait(1);
        assert_eq!(m.routes(0, 2), [vec![1], vec![]]);
        let plan = Plan::decode(&m.c.plan(tag(0)).unwrap().1).unwrap();
        assert_eq!(plan.others[0].link, Some(LinkPlan { hosts: "r1:1".into(), rate: 9 }));
        // Nothing leads to the last one.
        assert_eq!((&plan.others[2].link, plan.others[2].routes.len()), (&None, 0));
        let plan = Plan::decode(&m.c.plan(tag(2)).unwrap().1).unwrap();
        assert_eq!((plan.transit_rate, plan.others.len()), (2, 3));
        assert!(m.c.plan(RelayTag([99; 3])).is_none());
    }

    #[test]
    fn routes_only_change_for_good_reasons() {
        let mut m = Mesh::new(3, &[], &[(0, 1, 50, 0), (0, 2, 40, 0), (1, 2, 40, 0)]);
        m.wait(1);
        assert_eq!(m.routes(0, 1), [vec![], vec![2]]);
        // Neither for a small gain, nor for a short time.
        m.links.insert((0, 1), Some((90, 0)));
        assert_eq!(m.wait(100), 0);
        for _ in 0..5 {
            m.links.insert((0, 1), Some((200, 0)));
            m.wait(20);
            m.links.insert((0, 1), Some((80, 0)));
            m.wait(5);
        }
        assert_eq!(m.routes(0, 1), [vec![], vec![2]]);
        m.links.insert((0, 1), Some((200, 0)));
        assert_eq!(m.wait(28), 0);
        m.wait(10);
        assert_eq!(m.routes(0, 1), [vec![2], vec![]]);
    }

    #[test]
    fn broken_links_are_avoided_at_once() {
        let start = [
            (0, 1, 10, 0),
            (0, 2, 40, 0),
            (1, 2, 40, 0),
            (0, 3, 60, 0),
            (1, 3, 60, 0),
            (2, 3, 10, 0),
        ];
        let mut m = Mesh::new(4, &[], &start);
        m.wait(3);
        assert_eq!(m.routes(0, 1), [vec![], vec![2]]);
        m.links.insert((0, 1), None);
        m.wait(1);
        assert_eq!(m.routes(0, 1), [vec![2], vec![3]]);
        // A relay stops, and its neighbours tell.
        for link in [(0, 2), (1, 2), (2, 3)] {
            m.links.insert(link, None);
        }
        m.silent = vec![2];
        m.wait(1);
        assert_eq!(m.routes(0, 1)[0], [3]);
        m.wait(10);
        // Everything works again, but nothing is hurried.
        for (a, b, ms, _) in start {
            m.links.insert((a, b), Some((ms, 0)));
        }
        m.silent.clear();
        m.wait(28);
        assert_eq!(m.routes(0, 1)[0], [3]);
        m.wait(10);
        assert_eq!(m.routes(0, 1), [vec![], vec![2]]);
        // With nothing left, there is still something to try.
        m.links.values_mut().for_each(|l| *l = None);
        m.wait(10);
        assert_eq!(m.routes(0, 1).len(), 2);
    }

    #[test]
    fn a_second_route_works_even_if_it_is_not_independent() {
        let start = [(0, 2, 10, 0), (2, 3, 10, 0), (1, 3, 10, 0), (1, 2, 200, 0)];
        let mut m = Mesh::new(4, &[], &start);
        m.links.extend([((0, 1), None), ((0, 3), None)]);
        m.wait(1);
        assert_eq!(m.routes(0, 1), [vec![2, 3], vec![2]]);
    }

    #[test]
    fn tiny_gains_are_ignored() {
        let mut m = Mesh::new(3, &[], &[(0, 1, 2, 0), (0, 2, 0, 0), (1, 2, 0, 0)]);
        m.wait(1);
        m.links.insert((0, 1), Some((5, 0)));
        assert_eq!(m.wait(100), 0);
    }

    #[test]
    fn old_complaints_are_forgotten() {
        let start = [(0, 1, 10, 0), (0, 2, 40, 0), (1, 2, 40, 0)];
        let mut m = Mesh::new(3, &[], &start);
        m.links.insert((0, 1), None);
        m.wait(3);
        assert_eq!(m.routes(0, 1)[0], [2]);
        // One end cannot reach the controller any more, but the other says that it works.
        m.silent = vec![0];
        m.links.insert((0, 1), Some((10, 0)));
        m.wait(60);
        assert_eq!(m.routes(0, 1)[0], [0; 0]);
    }

    #[test]
    fn silence_changes_nothing() {
        let mut m = Mesh::new(3, &[], &[(0, 1, 200, 0), (0, 2, 40, 0), (1, 2, 40, 0)]);
        m.wait(5);
        assert_eq!(m.routes(0, 1), [vec![2], vec![]]);
        m.silent = vec![0, 1, 2];
        assert_eq!(m.wait(100), 0);
        assert!(m.c.seen(m.now).all(|(_, is_seen)| !is_seen));
    }

    #[test]
    fn a_new_controller_waits_for_reports() {
        let start = [(0, 1, 200, 0), (0, 2, 40, 0), (1, 2, 40, 0)];
        let mut m = Mesh::new(3, &[], &start);
        m.silent = vec![0, 1, 2];
        m.wait(9);
        assert!(m.c.plan(tag(0)).is_none());
        m.silent.clear();
        m.wait(1);
        assert_eq!(m.routes(0, 1), [vec![2], vec![]]);
        // At first there are no links that could be measured, and then all at once.
        let mut m = Mesh::new(3, &[], &start);
        m.silent = vec![0, 1, 2];
        m.wait(12);
        assert_eq!(m.routes(0, 1)[0], [0; 0]);
        m.silent.clear();
        m.wait(3);
        assert_eq!(m.routes(0, 1), [vec![2], vec![]]);
    }

    /// It can keep others from using its links, but not attract their packets.
    #[test]
    fn one_relay_cannot_make_its_links_look_better() {
        let start = [(0, 1, 50, 0), (0, 2, 40, 0), (1, 2, 40, 0)];
        let mut m = Mesh::new(3, &[], &start);
        m.wait(3);
        for _ in 0..60 {
            m.report();
            let lie =
                |i| LinkReport { relay: tag(i), quality: Some(Quality { micros: 0, loss: 0 }) };
            m.c.on_report(tag(2), &[lie(0), lie(1), lie(2), lie(9)], m.now);
            m.c.on_timers(m.now);
            m.now += SECOND;
        }
        assert_eq!(m.routes(0, 1), [vec![], vec![2]]);
        assert_eq!(m.c.links(m.now).len(), 3);
    }

    /// Whatever happens, routes are short, contain nobody twice, and work if any does.
    #[test]
    fn routes_are_always_valid() {
        let mut random = 7_u64;
        let mut next = |max: u64| {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (random >> 33) % max
        };
        for _ in 0..60 {
            let count = 2 + next(6) as usize;
            let pairs = (0..count).flat_map(|a| (a + 1..count).map(move |b| (a, b)));
            let pairs: Vec<_> = pairs.filter(|_| next(10) < 8).collect();
            if pairs.is_empty() {
                continue;
            }
            let link = |(a, b): &(usize, usize)| MeshLink { between: (*a, *b), rate: 0, cost: 0 };
            let links: Vec<_> = pairs.iter().map(link).collect();
            let start: Vec<_> = pairs.iter().map(|(a, b)| (*a, *b, 50, 0)).collect();
            let mut m = Mesh::new(count, &links, &start);
            for _ in 0..20 {
                for pair in &pairs {
                    let state = (next(10) < 7).then(|| (next(300) as u32, next(10) as u16));
                    m.links.insert(*pair, state);
                }
                m.wait(1 + next(15) as u32);
                m.report();
                m.wait(1);
                for a in 0..count {
                    for b in (0..count).filter(|b| *b != a) {
                        let works = |r: &Vec<usize>| {
                            let all = [&[a], &r[..], &[b]].concat();
                            assert!(r.len() <= 2 && !r.contains(&a) && !r.contains(&b));
                            assert!(r.len() < 2 || r[0] != r[1]);
                            let mut hops = all.windows(2).map(|h| m.links.get(&sorted(h[0], h[1])));
                            hops.all(|l| l.expect("configured").is_some())
                        };
                        let costs = |l: Option<&Option<(u32, u16)>>| {
                            l.map(|l| f64::from(u8::from(l.is_none())))
                        };
                        let row =
                            |x| (0..count).map(|y| costs(m.links.get(&sorted(x, y)))).collect();
                        let costs: Vec<Vec<_>> = (0..count).map(row).collect();
                        let possible = routes(&costs, a, b).iter().any(|(cost, _)| *cost == 0.0);
                        let chosen = m.routes(a, b);
                        assert!(chosen.len() < 2 || chosen[0] != chosen[1]);
                        assert_eq!(chosen.first().is_some_and(works), possible, "{chosen:?}");
                    }
                }
            }
        }
    }
}

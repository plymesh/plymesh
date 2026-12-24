//! Connecting to another relay, in the same order as nodes do: UDP, then TCP, then
//! WebSocket.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::handshake::{Config, Established};
use plymesh_proto::identity::NodeId;
use plymesh_proto::{RelayTag, Time};

/// Time UDP has before TCP is tried, too, and TCP before WebSocket.
const HEAD_START: Duration = Duration::from_secs(1);
/// Between trying several addresses.
const STAGGER: Duration = Duration::from_millis(250);
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ADDRESSES: usize = 4;
const MIN_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(15);
/// Before trying UDP again while the session uses something else.
const MIN_UDP_PAUSE: Duration = Duration::from_secs(60);
const MAX_UDP_PAUSE: Duration = Duration::from_secs(600);
/// Before the session ends by itself, which takes a day.
const RENEW_AFTER: Duration = Duration::from_secs(12 * 3600);

/// Something only the I/O layer can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// Find the IP addresses of these hosts. See [`Core::on_resolved`](crate::core::Core).
    Resolve {
        peer: RelayTag,
        hosts: Vec<String>,
    },
    Connect {
        peer: RelayTag,
        target: Target,
        websocket: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// With the port.
    pub host: String,
    pub addr: SocketAddr,
}

enum Step {
    Udp(SocketAddr),
    Stream { target: Target, websocket: bool },
}

enum State {
    /// The other relay connects.
    Idle,
    Waiting {
        until: Time,
    },
    Resolving {
        until: Time,
    },
    Connecting {
        until: Time,
        steps: VecDeque<(Time, Step)>,
    },
}

pub struct Dial {
    node: NodeId,
    hosts: Vec<String>,
    config: Config,
    state: State,
    attempts: Vec<(Remote, Attempt)>,
    /// Connections that the I/O layer has not started yet.
    opening: usize,
    failures: u32,
    /// There is a session, and this looks for a better or a new one, over UDP.
    is_renewal: bool,
    udp_pause: Duration,
}

impl Dial {
    /// Does nothing until there are hosts.
    pub fn new(node: NodeId, config: Config) -> Self {
        Self {
            node,
            hosts: Vec::new(),
            config,
            state: State::Idle,
            attempts: Vec::new(),
            opening: 0,
            failures: 0,
            is_renewal: false,
            udp_pause: MIN_UDP_PAUSE,
        }
    }

    /// Where to find the other relay. If there is a session, it stays.
    pub fn set_hosts(&mut self, hosts: Vec<String>, has_session: bool, now: Time) {
        if self.hosts == hosts {
            return;
        }
        self.hosts = hosts;
        match has_session {
            // Used once that has ended.
            true if !self.hosts.is_empty() => {}
            true => self.schedule(now, true),
            false => self.on_lost(now),
        }
    }

    /// There is no session.
    pub fn on_lost(&mut self, now: Time) {
        self.schedule(now, false);
    }

    /// There is one now. Whoever has started it keeps it up.
    pub fn on_session(&mut self, remote: &Remote, initiated: bool, now: Time) {
        self.failures = 0;
        if !initiated {
            self.attempts.clear();
            self.state = State::Idle;
        } else if remote.is_udp() {
            self.udp_pause = MIN_UDP_PAUSE;
            self.schedule(now + RENEW_AFTER, true);
        } else {
            self.schedule(now + self.udp_pause, true);
        }
    }

    fn schedule(&mut self, until: Time, is_renewal: bool) {
        self.attempts.clear();
        self.is_renewal = is_renewal;
        self.state = match self.hosts.is_empty() {
            true => State::Idle,
            false => State::Waiting { until },
        };
    }

    /// Returns whether this is worth telling the operator.
    fn fail(&mut self, now: Time) -> bool {
        if self.is_renewal {
            self.udp_pause = (self.udp_pause * 2).min(MAX_UDP_PAUSE);
            self.schedule(now + self.udp_pause, true);
            return false;
        }
        let backoff = (MIN_BACKOFF * (1 << self.failures.min(8))).min(MAX_BACKOFF);
        self.failures += 1;
        self.schedule(now + backoff, false);
        self.failures == 1
    }

    pub fn on_resolved(&mut self, mut targets: Vec<Target>, now: Time) {
        if !matches!(self.state, State::Resolving { .. }) {
            return;
        }
        targets.truncate(MAX_ADDRESSES);
        let mut steps = Vec::new();
        for (target, i) in targets.into_iter().zip(0..) {
            let start = now + STAGGER * i;
            steps.push((start, Step::Udp(target.addr)));
            if !self.is_renewal {
                let tcp = Step::Stream { target: target.clone(), websocket: false };
                steps.push((start + HEAD_START, tcp));
                steps.push((start + 2 * HEAD_START, Step::Stream { target, websocket: true }));
            }
        }
        steps.sort_by_key(|(at, _)| *at);
        self.state = State::Connecting { until: now + TIMEOUT, steps: steps.into() };
    }

    /// A connection is being made. Packets for it wait until it is there.
    pub fn on_connecting(&mut self, remote: Remote, now: Time) {
        self.opening = self.opening.saturating_sub(1);
        if matches!(self.state, State::Connecting { .. }) {
            self.start_attempt(remote, now);
        }
    }

    fn start_attempt(&mut self, remote: Remote, now: Time) {
        if let Ok(a) = Attempt::connect(self.config.clone(), self.node, now) {
            self.attempts.push((remote, a));
        }
    }

    pub fn on_disconnect(&mut self, remote: &Remote) {
        self.attempts.retain(|(r, _)| r != remote);
    }

    pub fn uses(&self, remote: &Remote) -> bool {
        self.attempts.iter().any(|(r, _)| r == remote)
    }

    /// Processes a packet from an address that is being tried. Adds what to send in return.
    pub fn receive(
        &mut self,
        remote: Remote,
        packet: &[u8],
        now: Time,
        out: &mut VecDeque<(Remote, Vec<u8>)>,
    ) -> Option<Established> {
        let i = self.attempts.iter().position(|(r, _)| *r == remote)?;
        let attempt = &mut self.attempts[i].1;
        let result = attempt.receive(packet, now);
        // If it is complete, this lets the other relay know that its last packets arrived.
        out.extend(std::iter::from_fn(|| attempt.poll(now)).map(|p| (remote, p)));
        match result {
            Ok(Some(e)) => {
                self.attempts.swap_remove(i);
                Some(e)
            }
            Ok(None) => None,
            Err(_) => {
                self.attempts.swap_remove(i);
                None
            }
        }
    }

    /// Returns what to do, and whether it is worth telling the operator that connecting does
    /// not work.
    pub fn on_timers(
        &mut self,
        now: Time,
        out: &mut VecDeque<(Remote, Vec<u8>)>,
    ) -> (Vec<Task>, bool) {
        let mut tasks = Vec::new();
        self.attempts.retain(|(_, a)| !a.is_expired(now));
        let peer = RelayTag::from(&self.node);
        let mut start = Vec::new();
        match &mut self.state {
            State::Waiting { until } if now >= *until => {
                self.state = State::Resolving { until: now + TIMEOUT };
                tasks.push(Task::Resolve { peer, hosts: self.hosts.clone() });
            }
            State::Resolving { until } if now >= *until => return (tasks, self.fail(now)),
            State::Connecting { until, steps } => {
                while let Some((_, step)) = steps.pop_front_if(|(at, _)| now >= *at) {
                    match step {
                        Step::Udp(addr) => start.push(Remote::Udp(addr)),
                        Step::Stream { target, websocket } => {
                            self.opening += 1;
                            tasks.push(Task::Connect { peer, target, websocket });
                        }
                    }
                }
                let is_over = steps.is_empty() && self.opening == 0;
                if now >= *until || is_over && self.attempts.is_empty() && start.is_empty() {
                    return (tasks, self.fail(now));
                }
            }
            _ => {}
        }
        start.into_iter().for_each(|r| self.start_attempt(r, now));
        for (remote, a) in &mut self.attempts {
            out.extend(std::iter::from_fn(|| a.poll(now)).map(|p| (*remote, p)));
        }
        (tasks, false)
    }

    pub fn next_wakeup(&self) -> Time {
        let state = match &self.state {
            State::Idle => Time::MAX,
            State::Waiting { until } | State::Resolving { until } => *until,
            State::Connecting { until, steps } => {
                steps.front().map_or(*until, |(at, _)| *at.min(until))
            }
        };
        self.attempts.iter().map(|(_, a)| a.next_wakeup()).fold(state, Time::min)
    }
}

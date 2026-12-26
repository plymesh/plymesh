//! Nodes with several network interfaces.

use super::*;
use crate::policy::{Line, Tier};

pub(super) type End = (usize, ConnectionId);

fn card_ip(node: usize, card: usize, behind_nat: bool) -> IpAddr {
    match behind_nat {
        true => [192, 168, card as u8, 2].into(),
        false => [10, card as u8, 0, node as u8].into(),
    }
}

/// How a NAT remembers a socket of a card.
fn owner(node: usize, card: usize, socket: Option<u32>) -> usize {
    ((node + 1) * 100 + card) * 10_000 + socket.map_or(0, |s| s as usize + 1)
}

impl World {
    /// Adds a node with several network interfaces, which uses the relay.
    pub(super) fn add_with_cards(&mut self, nats: &[Option<NatKind>]) -> usize {
        let relay = (self.relay_addr(), vec![Access::Listed]);
        let n = self.add(options(new_key(), vec![relay]));
        self.add_cards(n, nats);
        n
    }

    fn add_cards(&mut self, node: usize, nats: &[Option<NatKind>]) {
        let mut cards = Vec::new();
        for kind in nats {
            let nat = kind.map(|kind| {
                self.nats.push(Nat::new(kind));
                self.nats.len() - 1
            });
            let delay = Duration::ZERO;
            cards.push(Card {
                up: true,
                silent: false,
                nat,
                delay,
                socket: None,
                rate: None,
                busy: [START; 2],
            });
        }
        self.cards.insert(node, cards);
        self.update_cards(node);
    }

    /// Does what the driver would do.
    fn update_cards(&mut self, node: usize) {
        let cards = self.cards.get_mut(&node).unwrap();
        let several = cards.iter().filter(|c| c.up).count() > 1;
        for c in cards.iter_mut() {
            if !c.up {
                c.socket = None;
            } else if several && c.socket.is_none() {
                c.socket = Some(self.sockets);
                self.sockets += 1;
            }
        }
        let ip = |(i, c): (usize, &Card)| card_ip(node, i, c.nat.is_some());
        let up: Vec<_> = cards.iter().enumerate().filter(|(_, c)| c.up).collect();
        let default = up.first().map(|c| ip(*c));
        let nic = |c: &(usize, &Card)| {
            let socket = c.1.socket?;
            Some(Nic {
                socket,
                name: format!("eth{}", c.0),
                addr: (ip(*c), 10 + socket as u16).into(),
                networks: vec![(ip(*c), 32)],
                is_default: Some(ip(*c)) == default,
            })
        };
        let list: Vec<_> = up.iter().filter_map(nic).collect();
        let local =
            |c: &(usize, &Card)| Candidate { transport: Transport::Udp, addr: (ip(*c), 1).into() };
        let local = up.iter().map(local).collect();
        let names = up.iter().map(|c| (ip(*c), format!("eth{}", c.0))).collect();
        self.nodes[node].set_nics(
            Nics { list, source_of: Arc::new(move |_| default), names, excluded: Vec::new() },
            self.now,
        );
        self.nodes[node].set_local(local, self.now);
    }

    pub(super) fn plug(&mut self, node: usize, card: usize, up: bool) {
        self.cards.get_mut(&node).unwrap()[card].up = up;
        self.update_cards(node);
    }

    pub(super) fn silence(&mut self, node: usize, card: usize, silent: bool) {
        self.cards.get_mut(&node).unwrap()[card].silent = silent;
    }

    /// Like `route` if some nodes have several cards.
    pub(super) fn route_between_cards(
        &mut self,
        from: usize,
        socket: Option<u32>,
        to: SocketAddr,
        size: usize,
        delay: &mut Duration,
    ) -> Option<(usize, Remote)> {
        let mut source = addr(from);
        if let Some(cards) = self.cards.get_mut(&from) {
            let used = |c: &Card| c.up && (socket.is_none() || c.socket == socket);
            let i = cards.iter().position(used)?;
            if cards[i].silent || !cards[i].carry(0, size, self.now, delay) {
                return None;
            }
            let c = cards[i].clone();
            let port = socket.map_or(1, |s| 10 + s as u16);
            source = (card_ip(from, i, c.nat.is_some()), port).into();
            if let Some(nat) = c.nat {
                source = self.nats[nat].outgoing(nat, owner(from, i, socket), to);
            }
        }
        if let Some(nat) = Nat::find(to.ip()) {
            let owner = self.nats[nat].incoming(to, source)?;
            let (card, socket) = (owner / 10_000, (owner % 10_000).checked_sub(1));
            let to = (card / 100 - 1, card % 100, socket.map(|s| s as u32));
            return self.arrive(to, source, size, delay);
        }
        let all: Vec<_> = self.cards.keys().copied().collect();
        for n in all {
            let public = |i: &usize| self.cards[&n][*i].nat.is_none();
            let cards = (0..self.cards[&n].len()).filter(public);
            if let Some(i) = { cards }.find(|i| card_ip(n, *i, false) == to.ip()) {
                let socket = to.port().checked_sub(10).map(u32::from);
                return self.arrive((n, i, socket), source, size, delay);
            }
        }
        let n = index(to).filter(|n| !self.cards.contains_key(n))?;
        (is_relay(n) || n < self.nodes.len()).then_some((n, Remote::Udp(source)))
    }

    fn arrive(
        &mut self,
        (node, card, socket): (usize, usize, Option<u32>),
        from: SocketAddr,
        size: usize,
        delay: &mut Duration,
    ) -> Option<(usize, Remote)> {
        // Other ports than those of the sockets belong to nobody.
        let c = &mut self.cards.get_mut(&node)?[card];
        if !c.up || c.silent || socket.is_some() && c.socket != socket {
            return None;
        }
        if !c.carry(1, size, self.now, delay) {
            return None;
        }
        let remote = match socket {
            Some(socket) => Remote::UdpFrom { socket, addr: from },
            None => Remote::Udp(from),
        };
        Some((node, remote))
    }

    /// Two nodes with two interfaces each, connected through the relay.
    fn with_cards(seed: u64, nats: [Option<NatKind>; 2]) -> (Self, [End; 2]) {
        let mut w = Self::new(0, seed);
        w.udp_direct = true;
        let nodes = [w.add_with_cards(&nats), w.add_with_cards(&nats)];
        let ends = connected(&mut w, nodes[0], nodes[1]);
        (w, ends)
    }

    fn interfaces(&self, end: End) -> Vec<String> {
        let direct = |p: &PathInfo| matches!(p.route, Route::Direct(_));
        let all = self.nodes[end.0].paths(end.1).into_iter().filter(direct);
        let all: BTreeSet<_> = all.filter_map(|p| p.interface).collect();
        all.into_iter().collect()
    }

    fn interface_in_use(&self, end: End) -> Option<String> {
        let paths = self.nodes[end.0].paths(end.1);
        assert!(paths[0].in_use);
        paths[0].interface.clone()
    }

    fn card_in_use(&self, end: End) -> usize {
        self.interface_in_use(end).unwrap().strip_prefix("eth").unwrap().parse().unwrap()
    }
}

pub(super) const PORT: Option<NatKind> = Some(NatKind::Port);

/// The first interfaces belong to a network that a connection of these nodes carries.
#[test]
fn carried_networks_are_not_used() {
    let mut w = World::new(0, 1);
    w.udp_direct = true;
    let nodes = [0; 2].map(|_| w.add_with_cards(&[None; 2]));
    // Even if only one of them knows.
    w.nodes[nodes[0]].exclude(vec![([10, 0, 0, 0].into(), 16)], w.now);
    let own = &w.nodes[nodes[0]].candidates.list;
    assert!(!own.is_empty() && own.iter().all(|c| c.addr.ip().to_string().starts_with("10.1.")));
    let told = w.nodes[nodes[0]].addr().direct;
    assert!(!told.is_empty() && told.iter().all(|a| a.ip().to_string().starts_with("10.1.")));
    let ends = connected(&mut w, nodes[0], nodes[1]);
    w.run(4 * SECOND);
    let check = |w: &World| {
        let all = w.nodes[ends[0].0].paths(ends[0].1);
        let direct = all.iter().filter_map(|p| match p.route {
            Route::Direct(addr) => Some(addr.ip().to_string()),
            _ => None,
        });
        let direct: Vec<_> = direct.collect();
        assert!(!direct.is_empty() && direct.iter().all(|a| a.starts_with("10.1.")), "{direct:?}");
    };
    check(&w);
    // The system reports the interfaces again.
    w.plug(nodes[0], 0, false);
    w.plug(nodes[0], 0, true);
    w.run(8 * SECOND);
    check(&w);
}

#[test]
fn there_is_a_path_over_every_interface() {
    for (seed, nats) in [[None; 2], [PORT; 2], [None, PORT], [PORT, None]].into_iter().enumerate() {
        let (mut w, ends) = World::with_cards(seed as u64, nats);
        w.run(4 * SECOND);
        for end in ends {
            assert_eq!(w.interfaces(end), ["eth0", "eth1"], "{nats:?}");
            let paths = w.nodes[end.0].paths(end.1);
            assert!(matches!(paths[0].route, Route::Direct(_)));
            // The relay stays as a fallback.
            let relayed = paths.iter().filter(|p| matches!(p.route, Route::Relay(_))).count();
            assert!((1..=4).contains(&relayed), "{relayed}");
            assert!(paths.len() <= 9);
        }
        assert_eq!(w.relay.handshakes, 2);
    }
}

#[test]
fn unused_paths_are_measured() {
    let (mut w, ends) = World::with_cards(1, [None; 2]);
    for end in ends {
        w.cards.get_mut(&end.0).unwrap()[1].delay = 30 * MS;
    }
    w.run(4 * SECOND);
    let unused = |w: &World| {
        let mut paths = w.nodes[ends[0].0].paths(ends[0].1).into_iter();
        // From the second interface to the second one.
        let ip = card_ip(ends[1].0, 1, false);
        let slow = |p: &PathInfo| {
            matches!(p.route, Route::Direct(a) if a.ip() == ip)
                && p.interface.as_deref() == Some("eth1")
        };
        paths.find(slow).unwrap()
    };
    assert_eq!(w.interface_in_use(ends[0]).unwrap(), "eth0");
    let before = unused(&w);
    // Every five seconds while the application does something, and then less often.
    let transfer = |w: &mut World| w.transfer(ends[0], ends[1], 100, |_, _| {});
    transfer(&mut w);
    w.run(28 * SECOND);
    let active = unused(&w);
    assert!((5..=7).contains(&(active.sent_packets - before.sent_packets)), "{active:?}");
    // 60 ms in each direction, and acknowledgements take up to 25 ms.
    assert!((140 * MS..165 * MS).contains(&active.round_trip_time), "{active:?}");
    assert_eq!(active.lost_packets, 0);
    w.run(100 * SECOND);
    let idle = unused(&w);
    assert!((4..=7).contains(&(idle.sent_packets - active.sent_packets)), "{idle:?}");
    // Losses are counted, but do not end the path at once.
    transfer(&mut w);
    w.loss = 30;
    w.run(60 * SECOND);
    w.loss = 0;
    w.run(5 * SECOND);
    let lossy: u64 = w.nodes[ends[0].0].paths(ends[0].1).iter().map(|p| p.lost_packets).sum();
    assert!(lossy > 5, "{lossy}");
}

/// Transfers data while something happens, and returns the longest time without progress
/// after that.
pub(super) fn longest_pause(w: &mut World, ends: [End; 2], f: impl FnOnce(&mut World)) -> Duration {
    let (mut f, mut last, mut longest) = (Some(f), (w.now, 0), Duration::ZERO);
    w.transfer(ends[0], ends[1], 6 << 20, |w, received| {
        if received > 1 << 20
            && let Some(f) = f.take()
        {
            f(w);
        }
        if received > last.1 {
            longest = longest.max(w.now - last.0);
            last = (w.now, received);
        }
    });
    longest
}

#[test]
fn unplugging_the_interface_in_use_does_not_interrupt_anything() {
    for seed in 0..10 {
        for nats in [[None; 2], [PORT; 2]] {
            for unplugged in 0..2 {
                let (mut w, ends) = World::with_cards(seed, nats);
                w.run(4 * SECOND);
                let end = ends[unplugged];
                let card = w.card_in_use(end);
                let pause = longest_pause(&mut w, ends, |w| w.plug(end.0, card, false));
                // The other side has to find out by itself.
                assert!(pause < 450 * MS, "{pause:?} {seed} {nats:?} {unplugged}");
                assert_eq!(w.interfaces(end), [format!("eth{}", 1 - card)]);
                assert!(ends.iter().all(|e| is_direct(&w, *e)));
                // It comes back with another socket.
                w.plug(end.0, card, true);
                w.run(5 * SECOND);
                assert_eq!(w.interfaces(end), ["eth0", "eth1"]);
                assert_eq!(w.relay.handshakes, 2);
            }
        }
    }
}

#[test]
fn an_interface_that_fails_silently_is_left() {
    for seed in 0..10 {
        let (mut w, ends) = World::with_cards(seed, [None; 2]);
        w.run(4 * SECOND);
        let card = w.card_in_use(ends[0]);
        let pause = longest_pause(&mut w, ends, |w| w.silence(ends[0].0, card, true));
        assert!(pause < 700 * MS, "{pause:?} {seed}");
        w.run(SECOND);
        assert_eq!(w.card_in_use(ends[0]), 1 - card);
        // Unused paths that broke are noticed, too, and found again.
        w.run(12 * SECOND);
        assert_eq!(w.interfaces(ends[0]), [format!("eth{}", 1 - card)]);
        w.silence(ends[0].0, card, false);
        w.run(65 * SECOND);
        assert_eq!(w.interfaces(ends[0]), ["eth0", "eth1"]);
    }
}

#[test]
fn new_interfaces_are_used() {
    let mut w = World::new(0, 5);
    w.udp_direct = true;
    let nodes = [w.add_with_cards(&[None; 2]), w.add_with_cards(&[None; 2])];
    w.plug(nodes[0], 0, false);
    let ends = connected(&mut w, nodes[0], nodes[1]);
    w.run(60 * SECOND);
    assert_eq!(w.card_in_use(ends[0]), 1);
    // The new one is much faster.
    w.cards.get_mut(&nodes[0]).unwrap()[1].delay = 20 * MS;
    w.run(20 * SECOND);
    w.plug(nodes[0], 0, true);
    w.run(2 * SECOND);
    assert_eq!(w.interfaces(ends[0]), ["eth0", "eth1"]);
}

/// The session with the relay moves to the other interface, without a new handshake.
#[test]
fn relays_are_reached_over_another_interface() {
    for seed in 0..20 {
        // Relays may know several ways to a node or not.
        let features: &[u8] = if seed < 10 { &[] } else { &[control::feature::WAYS] };
        for nats in [[None; 2], [PORT; 2]] {
            for silent in [false, true] {
                let mut w = World::new(0, seed);
                w.relay = FakeRelay::with_features(w.relay.key.clone(), features);
                let nodes = [w.add_with_cards(&nats), w.add_with_cards(&nats)];
                let ends = connected(&mut w, nodes[0], nodes[1]);
                w.run(4 * SECOND);
                assert_eq!(w.interface_in_use(ends[0]).unwrap(), "eth0");
                let limit = if silent { 1400 * MS } else { 200 * MS };
                let pause = longest_pause(&mut w, ends, |w| match silent {
                    true => w.silence(nodes[0], 0, true),
                    false => w.plug(nodes[0], 0, false),
                });
                assert!(pause < limit, "{pause:?} {seed} {nats:?} {silent}");
                w.run(30 * SECOND);
                assert_eq!(w.interface_in_use(ends[0]).unwrap(), "eth1");
                assert_eq!(w.relay.handshakes, 2);
                assert!(ends.iter().all(|e| !is_direct(&w, *e)));
                // And back again.
                match silent {
                    true => w.silence(nodes[0], 0, false),
                    false => w.plug(nodes[0], 0, true),
                }
                w.run(20 * SECOND);
                let pause = longest_pause(&mut w, ends, |w| w.plug(nodes[0], 1, false));
                assert!(pause < 450 * MS, "{pause:?} {seed} {nats:?} {silent}");
                assert_eq!(w.relay.handshakes, 2);
            }
        }
    }
}

#[test]
fn connecting_works_over_any_interface() {
    for relayed in [false, true] {
        for card in 0..2 {
            let mut w = World::new(0, 6);
            w.udp_direct = !relayed;
            let a = match relayed {
                true => w.add_with_cards(&[None; 2]),
                false => w.add(options(new_key(), vec![])),
            };
            w.add_cards(a, &[None; 2]);
            let b = w.add(options(new_key(), vec![(w.relay_addr(), vec![Access::Listed])]));
            w.silence(a, card, true);
            let to = if relayed { w.by_relay(b) } else { w.direct(b) };
            let started = w.now;
            let id = w.connect(a, to).unwrap();
            assert!(w.now < started + 800 * MS, "{:?}", w.now - started);
            assert_eq!(w.card_in_use((a, id)), 1 - card);
        }
    }
}

/// Those of one interface do not work with the port of another.
#[test]
fn public_addresses_are_looked_for_on_every_interface() {
    let mut w = World::new(0, 8);
    let n = w.add_with_cards(&[PORT; 2]);
    w.nats.iter_mut().for_each(|nat| nat.ips = 2);
    w.run(4 * SECOND);
    let seen: Vec<_> = w.nodes[n].observed().map(|c| c.addr).collect();
    let nat = |a: &SocketAddr| Nat::find(a.ip()).unwrap();
    for i in 0..2 {
        let own: Vec<_> = seen.iter().filter(|a| nat(a) == i).collect();
        assert_eq!(own.len(), 2, "{seen:?}");
        assert!(own[0].port() == own[1].port() && own[0].ip() != own[1].ip(), "{seen:?}");
    }
    // What was seen directly is tried first.
    assert_ne!(nat(&seen[0]), nat(&seen[1]));
    assert_eq!(w.scouts, 16);
    w.plug(n, 1, false);
    w.run(SECOND);
    assert!(w.nodes[n].observed().all(|c| nat(&c.addr) == 0));
}

/// Addresses that relays see are only useful together with the right socket.
#[test]
fn every_socket_is_announced() {
    let mut w = World::new(0, 7);
    let n = w.add_with_cards(&[PORT; 2]);
    w.run(2 * SECOND);
    let ips = |list: Vec<SocketAddr>| list.iter().map(SocketAddr::ip).collect::<Vec<_>>();
    let told = w.nodes[n].candidates.list.iter().map(|c| c.addr).collect::<Vec<_>>();
    let private = |card| card_ip(n, card, true);
    // Each socket, the usual one at the usual address, and what the relay sees.
    let expected = [private(0), private(1), private(0), Nat::ip(0), Nat::ip(1)];
    assert_eq!(ips(told.clone()), expected);
    assert_eq!(told[2].port(), 1);
    // Addresses for later use do not change every time.
    let addr = w.nodes[n].addr();
    assert!((0..2).all(|c| addr.direct.contains(&(private(c), 1).into())));
    w.plug(n, 1, false);
    w.run(SECOND);
    let told = w.nodes[n].candidates.list.iter().map(|c| c.addr).collect();
    assert_eq!(ips(told), [private(0), private(0), Nat::ip(0)]);
    // The relay does not answer over that one any more.
    w.plug(n, 1, true);
    w.run(SECOND);
    assert_eq!(w.nodes[n].observed().count(), 2);
    w.silence(n, 1, true);
    w.run(60 * SECOND);
    assert_eq!(w.nodes[n].observed().count(), 1);
}

#[test]
fn nothing_is_sent_directly_if_only_relays_may_be_used() {
    let mut w = World::new(0, 8);
    w.udp_direct = true;
    let relays = vec![(w.relay_addr(), vec![Access::Listed])];
    let a = w.add(Options { relay_only: true, ..options(new_key(), relays) });
    w.add_cards(a, &[None; 2]);
    let b = w.add_with_cards(&[None; 2]);
    let ends = connected(&mut w, a, b);
    w.run(10 * SECOND);
    w.plug(a, 0, false);
    w.run(10 * SECOND);
    assert!(!w.revealed.contains(&a));
    assert!(ends.iter().all(|e| {
        let paths = w.nodes[e.0].paths(e.1);
        paths.iter().all(|p| matches!(p.route, Route::Relay(_)))
    }));
    assert!(w.nodes[a].addr().direct.is_empty());
}

/// Transfers data in both directions while interfaces, NATs and relays do anything.
fn survive(seed: u64, two_relays: bool) {
    let mut w = World::new(0, seed);
    w.udp_direct = !two_relays;
    let kinds = [None, PORT, Some(NatKind::Symmetric), Some(NatKind::Address)];
    let nodes: [usize; 2] = std::array::from_fn(|_| {
        let nats: [_; 2] = std::array::from_fn(|_| kinds[w.rng.below(4) as usize]);
        let mut relays = vec![(w.relay_addr(), vec![Access::Listed])];
        relays.extend(two_relays.then(|| (w.second_addr(), vec![Access::Listed])));
        let n = w.add(options(new_key(), relays));
        w.add_cards(n, &nats);
        n
    });
    let ends = connected(&mut w, nodes[0], nodes[1]);
    let (mut events, mut next) = (Vec::new(), w.now);
    for sender in [0, 1, 0, 1] {
        w.transfer(ends[sender], ends[1 - sender], 3 << 20, |w, _| {
            if w.now < next {
                return;
            }
            next = w.now + MS * (20 + w.rng.below(3000) as u32);
            let (n, card) = (nodes[w.rng.below(2) as usize], w.rng.below(2) as usize);
            let event = w.rng.below(8);
            events.push((w.now, event, n, card));
            match event {
                0..3 => {
                    let up = w.cards[&n][card].up;
                    w.plug(n, card, !up);
                }
                3 | 4 => {
                    let silent = w.cards[&n][card].silent;
                    w.silence(n, card, !silent);
                }
                5 if two_relays => {
                    (w.relay_up, w.second_up) =
                        [(true, true), (true, false), (false, true)][w.rng.below(3) as usize];
                }
                5 => w.udp_direct = !w.udp_direct,
                6 => w.loss = w.rng.below(4) * 3,
                _ => w.restart_relay(),
            }
            // One way stays open.
            if !w.cards[&n].iter().any(|c| c.up && !c.silent) {
                w.silence(n, card, false);
                w.plug(n, card, true);
            }
        });
    }
    for end in ends {
        assert_eq!(w.error(end), None, "seed {seed}: {events:?}");
        w.release(end);
    }
    w.loss = 0;
    w.run(40 * SECOND);
    w.assert_clean();
}

#[test]
fn connections_survive_any_change_of_the_interfaces() {
    // The last one is rare, like that of `connections_survive_any_change_of_the_network`.
    (0..60).chain([1032]).for_each(|seed| survive(seed, false));
}

#[test]
fn connections_survive_any_change_of_the_ways_to_relays() {
    (0..60).for_each(|seed| survive(seed, true));
}

/// The receiver only sends acknowledgements, so it does not notice that its path is broken,
/// and it believes that the way they came does not work either.
#[test]
fn receivers_return_to_a_path_that_works_again() {
    for seed in 0..10 {
        let mut w = World::new(2, seed);
        w.udp_direct = true;
        let ends = connected(&mut w, 0, 1);
        w.run(4 * SECOND);
        // The way through the relay is broken for a while, although the relay is there.
        w.relay.passes_on = false;
        w.transfer(ends[0], ends[1], 100, |_, _| {});
        w.run(30 * SECOND);
        let paths = ends.map(|e| w.nodes[e.0].paths(e.1));
        assert!(paths.iter().all(|p| p.len() == 1), "{paths:?}");
        w.relay.passes_on = true;
        w.udp_direct = false;
        // Too little for telling the sender that it may send more.
        let started = w.now;
        w.transfer(ends[0], ends[1], 500_000, |_, _| {});
        assert!(w.now < started + 1500 * MS, "{:?} {seed}", w.now - started);
    }
}

#[test]
fn new_interfaces_help_while_connecting() {
    let mut w = World::without_relay(2, 9);
    w.add_cards(0, &[None; 3]);
    w.plug(0, 2, false);
    (0..2).for_each(|c| w.silence(0, c, true));
    let (to, node) = (w.direct(1), w.id(1));
    w.nodes[0].connect(to, PROTOCOL, w.now).unwrap();
    w.run(3 * SECOND);
    let started = w.now;
    w.plug(0, 2, true);
    let done = |w: &mut World| w.nodes[0].poll_connect(node, PROTOCOL, Waker::noop());
    let id = w.wait(5 * SECOND, done).unwrap();
    assert!(w.now < started + 200 * MS, "{:?}", w.now - started);
    assert_eq!(w.card_in_use((0, id)), 2);
}

/// Without a change of the addresses themselves.
#[test]
fn sockets_are_announced_at_once() {
    let mut w = World::new(0, 10);
    let n = w.add_with_cards(&[None; 2]);
    let told = |w: &World| w.nodes[n].candidates.list.len();
    let nics = (*w.nodes[n].nics).clone();
    let before = told(&w);
    w.nodes[n].set_nics(Nics { list: Vec::new(), ..nics.clone() }, w.now);
    assert_ne!(told(&w), before);
    w.nodes[n].set_nics(nics, w.now);
    assert_eq!(told(&w), before);
}

#[test]
fn a_relay_that_returns_is_a_fallback_at_once() {
    let mut w = World::new(2, 11);
    w.udp_direct = true;
    let ends = connected(&mut w, 0, 1);
    w.run(4 * SECOND);
    w.relay_up = false;
    // Until it is tried only once a minute.
    w.run(300 * SECOND);
    assert!(ends.iter().all(|e| w.nodes[e.0].paths(e.1).len() == 1));
    w.relay_up = true;
    w.wait(20 * SECOND, |w| w.nodes.iter().all(|n| !n.online_relays().is_empty()).then_some(()));
    w.run(SECOND);
    assert!(ends.iter().all(|e| w.nodes[e.0].paths(e.1).len() == 2));
}

/// How many packets left over each interface while something was sent, and through the relay.
fn sent_over(w: &mut World, ends: [End; 2]) -> [u64; 3] {
    let count = |w: &World| {
        let mut all = [0; 3];
        for p in w.nodes[ends[0].0].paths(ends[0].1) {
            let i = match (&p.route, p.interface.as_deref()) {
                (Route::Relay(_), _) => 2,
                (_, Some("eth1")) => 1,
                _ => 0,
            };
            all[i] += p.sent_packets;
        }
        all
    };
    let before = count(w);
    w.transfer(ends[0], ends[1], 2 << 20, |_, _| {});
    let after = count(w);
    std::array::from_fn(|i| after[i] - before[i])
}

#[test]
fn policies_can_choose_interfaces() {
    let only = |line| Policy::new().line("x", line).tiers([Tier::fastest(["x"])]);
    let (first, second) = (Line::any().interface("eth0"), Line::any().interface("*1"));
    for nats in [[None; 2], [PORT; 2]] {
        let (mut w, ends) = World::with_cards(12, nats);
        w.run(4 * SECOND);
        let (node, id) = ends[0];
        w.nodes[node].set_policy(&only(second.clone()), w.now).unwrap();
        let sent = sent_over(&mut w, ends);
        assert!(sent[1] > 1500 && sent[0] < 100 && sent[2] < 100, "{sent:?}");
        // A connection can have its own policy, which stays when the common one changes.
        w.nodes[node].set_policy_of(id, Some(&only(first.clone())), w.now).unwrap();
        w.nodes[node].set_policy(&only(second.clone()), w.now).unwrap();
        let sent = sent_over(&mut w, ends);
        assert!(sent[0] > 1500 && sent[1] < 100 && sent[2] < 100, "{sent:?}");
        w.nodes[node].set_policy_of(id, None, w.now).unwrap();
        let sent = sent_over(&mut w, ends);
        assert!(sent[1] > 1500 && sent[0] < 100 && sent[2] < 100, "{sent:?}");
        let traffic = w.nodes[node].traffic(id, w.now).unwrap().remove(0);
        assert!(!traffic.lines_fail, "{traffic:?}");
        // Anything else is used if the interface disappears.
        w.plug(node, 1, false);
        let sent = sent_over(&mut w, ends);
        assert!(sent[0] > 1500, "{sent:?}");
        assert!(w.nodes[node].traffic(id, w.now).unwrap()[0].lines_fail);
        w.plug(node, 1, true);
        w.run(5 * SECOND);
        let sent = sent_over(&mut w, ends);
        assert!(sent[1] > 1500 && sent[0] < 100, "{sent:?}");
    }
}

/// Nobody told the nodes that they have a relay in common.
#[test]
fn a_relay_that_the_policy_names_is_used() {
    for when in ["before", "common", "own", "never"] {
        let mut w = World::new(2, 15);
        w.udp_direct = true;
        w.run(SECOND);
        let line = Line::through(w.relay.key.node_id());
        let policy = Policy::new().line("x", line).tiers([Tier::fastest(["x"])]);
        if when == "before" {
            w.nodes[0].set_policy(&policy, w.now).unwrap();
        }
        let id = w.connect(0, w.direct(1)).unwrap();
        let ends = [(0, id), (1, w.accept(1))];
        w.run(20 * SECOND);
        let has_relay = |w: &World| w.nodes[0].paths(id).len() == 2;
        assert_eq!(has_relay(&w), when == "before");
        match when {
            "common" => w.nodes[0].set_policy(&policy, w.now).unwrap(),
            "own" => w.nodes[0].set_policy_of(id, Some(&policy), w.now).unwrap(),
            _ => {}
        }
        w.run(SECOND);
        assert_eq!(has_relay(&w), when != "never", "{when}");
        let sent = sent_over(&mut w, ends);
        assert_eq!([sent[0] > 1500, sent[2] > 1500], [when == "never", when != "never"], "{when}");
    }
}

#[test]
fn invalid_policies_change_nothing() {
    let (mut w, ends) = World::with_cards(13, [None; 2]);
    let (node, id) = ends[0];
    let wrong = Policy::new().deny(["x"]);
    assert!(w.nodes[node].set_policy(&wrong, w.now).is_err());
    assert!(w.nodes[node].set_policy_of(id, Some(&wrong), w.now).is_err());
    w.transfer(ends[0], ends[1], 1 << 20, |_, _| {});
}

/// The peer may never be there.
#[test]
fn relays_are_asked_less_often_after_a_while() {
    let mut w = World::new(1, 14);
    w.udp_direct = true;
    let b = w.add(options(new_key(), vec![]));
    let relay = w.relay_addr();
    let to = w.direct(b).with_relay(relay);
    let first = w.connect(0, to).unwrap();
    let ends = [(0, first), (b, w.accept(b))];
    let asked = |w: &mut World, time| {
        let before = w.relay.lookups;
        w.run(time);
        w.relay.lookups - before
    };
    let first = asked(&mut w, 20 * SECOND);
    assert!((15..=25).contains(&first), "{first}");
    asked(&mut w, 1200 * SECOND);
    let later = asked(&mut w, 600 * SECOND);
    assert!((5..=15).contains(&later), "{later}");
    // Nobody needs the answer any more.
    ends.into_iter().for_each(|e| w.release(e));
    w.run(60 * SECOND);
    assert_eq!(asked(&mut w, 600 * SECOND), 0);
}

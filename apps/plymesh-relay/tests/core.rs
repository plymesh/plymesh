//! The logic of the relay with simulated nodes, including hostile ones.

#[path = "core/callback.rs"]
mod callback;
mod common;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{Client, NOW, TOKEN, key, permit, unsigned};
use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{
    Access, Candidate, Document, FromRelay, Limit, Refusal, ToRelay, Transport, close, feature,
    padding_for, split,
};
use plymesh_proto::handshake::{Config, Decision, Purpose, Standing};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::issuer::{CLOCK_SKEW, IssuerKey, RevocationList};
use plymesh_proto::listener::{Limits, Listener};
use plymesh_proto::session::Event;
use plymesh_proto::{MAX_PACKET, RelayAddress, Relayed, Time};
use plymesh_relay::core::{
    Core, Group, GroupLimits, IDLE_TIMEOUT, MAX_GUESTS, REGISTER_TIMEOUT, Settings, Usage,
    hash_token,
};

const SECOND: Duration = Duration::from_secs(1);
const UNLIMITED: GroupLimits = GroupLimits { nodes: 100, rate: 0, node_rate: None };

fn settings() -> Settings {
    Settings {
        public: false,
        nodes: HashMap::new(),
        tokens: HashMap::from([(hash_token(TOKEN), None)]),
        access: UNLIMITED,
        guests: true,
        issuers: HashMap::new(),
        node_rate: 0,
        total_rate: 0,
        sessions: 100,
        callback: None,
        peers: Vec::new(),
        mesh: None,
        controller: None,
    }
}

fn with_networks(networks: &[&IssuerKey]) -> Settings {
    let issuers = networks.iter().map(|n| (n.id(), UNLIMITED)).collect();
    Settings { issuers, ..settings() }
}

fn udp(n: u8) -> Remote {
    Remote::Udp(SocketAddr::from(([10, 0, 0, n], 4000)))
}

fn tcp(n: u8, connection: u64) -> Remote {
    Remote::Stream { addr: SocketAddr::from(([10, 0, 0, n], 5000)), connection }
}

/// A relay and nodes, joined by a network that delivers immediately.
struct Net {
    relay_key: Arc<SecretKey>,
    relay: Core,
    now: Time,
    nodes: Vec<(Remote, Client)>,
    /// What the relay sent, with addresses that no node uses included.
    sent: Vec<(Remote, Vec<u8>)>,
}

impl Net {
    fn new(settings: Settings) -> Self {
        let relay_key = key();
        let now = Duration::from_secs(1000);
        let relay = Core::new(relay_key.clone(), settings, Limits::default(), now).unwrap();
        Self { relay_key, relay, now, nodes: Vec::new(), sent: Vec::new() }
    }

    fn unix(&self) -> u64 {
        NOW + self.now.as_secs() - 1000
    }

    fn deliver(&mut self, from: Remote, packet: &[u8]) {
        self.relay.receive(from, packet, self.now, self.unix());
    }

    /// Delivers packets until nobody has more to send.
    fn settle(&mut self) {
        loop {
            let mut quiet = true;
            for i in 0..self.nodes.len() {
                let from = self.nodes[i].0;
                for packet in self.nodes[i].1.poll(self.now) {
                    quiet = false;
                    self.deliver(from, &packet);
                }
            }
            while let Some((to, packet)) = self.relay.poll(self.now, self.unix()) {
                quiet = false;
                for (_, n) in self.nodes.iter_mut().filter(|(r, _)| *r == to) {
                    n.receive(&packet, self.now);
                }
                self.sent.push((to, packet));
            }
            if quiet {
                return;
            }
        }
    }

    fn wait(&mut self, time: Duration) {
        let end = self.now + time;
        while self.now < end {
            self.now += SECOND;
            self.settle();
        }
    }

    fn connect_as(&mut self, key: Arc<SecretKey>, from: Remote) -> usize {
        let client = Client::new(key, self.relay_key.node_id(), self.now);
        self.nodes.push((from, client));
        self.settle();
        assert!(self.nodes.last().unwrap().1.session.is_some(), "not connected");
        self.nodes.len() - 1
    }

    fn connect(&mut self, from: Remote) -> usize {
        self.connect_as(key(), from)
    }

    fn node(&mut self, i: usize) -> &mut Client {
        &mut self.nodes[i].1
    }

    fn register(&mut self, i: usize, access: Access) -> Result<RelayAddress, Refusal> {
        let now = self.now;
        let request = self.node(i).register(access, now);
        self.result(i, request)
    }

    fn result(&mut self, i: usize, request: u32) -> Result<RelayAddress, Refusal> {
        self.settle();
        let n = self.node(i);
        n.registered(request).ok_or_else(|| n.refused(request).expect("no answer"))
    }

    fn join(&mut self, i: usize, permit: &[u8]) -> Result<RelayAddress, Refusal> {
        let now = self.now;
        let request = self.node(i).upload(Document::Permit, permit, now);
        self.result(i, request)
    }

    fn admitted(&mut self, i: usize, network: &IssuerKey) -> RelayAddress {
        let node = self.node(i).node();
        self.join(i, &permit(network, node)).unwrap()
    }

    fn revoke(&mut self, i: usize, signed: &[u8]) -> Result<(), Refusal> {
        let now = self.now;
        let request = self.node(i).upload(Document::RevocationList, signed, now);
        self.settle();
        match self.node(i).answer(request).expect("no answer") {
            FromRelay::Accepted { .. } => Ok(()),
            FromRelay::Refused { reason, .. } => Err(*reason),
            other => panic!("{other:?}"),
        }
    }

    fn host(&mut self, i: usize, at: RelayAddress, on: bool) -> Result<(), Refusal> {
        let now = self.now;
        let request = self.node(i).host(at, on, now);
        self.settle();
        match self.node(i).answer(request).expect("no answer") {
            FromRelay::Accepted { .. } => Ok(()),
            FromRelay::Refused { reason, .. } => Err(*reason),
            other => panic!("{other:?}"),
        }
    }

    /// Becomes the guest of another node.
    fn visit(&mut self, i: usize, host: usize) -> Result<RelayAddress, Refusal> {
        let host = self.node(host).node();
        self.register(i, Access::Guest(host))
    }

    /// Admitted with a permit that allows guests.
    fn admitted_host(&mut self, i: usize, issuer: &IssuerKey) -> RelayAddress {
        let mut p = unsigned(self.node(i).node(), 1);
        p.may_host = true;
        self.join(i, &issuer.permit(&p).unwrap()).unwrap()
    }

    fn found(&mut self, from: (usize, RelayAddress), node: usize) -> Option<RelayAddress> {
        let node = self.node(node).node();
        match self.lookup(from.0, from.1, node) {
            FromRelay::Found { address, .. } => address,
            other => panic!("{other:?}"),
        }
    }

    fn lookup(&mut self, i: usize, from: RelayAddress, node: NodeId) -> FromRelay {
        let now = self.now;
        let request = self.node(i).request();
        self.node(i).send(&ToRelay::Lookup { request, from, node }, now);
        self.settle();
        self.node(i).answer(request).expect("no answer").clone()
    }

    /// Whether a packet from one node arrives at the other.
    fn passes(&mut self, from: (usize, RelayAddress), to: (usize, RelayAddress)) -> bool {
        // The largest that nodes can send each other.
        let payload = [7; MAX_PACKET];
        self.node(from.0).relay(from.1, to.1, &payload);
        self.settle();
        std::mem::take(&mut self.node(to.0).relayed) == [(from.1, payload.to_vec())]
    }

    fn token(&mut self, i: usize) -> RelayAddress {
        self.register(i, Access::Token(TOKEN.to_vec())).unwrap()
    }
}

fn network() -> IssuerKey {
    IssuerKey::generate().unwrap()
}

fn list(network: &IssuerKey, sequence: u64, revoked: &[(NodeId, u64)]) -> Vec<u8> {
    let revoked = BTreeMap::from_iter(revoked.iter().copied());
    network.revoke(&RevocationList::new(sequence, revoked)).unwrap()
}

impl Net {
    /// Sends a message from another network address of a node, and returns what comes back
    /// there.
    fn ask_from(&mut self, i: usize, from: Remote, msg: &ToRelay) -> Vec<FromRelay> {
        let now = self.now;
        let packet = self.node(i).seal(msg, now);
        self.deliver(from, &packet);
        let mut out = Vec::new();
        while let Some((to, packet)) = self.relay.poll(now, self.unix()) {
            if to == from {
                self.node(i).messages.clear();
                self.node(i).receive(&packet, now);
                out.append(&mut self.node(i).messages);
            }
        }
        // It does not want to move there.
        self.node(i).outgoing.clear();
        out.retain(|m| !matches!(m, FromRelay::Ping { .. }));
        out
    }

    fn attach(
        &mut self,
        i: usize,
        from: Remote,
        way: u8,
        address: RelayAddress,
    ) -> Option<RelayAddress> {
        let mut token = 0;
        for _ in 0..2 {
            match self.ask_from(i, from, &ToRelay::Attach { way, address, token })[..] {
                [FromRelay::Challenge { way: w, token: t }] if w == way => token = t,
                [FromRelay::Attached { way: w, address: a, extra }] if (w, a) == (way, address) => {
                    return Some(extra);
                }
                [] => return None,
                ref other => panic!("{other:?}"),
            }
        }
        panic!("the token was not accepted");
    }

    /// Where a packet from one address to another arrives.
    fn route(&mut self, from: (Remote, RelayAddress), to: RelayAddress) -> Option<Remote> {
        let r = Relayed { destination: to, source: from.1, packet: b"x" }.encode().unwrap();
        self.deliver(from.0, &r);
        let (to, sent) = self.relay.poll(self.now, self.unix())?;
        assert_eq!(sent, r);
        Some(to)
    }
}

// Who may use the relay

#[test]
fn nodes_exchange_packets_over_udp_and_tcp() {
    let mut net = Net::new(settings());
    let (a, b) = (net.connect(udp(1)), net.connect(tcp(2, 1)));
    let (at_a, at_b) = (net.token(a), net.token(b));
    assert!(net.passes((a, at_a), (b, at_b)));
    assert!(net.passes((b, at_b), (a, at_a)));

    let node = net.node(b).node();
    let found = net.lookup(a, at_a, node);
    assert!(matches!(found, FromRelay::Found { address: Some(x), .. } if x == at_b));
    let request = net.node(b).register(Access::Token(TOKEN.to_vec()), Duration::from_secs(1000));
    net.settle();
    match net.node(b).answer(request).unwrap() {
        FromRelay::Registered { observed, .. } => {
            assert_eq!(observed.transport, Transport::Tcp);
            assert_eq!(observed.addr, tcp(2, 1).addr().unwrap());
        }
        other => panic!("{other:?}"),
    }
}

/// To connect to each other over TCP, nodes have to know how others see a port.
#[test]
fn nodes_can_ask_about_another_tcp_connection() {
    let mut net = Net::new(settings());
    for (n, home) in [udp(1), tcp(2, 1)].into_iter().enumerate() {
        let a = net.connect(home);
        let at_a = net.token(a);
        let from = tcp(9, 5 + n as u64);
        let packet = {
            let now = net.now;
            net.node(a).seal(&ToRelay::Ping { nonce: 77, padding: 0 }, now)
        };
        net.deliver(from, &packet);
        net.settle();
        let expected = Candidate { transport: Transport::Tcp, addr: from.addr().unwrap() };
        let is_answer = |m: &FromRelay| matches!(m, FromRelay::Pong { nonce: 77, observed } if *observed == expected);
        assert!(net.node(a).messages.iter().any(is_answer));
        // The session stays where it was.
        let b = net.connect(udp(20 + n as u8));
        let at_b = net.token(b);
        assert!(net.passes((b, at_b), (a, at_a)));
    }
}

#[test]
fn unknown_nodes_are_refused() {
    let listed = key();
    let open = network();
    let nodes = HashMap::from([(listed.node_id(), None)]);
    let mut net = Net::new(Settings { nodes, ..with_networks(&[&open]) });
    let a = net.connect(udp(1));
    for access in [Access::Listed, Access::Token(vec![]), Access::Token(b"wrong".to_vec())] {
        assert_eq!(net.register(a, access), Err(Refusal::NotAllowed));
    }
    let b = net.connect_as(listed, udp(2));
    let at_b = net.register(b, Access::Listed).unwrap();
    // Without a registration there is no forwarding and no lookup.
    let own = net.relay_key.relay_address(&[], &net.nodes[a].1.node());
    assert!(!net.passes((a, own), (b, at_b)));
    assert!(!net.passes((a, at_b), (b, at_b)));
    let node = net.node(b).node();
    let refused = net.lookup(a, own, node);
    assert!(matches!(refused, FromRelay::Refused { reason: Refusal::NotRegistered, .. }));
    let refused = net.lookup(a, at_b, node);
    assert!(matches!(refused, FromRelay::Refused { reason: Refusal::NotRegistered, .. }));
}

#[test]
fn a_public_relay_admits_anyone_but_not_to_networks() {
    let net_key = network();
    let mut net = Net::new(Settings { public: true, ..with_networks(&[&net_key]) });
    let a = net.connect(udp(1));
    assert!(net.register(a, Access::Listed).is_ok());
    let node = net.node(a).node();
    assert_eq!(net.join(a, &permit(&network(), node)), Err(Refusal::NotAllowed));
}

/// A node that is asked to connect to one relay by another cannot be made to register
/// there for somebody else, even if every packet is passed on at once.
#[test]
fn a_registration_cannot_be_passed_on_by_another_relay() {
    let mut net = Net::new(settings());
    let other = key();
    // The victim believes to talk to `other`, which passes everything to the relay.
    let victim = Client::new(key(), other.node_id(), net.now);
    net.nodes.push((udp(1), victim));
    net.settle();
    net.wait(5 * SECOND);
    assert!(net.node(0).session.is_none());
    assert_eq!(net.relay.sessions(), 0);
}

#[test]
fn a_session_for_another_purpose_is_refused() {
    let mut net = Net::new(settings());
    let config = Config::new(key(), Purpose::EndToEnd, b"plymesh-relay/0").unwrap();
    let mut client = Client::new(key(), net.relay_key.node_id(), net.now);
    client.attempt = Attempt::connect(config, net.relay_key.node_id(), net.now).unwrap();
    net.nodes.push((udp(1), client));
    net.wait(5 * SECOND);
    assert!(net.node(0).session.is_none());
}

// Several ways to one node

#[test]
fn a_node_can_be_reached_on_several_ways() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let [a, b, c] = [1, 2, 3].map(|n| net.connect(udp(n)));
    let [at_a, at_b] = [a, b].map(|n| net.token(n));
    let (red_a, red_c) = (net.admitted(a, &red), net.admitted(c, &red));
    let extra = net.attach(a, udp(11), 1, at_a).unwrap();
    let red_extra = net.attach(a, udp(11), 1, red_a).unwrap();
    let third = net.attach(a, udp(12), 2, at_a).unwrap();
    assert_eq!(HashSet::from([at_a, red_a, extra, red_extra, third]).len(), 5);
    for (to, remote) in [(at_a, udp(1)), (extra, udp(11)), (third, udp(12))] {
        assert_eq!(net.route((udp(2), at_b), to), Some(remote));
        // Each address can be used, no matter where the packet comes from.
        assert_eq!(net.route((remote, to), at_b), Some(udp(2)));
        assert_eq!(net.route((udp(1), to), at_b), Some(udp(2)));
    }
    // Networks stay separate, nobody else can use these addresses, and nodes do not send
    // anything to themselves.
    assert_eq!(net.route((udp(3), red_c), red_extra), Some(udp(11)));
    assert_eq!(net.route((udp(3), red_c), extra), None);
    assert_eq!(net.route((udp(11), extra), red_c), None);
    assert_eq!(net.route((udp(2), extra), at_b), None);
    assert_eq!(net.route((udp(1), at_a), extra), None);
    assert_eq!(net.route((udp(11), extra), extra), None);
    // The session itself is where it was, and lookups lead there.
    let node = net.node(a).node();
    assert!(
        matches!(net.lookup(b, at_b, node), FromRelay::Found { address: Some(x), .. } if x == at_a)
    );

    net.ask_from(a, udp(1), &ToRelay::Detach { way: 1 });
    assert_eq!(net.route((udp(2), at_b), extra), None);
    assert_eq!(net.route((udp(3), red_c), red_extra), None);
    assert_eq!(net.route((udp(11), at_a), at_b), None);
    assert_eq!(net.route((udp(2), at_b), third), Some(udp(12)));
    // The same again.
    assert_eq!(net.attach(a, udp(13), 1, at_a), Some(extra));
    assert_eq!(net.route((udp(2), at_b), extra), Some(udp(13)));
}

#[test]
fn ways_must_be_proven() {
    let mut net = Net::new(settings());
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let [at_a, at_b] = [a, b].map(|n| net.token(n));
    let attach = |way, address, token| ToRelay::Attach { way, address, token };
    let challenge = |out: Vec<FromRelay>| match out[..] {
        [FromRelay::Challenge { token, .. }] => token,
        ref other => panic!("{other:?}"),
    };
    let token = challenge(net.ask_from(a, udp(11), &attach(1, at_a, 0)));
    // It is only good for this address and this session.
    assert_ne!(challenge(net.ask_from(a, udp(12), &attach(1, at_a, token))), token);
    assert_ne!(challenge(net.ask_from(b, udp(11), &attach(1, at_b, token))), token);
    let sent = |net: &mut Net, i, from, msg| net.ask_from(i, from, &msg).len();
    for (way, address) in [(0, at_a), (4, at_a), (255, at_a), (1, at_b), (1, RelayAddress(5))] {
        assert_eq!(sent(&mut net, a, udp(11), attach(way, address, token)), 0);
    }
    assert_eq!(sent(&mut net, a, tcp(1, 1), attach(1, at_a, 0)), 0, "only UDP");
    assert_eq!(net.route((udp(11), at_a), at_b), None);
    assert_eq!(sent(&mut net, a, udp(11), attach(1, at_a, token)), 1);
    assert_eq!(net.route((udp(11), at_a), at_b), Some(udp(2)));
}

#[test]
fn ways_end_with_what_they_belong_to() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let [a, b, c] = [1, 2, 3].map(|n| net.connect(udp(n)));
    let node = net.node(a).node();
    let (at_a, at_b) = (net.token(a), net.token(b));
    let (red_a, red_c) = (net.admitted(a, &red), net.admitted(c, &red));
    let extra = net.attach(a, udp(11), 1, at_a).unwrap();
    let red_extra = net.attach(a, udp(12), 2, red_a).unwrap();
    // With the registration.
    assert_eq!(net.route((udp(3), red_c), red_extra), Some(udp(12)));
    net.revoke(c, &list(&red, 1, &[(node, 1)])).unwrap();
    assert_eq!(net.route((udp(3), red_c), red_extra), None);
    assert_eq!(net.route((udp(12), at_a), at_b), None);
    assert_eq!(net.route((udp(2), at_b), extra), Some(udp(11)));
    // If the node says nothing there, although its session stays.
    for _ in 0..7 {
        net.wait(10 * SECOND);
        let now = net.now;
        for n in [a, b, c] {
            net.node(n).send(&ToRelay::Ping { nonce: 0, padding: 0 }, now);
        }
        net.settle();
    }
    assert_eq!(net.route((udp(2), at_b), extra), None);
    assert_eq!(net.route((udp(2), at_b), at_a), Some(udp(1)));
    // With the session.
    assert_eq!(net.attach(a, udp(11), 1, at_a), Some(extra));
    let now = net.now;
    net.node(a).session.as_mut().unwrap().0.close(0);
    net.settle();
    assert_eq!(net.relay.sessions(), 2);
    assert_eq!(net.route((udp(2), at_b), extra), None);
    assert!(!net.relay.has_session(&udp(11)));
    assert_eq!(net.now, now);
}

/// The interface of the session fails, and later it comes back.
#[test]
fn sessions_can_move_to_a_way_and_back() {
    let mut net = Net::new(settings());
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let [at_a, at_b] = [a, b].map(|n| net.token(n));
    let extra = net.attach(a, udp(11), 1, at_a).unwrap();
    let move_to = |net: &mut Net, to| {
        net.wait(SECOND);
        net.nodes[a].0 = to;
        let now = net.now;
        net.node(a).send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
        net.settle();
        assert_eq!(net.route((udp(2), at_b), at_a), Some(to));
    };
    move_to(&mut net, udp(11));
    assert_eq!(net.route((udp(2), at_b), extra), Some(udp(11)));
    assert_eq!(net.route((udp(1), at_a), at_b), None, "nothing belongs there any more");
    // The way does not take the address from the session, or the other way round.
    net.ask_from(a, udp(11), &ToRelay::Detach { way: 1 });
    assert_eq!(net.route((udp(2), at_b), at_a), Some(udp(11)));
    assert_eq!(net.route((udp(11), at_a), at_b), Some(udp(2)));
    assert_eq!(net.attach(a, udp(1), 1, at_a), Some(extra));
    move_to(&mut net, udp(1));
    move_to(&mut net, udp(20));
    assert_eq!(net.route((udp(1), extra), at_b), Some(udp(2)));
    assert_eq!(net.route((udp(11), at_a), at_b), None);
}

/// A NAT gives its address to another node.
#[test]
fn an_address_belongs_to_the_last_one_that_proved_it() {
    let mut net = Net::new(settings());
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let [at_a, at_b] = [a, b].map(|n| net.token(n));
    let extra = net.attach(a, udp(11), 1, at_a).unwrap();
    let other = net.attach(b, udp(11), 1, at_b).unwrap();
    assert_eq!(net.route((udp(2), at_b), extra), None);
    assert_eq!(net.route((udp(1), at_a), other), Some(udp(11)));
    assert_eq!(net.relay.sessions(), 2);
    // Now a new session begins there.
    let c = net.connect(udp(11));
    let at_c = net.token(c);
    assert_eq!(net.relay.sessions(), 3);
    assert_eq!(net.route((udp(1), at_a), other), None);
    assert_eq!(net.route((udp(1), at_a), at_c), Some(udp(11)));
    // And that one ends when somebody else has its address.
    net.attach(a, udp(11), 2, at_a).unwrap();
    assert_eq!(net.relay.sessions(), 2);
    assert_eq!(net.route((udp(2), at_b), at_a), Some(udp(1)));
}

#[test]
fn ways_share_the_limit_of_their_node() {
    let mut net = Net::new(Settings { node_rate: 1_000_000, ..settings() });
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let [at_a, at_b] = [a, b].map(|n| net.token(n));
    let extra = net.attach(a, udp(11), 1, at_a).unwrap();
    let mut arrived = 0;
    for _ in 0..400 {
        net.now += Duration::from_millis(10);
        for from in [(udp(1), at_a), (udp(11), extra)] {
            arrived += (0..1000).filter(|_| net.route(from, at_b).is_some()).count();
        }
    }
    let packet = Relayed::OVERHEAD + 1;
    let rate = (arrived * packet) as f64 / 4.0;
    assert!((1.0e6..1.07e6).contains(&rate), "{rate}");
}

// Certificates

#[test]
fn networks_are_separate() {
    let (red, blue) = (network(), network());
    let mut net = Net::new(with_networks(&[&red, &blue]));
    let nodes = [1, 2, 3, 4].map(|n| net.connect(udp(n)));
    let [a, b, c, d] = nodes;
    let (at_a, at_b) = (net.admitted(a, &red), net.admitted(b, &red));
    let (at_c, at_d) = (net.admitted(c, &blue), net.token(d));
    assert!(net.passes((a, at_a), (b, at_b)));
    // Even with the right address nothing gets across.
    let all = [(a, at_a), (b, at_b), (c, at_c), (d, at_d)];
    for from in all {
        for to in all {
            let same = from.0 != to.0 && from.0 <= b && to.0 <= b;
            assert_eq!(net.passes(from, to), same, "{from:?} {to:?}");
        }
    }
    let node = net.node(c).node();
    assert!(matches!(net.lookup(a, at_a, node), FromRelay::Found { address: None, .. }));
}

#[test]
fn a_node_can_be_in_two_networks_at_once() {
    let (red, blue) = (network(), network());
    let mut net = Net::new(with_networks(&[&red, &blue]));
    let [a, b, both] = [1, 2, 3].map(|n| net.connect(udp(n)));
    let (at_a, at_b) = (net.admitted(a, &red), net.admitted(b, &blue));
    let (in_red, in_blue) = (net.admitted(both, &red), net.admitted(both, &blue));
    assert_ne!(in_red, in_blue);
    assert!(net.passes((a, at_a), (both, in_red)) && net.passes((both, in_red), (a, at_a)));
    assert!(net.passes((b, at_b), (both, in_blue)) && net.passes((both, in_blue), (b, at_b)));
    let node = net.node(both).node();
    for (from, at, expected) in [(a, at_a, in_red), (b, at_b, in_blue)] {
        let found = net.lookup(from, at, node);
        assert!(matches!(found, FromRelay::Found { address: Some(x), .. } if x == expected));
    }
    // It does not connect the networks to each other.
    assert!(!net.passes((both, in_red), (b, at_b)));
    assert!(!net.passes((both, in_blue), (a, at_a)));
    assert!(!net.passes((a, at_a), (b, at_b)));
}

#[test]
fn bad_permits_are_refused() {
    let (red, blue) = (network(), network());
    let mut net = Net::new(with_networks(&[&red]));
    let a = net.connect(udp(1));
    let node = net.node(a).node();
    let good = permit(&red, node);
    let other_node = permit(&red, key().node_id());
    let mut forged = permit(&blue, node);
    // Claims to be from `red`, with keys and signature of `blue`.
    forged[..34].copy_from_slice(&good[..34]);
    let mut damaged = good.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for bad in [&other_node, &permit(&blue, node), &forged, &damaged, &vec![0; 5000]] {
        assert_eq!(net.join(a, bad), Err(Refusal::NotAllowed));
    }
    let signed = |change: fn(&mut plymesh_proto::issuer::Permit)| {
        let mut m = unsigned(node, 1);
        change(&mut m);
        red.permit(&m).unwrap()
    };
    let expired = signed(|m| m.not_after = NOW - CLOCK_SKEW);
    assert_eq!(net.join(a, &expired), Err(Refusal::NotValidNow));
    let early = signed(|m| m.not_before = NOW + CLOCK_SKEW + 1);
    assert_eq!(net.join(a, &early), Err(Refusal::NotValidNow));
    assert_eq!(net.relay.registrations(), 0);
    assert!(net.join(a, &good).is_ok());
}

#[test]
fn registration_ends_when_the_permit_expires() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let mut m = unsigned(net.node(a).node(), 1);
    m.not_after = NOW + 5 - CLOCK_SKEW;
    let (at_a, at_b) = (net.join(a, &red.permit(&m).unwrap()).unwrap(), net.admitted(b, &red));
    net.wait(4 * SECOND);
    assert!(net.passes((a, at_a), (b, at_b)));
    net.wait(2 * SECOND);
    assert!(!net.passes((a, at_a), (b, at_b)));
    let notice = FromRelay::Removed { address: at_a, reason: Refusal::NotValidNow };
    assert!(net.node(a).messages.contains(&notice));
    // A new permit continues in the same session, at the same address.
    m = unsigned(m.node, 2);
    assert_eq!(net.join(a, &red.permit(&m).unwrap()), Ok(at_a));
    assert!(net.passes((a, at_a), (b, at_b)));
}

#[test]
fn renewing_before_expiry_keeps_the_registration() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let mut m = unsigned(net.node(a).node(), 1);
    m.not_after = NOW + 5 - CLOCK_SKEW;
    let (at_a, at_b) = (net.join(a, &red.permit(&m).unwrap()).unwrap(), net.admitted(b, &red));
    assert_eq!(net.join(a, &red.permit(&unsigned(m.node, 2)).unwrap()), Ok(at_a));
    net.wait(10 * SECOND);
    assert!(net.passes((a, at_a), (b, at_b)));
}

#[test]
fn revocation_takes_effect_at_once() {
    let (red, blue) = (network(), network());
    let mut net = Net::new(with_networks(&[&red, &blue]));
    let [a, b, c] = [1, 2, 3].map(|n| net.connect(udp(n)));
    let (at_a, at_b, at_c) = (net.admitted(a, &red), net.admitted(b, &red), net.admitted(c, &red));
    let (a_blue, b_blue) = (net.admitted(a, &blue), net.admitted(b, &blue));
    assert!(net.passes((a, at_a), (b, at_b)));

    let node = net.node(a).node();
    let signed = list(&red, 5, &[(node, 1)]);
    assert_eq!(net.revoke(b, &signed), Ok(()));
    let saved = net.relay.take_revocation_lists();
    assert_eq!((saved.len(), saved[0].issuer, &saved[0].signed), (1, red.id(), &signed));

    assert!(!net.passes((a, at_a), (b, at_b)) && !net.passes((b, at_b), (a, at_a)));
    assert!(net.passes((b, at_b), (c, at_c)), "others are not affected");
    assert!(net.passes((a, a_blue), (b, b_blue)), "nor are other networks");
    let notice = FromRelay::Removed { address: at_a, reason: Refusal::Revoked };
    assert_eq!(net.node(a).messages.iter().filter(|m| **m == notice).count(), 1);
    assert_eq!(net.join(a, &permit(&red, node)), Err(Refusal::Revoked));

    // An older list, or one with the same number, does not bring the node back.
    for sequence in [4, 5] {
        assert_eq!(net.revoke(b, &list(&red, sequence, &[])), Ok(()));
        assert_eq!(net.join(a, &permit(&red, node)), Err(Refusal::Revoked));
    }
    assert!(net.relay.take_revocation_lists().is_empty());
    // A newer permit does.
    assert_eq!(net.join(a, &red.permit(&unsigned(node, 2)).unwrap()), Ok(at_a));
    assert!(net.passes((a, at_a), (b, at_b)));
}

#[test]
fn repeating_the_request_after_a_revocation_does_not_look_successful() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    net.admitted(b, &red);
    let node = net.node(a).node();
    let parts = split(77, Document::Permit, &permit(&red, node)).unwrap();
    let send_parts = |net: &mut Net| {
        let now = net.now;
        parts.iter().for_each(|p| net.node(a).send(p, now));
        net.settle();
    };
    send_parts(&mut net);
    assert!(net.node(a).registered(77).is_some());
    net.revoke(b, &list(&red, 1, &[(node, 1)])).unwrap();
    send_parts(&mut net);
    assert_eq!(net.node(a).refused(77), Some(Refusal::Revoked));
}

#[test]
fn only_members_can_revoke() {
    let (red, blue) = (network(), network());
    let mut net = Net::new(with_networks(&[&red, &blue]));
    let [a, b, c] = [1, 2, 3].map(|n| net.connect(udp(n)));
    net.admitted(a, &red);
    net.admitted(b, &blue);
    let node = net.node(a).node();
    let signed = list(&red, 1, &[(node, 1)]);
    assert_eq!(net.revoke(b, &signed), Err(Refusal::NotAllowed));
    assert_eq!(net.revoke(c, &signed), Err(Refusal::NotAllowed), "not registered");
    // A list signed by another key, even with the ID of this network.
    let mut forged = list(&blue, 1, &[(node, 1)]);
    forged[..34].copy_from_slice(&signed[..34]);
    assert_eq!(net.revoke(a, &forged), Err(Refusal::NotAllowed));
    assert_eq!(net.relay.registrations(), 2);
    assert!(net.relay.take_revocation_lists().is_empty());
}

// Guests

#[test]
fn guests_only_reach_their_host() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let [host, b, c, d] = [1, 2, 3, 4].map(|n| net.connect(udp(n)));
    let (at_host, at_b) = (net.admitted_host(host, &red), net.admitted(b, &red));
    // Not before the host wants it.
    assert_eq!(net.visit(c, host), Err(Refusal::NotRegistered));
    assert_eq!(net.host(host, at_host, true), Ok(()));
    let (at_c, at_d) = (net.visit(c, host).unwrap(), net.visit(d, host).unwrap());
    for guest in [(c, at_c), (d, at_d)] {
        assert!(net.passes(guest, (host, at_host)) && net.passes((host, at_host), guest));
        assert!(!net.passes(guest, (b, at_b)) && !net.passes((b, at_b), guest));
    }
    assert!(!net.passes((c, at_c), (d, at_d)));
    // They cannot find out who else is there, and others do not find them.
    assert_eq!(net.found((c, at_c), host), Some(at_host));
    for (from, node) in [((c, at_c), b), ((c, at_c), d), ((b, at_b), c), ((host, at_host), c)] {
        assert_eq!(net.found(from, node), None);
    }
    // Nor can they have guests, revoke, or be guests of others.
    assert_eq!(net.host(c, at_c, true), Err(Refusal::NotAllowed));
    assert_eq!(net.revoke(c, &list(&red, 1, &[])), Err(Refusal::NotAllowed));
    assert_eq!(net.visit(c, b), Err(Refusal::NotRegistered));
    assert_eq!(net.visit(c, d), Err(Refusal::NotRegistered));
    assert_eq!(net.visit(host, host), Err(Refusal::NotAllowed));

    // With a permit, a node is in the group, too. It stays a guest as long as it wants.
    let member = (c, net.admitted(c, &red));
    assert_ne!(member.1, at_c);
    assert!(net.passes(member, (b, at_b)) && net.passes((b, at_b), member));
    assert!(net.passes((c, at_c), (host, at_host)) && !net.passes((c, at_c), (b, at_b)));
    let now = net.now;
    net.node(c).send(&ToRelay::Leave { address: at_c }, now);
    assert!(!net.passes((c, at_c), (host, at_host)));
    assert!(net.passes(member, (host, at_host)));
}

#[test]
fn guests_leave_with_their_host() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let [host, b, guest] = [1, 2, 3].map(|n| net.connect(udp(n)));
    let (at_host, _) = (net.admitted_host(host, &red), net.admitted(b, &red));
    let mut removed = 0;
    for way in 0..4 {
        assert_eq!(net.host(host, at_host, true), Ok(()));
        // Repeating it changes nothing.
        let at_guest = net.visit(guest, host).unwrap();
        assert_eq!(net.host(host, at_host, true), Ok(()));
        assert!(net.passes((guest, at_guest), (host, at_host)));
        let node = net.node(host).node();
        match way {
            0 => assert_eq!(net.host(host, at_host, false), Ok(())),
            // The host may not have guests any more.
            1 => assert_eq!(net.join(host, &red.permit(&unsigned(node, 2)).unwrap()), Ok(at_host)),
            2 => {
                let now = net.now;
                net.node(host).send(&ToRelay::Leave { address: at_host }, now);
                net.settle();
            }
            _ => assert_eq!(net.revoke(b, &list(&red, 1, &[(node, 2)])), Ok(())),
        }
        assert!(!net.passes((guest, at_guest), (host, at_host)));
        let notice = FromRelay::Removed { address: at_guest, reason: Refusal::NotRegistered };
        removed += 1;
        let count = net.node(guest).messages.iter().filter(|m| **m == notice).count();
        assert_eq!(count, removed, "{way}");
        assert_eq!(net.visit(guest, host), Err(Refusal::NotRegistered));
        if way < 3 {
            assert_eq!(net.admitted_host(host, &red), at_host);
        }
    }
    assert_eq!(net.relay.registrations(), 1);
}

#[test]
fn renewing_a_permit_keeps_the_guests() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let [host, guest] = [1, 2].map(|n| net.connect(udp(n)));
    let at_host = net.admitted_host(host, &red);
    net.host(host, at_host, true).unwrap();
    let at_guest = net.visit(guest, host).unwrap();
    let mut p = unsigned(net.node(host).node(), 2);
    p.may_host = true;
    assert_eq!(net.join(host, &red.permit(&p).unwrap()), Ok(at_host));
    assert!(net.passes((guest, at_guest), (host, at_host)));
}

#[test]
fn not_everyone_may_have_guests() {
    let red = network();
    for guests in [true, false] {
        let mut net = Net::new(Settings { guests, ..with_networks(&[&red]) });
        let [a, b, c, guest] = [1, 2, 3, 4].map(|n| net.connect(udp(n)));
        let at_a = net.token(a);
        let expected = if guests { Ok(()) } else { Err(Refusal::NotAllowed) };
        assert_eq!(net.host(a, at_a, true), expected);
        assert_eq!(net.visit(guest, a).is_ok(), guests);
        // For others, their permit tells.
        let (at_b, at_c) = (net.admitted(b, &red), net.admitted_host(c, &red));
        assert_eq!(net.host(b, at_b, true), Err(Refusal::NotAllowed));
        assert_eq!(net.host(c, at_c, true), Ok(()));
        assert_eq!(net.host(b, at_c, true), Err(Refusal::NotRegistered), "not its own");
    }
}

/// Strangers can become guests, but do not get in the way of others for long.
#[test]
fn guests_are_limited() {
    let mut net = Net::new(Settings { sessions: 1000, ..settings() });
    let host = net.connect(udp(200));
    let at_host = net.token(host);
    net.host(host, at_host, true).unwrap();
    let guests: Vec<_> = (0..MAX_GUESTS as u8).map(|n| net.connect(udp(n + 1))).collect();
    let at: Vec<_> = guests.iter().map(|g| net.visit(*g, host).unwrap()).collect();
    let late = net.connect(udp(201));
    assert_eq!(net.visit(late, host), Err(Refusal::Busy));
    for _ in 0..3 {
        net.wait(11 * SECOND);
        // All but the second one are in use.
        for i in (0..guests.len()).filter(|i| *i != 1) {
            match i % 2 {
                0 => assert!(net.passes((guests[i], at[i]), (host, at_host))),
                _ => assert!(net.passes((host, at_host), (guests[i], at[i]))),
            }
        }
    }
    let late = net.connect(udp(202));
    let at_late = net.visit(late, host).unwrap();
    assert!(net.passes((late, at_late), (host, at_host)));
    assert!(!net.passes((guests[1], at[1]), (host, at_host)));
    assert!(net.passes((guests[0], at[0]), (host, at_host)));
    assert_eq!(net.visit(guests[1], host), Err(Refusal::Busy));
}

/// Guests use what the host may send, however many there are.
#[test]
fn guests_count_for_their_host() {
    let mut net = Net::new(Settings { node_rate: 1_000_000, ..settings() });
    let [host, a, b, other] = [1, 2, 3, 4].map(|n| net.connect(udp(n)));
    let (at_host, at_other) = (net.token(host), net.token(other));
    net.host(host, at_host, true).unwrap();
    let (at_a, at_b) = (net.visit(a, host).unwrap(), net.visit(b, host).unwrap());
    while net.passes((a, at_a), (host, at_host)) {}
    assert!(!net.passes((b, at_b), (host, at_host)));
    assert!(!net.passes((host, at_host), (other, at_other)));
    assert!(net.passes((other, at_other), (host, at_host)));
}

#[test]
fn restored_lists_are_in_effect_and_never_go_back() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let a = net.connect(udp(1));
    let node = net.node(a).node();
    net.relay.restore(&list(&red, 5, &[(node, 1)])).unwrap();
    net.relay.restore(&list(&red, 4, &[])).unwrap();
    // The configuration may no longer contain a network.
    net.relay.restore(&list(&network(), 1, &[])).unwrap();
    assert!(net.relay.restore(b"damaged").is_err());
    assert_eq!(net.join(a, &permit(&red, node)), Err(Refusal::Revoked));
    let now = net.now;
    let new = red.permit(&unsigned(node, 2)).unwrap();
    let request = net.node(a).upload(Document::Permit, &new, now);
    net.settle();
    let answer = net.node(a).answer(request).unwrap();
    assert!(matches!(answer, FromRelay::Registered { revocations: 5, .. }), "{answer:?}");
}

// Addresses

#[test]
fn addresses_are_stable_and_cannot_be_used_by_others() {
    let mut net = Net::new(settings());
    let owner = key();
    let [a, b, c] =
        [net.connect_as(owner.clone(), udp(1)), net.connect(udp(2)), net.connect(udp(3))];
    let (at_a, at_b, at_c) = (net.token(a), net.token(b), net.token(c));
    // Neither from the network address of another node nor from an unknown one.
    assert!(!net.passes((c, at_a), (b, at_b)));
    let packet = Relayed { destination: at_b, source: at_a, packet: b"x" }.encode().unwrap();
    net.deliver(udp(66), &packet);
    net.settle();
    assert!(net.node(b).relayed.is_empty());
    assert!(net.passes((c, at_c), (b, at_b)));

    // After reconnecting from elsewhere the address stays, and the old session ends.
    let again = net.connect_as(owner, udp(4));
    assert!(net.passes((a, at_a), (b, at_b)), "connecting alone changes nothing");
    assert_eq!(net.token(again), at_a);
    assert_eq!(net.node(a).closed, Some(close::REPLACED));
    assert!(!net.passes((a, at_a), (b, at_b)));
    assert!(net.passes((again, at_a), (b, at_b)));
    assert_eq!(net.relay.registrations(), 3);
}

#[test]
fn moving_to_another_network_address_keeps_the_session() {
    let mut net = Net::new(settings());
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let (at_a, at_b) = (net.token(a), net.token(b));
    net.nodes[a].0 = udp(9);
    assert!(!net.passes((a, at_a), (b, at_b)), "not verified yet");
    let now = net.now;
    net.node(a).send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
    net.settle();
    assert!(net.passes((a, at_a), (b, at_b)) && net.passes((b, at_b), (a, at_a)));
    // Whoever gets the old address next cannot use the session.
    assert!(!net.relay.has_session(&udp(1)));
    net.nodes[a].0 = udp(1);
    assert!(!net.passes((a, at_a), (b, at_b)));
}

#[test]
fn a_new_address_needs_the_right_answer_from_there() {
    let mut net = Net::new(settings());
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let (at_a, at_b) = (net.token(a), net.token(b));
    let now = net.now;
    // The relay asks at a false address.
    let ping = net.node(a).seal(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
    net.deliver(udp(66), &ping);
    let (to, asked) =
        std::iter::from_fn(|| net.relay.poll(now, NOW)).find(|(to, _)| *to == udp(66)).unwrap();
    assert_eq!(to, udp(66));
    let guess = net.node(a).seal(&ToRelay::Pong { nonce: 1 }, now);
    net.deliver(udp(66), &guess);
    // The question reaches the node, and its answer gets a third address.
    net.node(a).receive(&asked, now);
    for answer in net.node(a).poll(now) {
        net.deliver(udp(67), &answer);
    }
    net.settle();
    assert!(!net.relay.has_session(&udp(66)) && !net.relay.has_session(&udp(67)));
    assert!(net.passes((b, at_b), (a, at_a)));
}

/// So nodes can find out whether their NAT has several public addresses.
#[test]
fn packets_from_several_ports_show_where_they_come_from() {
    let mut net = Net::new(settings());
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let (at_a, at_b) = (net.token(a), net.token(b));
    let now = net.now;
    for n in 70..78 {
        let ping = net.node(a).seal(&ToRelay::Ping { nonce: 1 << 63 | 1, padding: 0 }, now);
        net.relay.receive(udp(n), &ping, now, NOW);
        let sent: Vec<_> = std::iter::from_fn(|| net.relay.poll(now, NOW)).collect();
        let answer = sent.iter().find(|(to, _)| *to == udp(1)).unwrap();
        net.node(a).receive(&answer.1, now);
        let Some(FromRelay::Pong { nonce, observed }) = net.node(a).messages.pop() else {
            panic!()
        };
        assert_eq!((nonce, Some(observed.addr)), (1 << 63 | 1, udp(n).addr()));
    }
    // The session stays where it is.
    assert!(net.passes((a, at_a), (b, at_b)) && net.passes((b, at_b), (a, at_a)));
}

/// So the node learns whether large packets get through before it leaves TCP.
#[test]
fn questions_to_new_addresses_are_as_large_as_what_came_from_there() {
    let mut net = Net::new(settings());
    let [a, b] = [net.connect(tcp(1, 1)), net.connect(udp(2))];
    let (at_a, at_b) = (net.token(a), net.token(b));
    for (i, size) in [0, 100, 500, MAX_PACKET].into_iter().enumerate() {
        net.now += Duration::from_secs(1);
        let now = net.now;
        let ping = ToRelay::Ping { nonce: 7, padding: padding_for(size) };
        let ping = net.node(a).seal(&ping, now);
        assert!(ping.len() == size || size == 0);
        net.deliver(udp(70 + i as u8), &ping);
        let sent: Vec<_> = std::iter::from_fn(|| net.relay.poll(now, NOW)).collect();
        // The answer to the ping itself goes to the known address.
        assert_eq!(sent.iter().filter(|(to, _)| *to == tcp(1, 1)).count(), 1);
        let (_, asked) = sent.iter().find(|(to, _)| *to == udp(70 + i as u8)).unwrap();
        assert_eq!(asked.len(), ping.len());
    }
    // Without an answer from there, TCP stays in use.
    assert!(net.passes((a, at_a), (b, at_b)) && net.passes((b, at_b), (a, at_a)));
    // With one, the session moves, and the end of the connection does not matter.
    net.now += Duration::from_secs(1);
    net.nodes[a].0 = udp(1);
    let now = net.now;
    net.node(a).send(&ToRelay::Ping { nonce: 7, padding: padding_for(MAX_PACKET) }, now);
    net.settle();
    assert!(!net.relay.has_session(&tcp(1, 1)));
    // What was sent before still arrives, until the connection ends.
    let late = Relayed { destination: at_b, source: at_a, packet: b"late" }.encode().unwrap();
    for arrives in [true, false] {
        net.relay.receive(tcp(1, 1), &late, now, NOW);
        assert_eq!(net.relay.poll(now, NOW), arrives.then(|| (udp(2), late.clone())));
        net.relay.on_disconnect(&tcp(1, 1), now);
        assert!(net.passes((a, at_a), (b, at_b)) && net.passes((b, at_b), (a, at_a)));
    }
}

/// Also if it changes its mind, and whatever ends first.
#[test]
fn sessions_can_move_between_connections() {
    let mut net = Net::new(settings());
    let [a, b] = [net.connect(tcp(1, 1)), net.connect(udp(2))];
    let (at_a, at_b) = (net.token(a), net.token(b));
    for to in [udp(1), tcp(1, 1), udp(1), tcp(1, 2), udp(3), udp(4)] {
        net.now += SECOND;
        net.nodes[a].0 = to;
        let now = net.now;
        net.node(a).send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
        net.settle();
        assert!(net.relay.has_session(&to), "{to}");
        assert!(net.passes((a, at_a), (b, at_b)) && net.passes((b, at_b), (a, at_a)));
    }
    let now = net.now;
    net.relay.on_disconnect(&tcp(1, 1), now);
    assert_eq!(net.relay.sessions(), 2);
    net.node(a).session.as_mut().unwrap().0.close(0);
    net.settle();
    assert_eq!((net.relay.sessions(), net.relay.registrations()), (1, 1));
    let late = Relayed { destination: at_b, source: at_a, packet: b"late" }.encode().unwrap();
    net.relay.receive(tcp(1, 2), &late, now, NOW);
    assert_eq!(net.relay.poll(now, NOW), None);

    // The end of the connection in use ends the session, even if it was left before.
    let c = net.connect(tcp(5, 5));
    net.token(c);
    for to in [udp(5), tcp(5, 5)] {
        net.now += SECOND;
        net.nodes[c].0 = to;
        let now = net.now;
        net.node(c).send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
        net.settle();
    }
    assert_eq!(net.relay.sessions(), 2);
    let now = net.now;
    net.relay.on_disconnect(&tcp(5, 5), now);
    assert_eq!(net.relay.sessions(), 1);
}

#[test]
fn a_new_session_from_the_same_address_replaces_the_old_one() {
    let mut net = Net::new(settings());
    let a = net.connect(udp(1));
    net.token(a);
    net.connect(udp(1));
    assert_eq!((net.relay.sessions(), net.relay.registrations()), (1, 0));
}

/// Someone who sees a packet can send it from a false address before the original
/// arrives. The session must not move there.
#[test]
fn a_false_source_address_does_not_take_over_a_session() {
    let mut net = Net::new(settings());
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    let (at_a, at_b) = (net.token(a), net.token(b));
    net.sent.clear();
    let now = net.now;
    let mut spoofed = 0;
    for nonce in 0..50 {
        let packet = net.node(a).seal(&ToRelay::Ping { nonce, padding: 0 }, now);
        spoofed += packet.len();
        net.deliver(udp(66), &packet);
        net.settle();
    }
    let received: usize = net.sent.iter().filter(|(to, _)| *to == udp(66)).map(|s| s.1.len()).sum();
    assert!(received > 0 && received < spoofed / 10, "{received} for {spoofed}");
    assert!(net.passes((b, at_b), (a, at_a)) && net.passes((a, at_a), (b, at_b)));
}

#[test]
fn strangers_do_not_get_more_than_they_send() {
    let mut net = Net::new(settings());
    let a = net.connect(udp(1));
    let at_a = net.token(a);
    // The first packet of a handshake, for a session that does not exist, for a node.
    let first = Client::new(key(), net.relay_key.node_id(), net.now).poll(net.now).concat();
    let mut data =
        net.node(a).seal(&ToRelay::Ping { nonce: 1, padding: 0 }, Duration::from_secs(1000));
    data[1] ^= 1;
    let relayed = Relayed { destination: at_a, source: at_a, packet: &[1; 1200] }.encode().unwrap();
    for packet in [first, data, relayed, vec![], vec![0; 1217]] {
        net.sent.clear();
        net.deliver(udp(66), &packet);
        net.wait(20 * SECOND);
        let sent: usize = net.sent.iter().filter(|(to, _)| *to == udp(66)).map(|s| s.1.len()).sum();
        assert!(sent <= 3 * packet.len(), "{sent} bytes for {}", packet.len());
        let now = net.now;
        net.node(a).send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
    }
}

// Limits

#[test]
fn silent_nodes_are_forgotten() {
    let mut net = Net::new(settings());
    let [a, b, c] = [1, 2, 3].map(|n| net.connect(udp(n)));
    net.token(a);
    net.token(b);
    for _ in 0..5 {
        net.wait(20 * SECOND);
        let now = net.now;
        net.node(a).send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
        net.settle();
    }
    assert!(REGISTER_TIMEOUT < IDLE_TIMEOUT);
    assert_eq!(net.node(a).closed, None);
    assert_eq!(net.node(b).closed, Some(close::IDLE));
    assert_eq!(net.node(c).closed, Some(close::IDLE), "never registered");
    assert_eq!((net.relay.sessions(), net.relay.registrations()), (1, 1));
    assert!(net.relay.has_session(&udp(1)) && !net.relay.has_session(&udp(2)));
}

#[test]
fn a_revoked_node_must_register_again_soon() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let [a, b] = [1, 2].map(|n| net.connect(udp(n)));
    net.admitted(a, &red);
    net.admitted(b, &red);
    net.wait(REGISTER_TIMEOUT * 2);
    let node = net.node(a).node();
    net.revoke(b, &list(&red, 1, &[(node, 1)])).unwrap();
    net.wait(REGISTER_TIMEOUT - SECOND);
    assert_eq!(net.node(a).closed, None);
    net.wait(2 * SECOND);
    assert_eq!((net.node(a).closed, net.node(b).closed), (Some(close::IDLE), None));
}

/// Large uploads take memory before their signature can be checked.
#[test]
fn strangers_may_only_upload_small_documents() {
    let red = network();
    let mut net = Net::new(with_networks(&[&red]));
    let a = net.connect(udp(1));
    let now = net.now;
    for (request, document, size) in
        [(1, Document::Permit, 9 * 1152), (2, Document::RevocationList, 2 * 1152)]
    {
        let parts = split(request, document, &vec![0; size]).unwrap();
        net.node(a).send(&parts[0], now);
        net.settle();
        assert_eq!(net.node(a).refused(request), Some(Refusal::NotAllowed));
    }
}

#[test]
fn messages_and_resets_are_limited() {
    let mut net = Net::new(settings());
    let a = net.connect(udp(1));
    let now = net.now;
    (0..1000).for_each(|nonce| net.node(a).send(&ToRelay::Ping { nonce, padding: 0 }, now));
    net.settle();
    assert_eq!(net.node(a).messages.len(), 200);

    let mut unknown = net.node(a).seal(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
    unknown[1] ^= 1;
    net.sent.clear();
    (0..3000).for_each(|_| net.deliver(udp(66), &unknown));
    net.settle();
    assert_eq!(net.sent.len(), 1000);
}

#[test]
fn registering_must_happen_soon() {
    let mut net = Net::new(settings());
    let a = net.connect(udp(1));
    net.wait(REGISTER_TIMEOUT - SECOND);
    assert_eq!(net.node(a).closed, None);
    net.wait(2 * SECOND);
    assert_eq!(net.node(a).closed, Some(close::IDLE));
}

#[test]
fn strangers_cannot_occupy_all_sessions() {
    let mut net = Net::new(settings());
    let a = net.connect(udp(1));
    let at_a = net.token(a);
    // As fast as the relay allows, from different addresses.
    for n in 0..600_u16 {
        net.now += Duration::from_millis(2);
        let [high, low] = n.to_be_bytes();
        net.connect(Remote::Udp(SocketAddr::from(([10, 9, high, low], 1000))));
        net.nodes.pop();
    }
    assert!(net.relay.sessions() <= 513);
    let b = net.connect(udp(2));
    let at_b = net.token(b);
    assert!(net.passes((a, at_a), (b, at_b)));
}

/// Handshakes take processor time that is needed for forwarding.
#[test]
fn one_address_cannot_connect_too_often() {
    let mut net = Net::new(settings());
    let relay = net.relay_key.node_id();
    let attempts = 200;
    for port in 0..attempts {
        let from = Remote::Udp(SocketAddr::from(([10, 9, 0, 1], 1000 + port)));
        net.nodes.push((from, Client::new(key(), relay, net.now)));
        net.settle();
    }
    let connected = net.nodes.iter().filter(|(_, c)| c.session.is_some()).count();
    assert!((60..=80).contains(&connected), "{connected} of {attempts}");
    net.nodes.clear();
    let a = net.connect(udp(2));
    net.token(a);
}

#[test]
fn the_number_of_nodes_is_limited() {
    let (red, blue) = (network(), network());
    let mut s = with_networks(&[&red, &blue]);
    s.issuers.insert(red.id(), GroupLimits { nodes: 2, ..UNLIMITED });
    s.sessions = 4;
    let mut net = Net::new(s);
    let n: Vec<_> = (1..=6).map(|n| net.connect(udp(n))).collect();
    let certs: Vec<_> = n.iter().map(|i| permit(&red, net.nodes[*i].1.node())).collect();
    net.join(n[0], &certs[0]).unwrap();
    net.join(n[1], &certs[1]).unwrap();
    assert_eq!(net.join(n[2], &certs[2]), Err(Refusal::Busy));
    assert!(net.join(n[1], &certs[1]).is_ok(), "already registered");
    // Another network has its own limit, but the relay has one, too.
    net.admitted(n[2], &blue);
    net.admitted(n[3], &blue);
    let cert = permit(&blue, net.node(n[4]).node());
    assert_eq!(net.join(n[4], &cert), Err(Refusal::Busy));
    net.admitted(n[0], &blue);
    // Whoever leaves makes room.
    net.relay.on_disconnect(&udp(2), net.now);
    net.join(n[2], &certs[2]).unwrap();
    // Reconnecting works at the limit.
    let again = net.nodes[n[0]].1.key.clone();
    let again = net.connect_as(again, udp(77));
    assert!(net.join(again, &certs[0]).is_ok());
}

/// Bytes that arrive in one second when sending ten times as much as `rate` allows.
fn throughput(net: &mut Net, from: (usize, RelayAddress), to: (usize, RelayAddress)) -> usize {
    let mut bytes = 0;
    for _ in 0..100 {
        net.now += Duration::from_millis(10);
        for _ in 0..100 {
            net.node(from.0).relay(from.1, to.1, &[0; 1000]);
        }
        net.settle();
        bytes += net.node(to.0).relayed.drain(..).map(|r| r.1.len()).sum::<usize>();
    }
    bytes
}

#[test]
fn a_network_at_its_limit_does_not_affect_others() {
    let (red, blue) = (network(), network());
    let mut s = with_networks(&[&red, &blue]);
    s.issuers.insert(red.id(), GroupLimits { rate: 1_000_000, ..UNLIMITED });
    let mut net = Net::new(s);
    let [a, b, c, d] = [1, 2, 3, 4].map(|n| net.connect(udp(n)));
    let (at_a, at_b) = (net.admitted(a, &red), net.admitted(b, &red));
    let (at_c, at_d) = (net.admitted(c, &blue), net.admitted(d, &blue));
    let limited = throughput(&mut net, (a, at_a), (b, at_b));
    assert!((900_000..1_300_000).contains(&limited), "{limited}");
    assert!(!net.passes((b, at_b), (a, at_a)), "shared by the network");
    assert_eq!(throughput(&mut net, (c, at_c), (d, at_d)), 10_000_000);
}

/// Every packet is counted once, for the group and the limit that it belongs to.
#[test]
fn usage_is_counted() {
    let red = network();
    for (reached, [node, group, relay]) in
        [[1_000_000, 0, 0], [0, 1_000_000, 0], [0, 0, 1_000_000]].into_iter().enumerate()
    {
        let mut s = with_networks(&[&red]);
        s.issuers.insert(red.id(), GroupLimits { rate: group, ..UNLIMITED });
        let mut net = Net::new(Settings { node_rate: node, total_rate: relay, ..s });
        let [a, b, c] = [1, 2, 3].map(|n| net.connect(udp(n)));
        let (at_a, at_b, at_c) = (net.admitted(a, &red), net.admitted(b, &red), net.token(c));
        let arrived = throughput(&mut net, (a, at_a), (b, at_b)) as u64;
        assert_eq!(net.relay.misdirected(), 0);
        assert!(!net.passes((c, at_c), (b, at_b)));
        assert_eq!(net.relay.misdirected(), 1);
        for (group, _, nodes, usage) in net.relay.usage() {
            if group == Group::Access {
                assert_eq!((nodes, usage), (1, Usage::default()));
                continue;
            }
            assert_eq!((group, nodes), (Group::Issuer(red.id()), 2));
            let overhead = Relayed::OVERHEAD as u64;
            assert_eq!(usage.forwarded.bytes, arrived + usage.forwarded.packets * overhead);
            for (i, dropped) in usage.over_limit.iter().enumerate() {
                assert_eq!(dropped.packets > 0, i == reached, "{usage:?}");
            }
            let dropped = usage.over_limit[reached];
            assert_eq!(usage.forwarded.packets + dropped.packets, 10_000);
            assert_eq!(usage.forwarded.bytes + dropped.bytes, 10_000 * (1000 + overhead));
        }
    }
}

#[test]
fn a_node_at_its_limit_does_not_affect_others() {
    let mut net = Net::new(Settings { node_rate: 1_000_000, ..settings() });
    let [a, b, c] = [1, 2, 3].map(|n| net.connect(udp(n)));
    let [at_a, at_b, at_c] = [a, b, c].map(|n| net.token(n));
    let limited = throughput(&mut net, (a, at_a), (c, at_c));
    assert!((900_000..1_300_000).contains(&limited), "{limited}");
    assert!(net.passes((b, at_b), (c, at_c)));
}

/// A node and one of its addresses.
type End = (usize, RelayAddress);

/// What arrives in ten seconds, compared to `rate`.
fn assert_rate(net: &mut Net, all: &[(End, End)], rate: f64) {
    let mut bytes = 0;
    let now = net.now;
    net.nodes.iter_mut().for_each(|(_, n)| n.send(&ToRelay::Ping { nonce: 0, padding: 0 }, now));
    for _ in 0..1000 {
        net.now += Duration::from_millis(10);
        for (from, to) in all {
            for _ in 0..(rate / 100.0 / 1000.0) as usize + 1 {
                net.node(from.0).relay(from.1, to.1, &[0; 1000]);
            }
        }
        net.settle();
        for (_, n) in &mut net.nodes {
            bytes += n.relayed.drain(..).map(|r| r.1.len() + Relayed::OVERHEAD).sum::<usize>();
        }
    }
    let share = bytes as f64 / 10.0 / rate;
    assert!((0.95..1.05).contains(&share), "{share} of {rate}");
}

/// The most specific limit of a node counts, and those for all together do as well.
#[test]
fn limits_apply_alone_and_together() {
    const MB: u64 = 1_000_000;
    let red = network();
    let (fast, slow_token) = (key(), b"a token for guests");
    let mut s = with_networks(&[&red]);
    s.issuers.insert(red.id(), GroupLimits { node_rate: Some(3 * MB), ..UNLIMITED });
    s.nodes.insert(fast.node_id(), Some(8 * MB));
    s.tokens.insert(hash_token(slow_token), Some(MB));
    s.node_rate = 5 * MB;
    let run = |s: &Settings, expected: [f64; 5], in_both_groups: f64| {
        let mut net = Net::new(s.clone());
        let peers = [net.connect(udp(1)), net.connect(udp(2))];
        let to = [(peers[0], net.token(peers[0])), (peers[1], net.admitted(peers[1], &red))];
        let usual = net.connect(udp(3));
        let guest = net.connect(udp(4));
        let member = net.connect(udp(5));
        let special = net.connect_as(fast.clone(), udp(6));
        let at_guest = net.register(guest, Access::Token(slow_token.to_vec())).unwrap();
        let all = [
            ((usual, net.token(usual)), to[0]),
            ((guest, at_guest), to[0]),
            ((member, net.admitted(member, &red)), to[1]),
            ((special, net.token(special)), to[0]),
            // The same limit in both groups.
            ((special, net.admitted(special, &red)), to[1]),
        ];
        for (pair, rate) in all.iter().zip(expected) {
            net.wait(SECOND);
            assert_rate(&mut net, &[*pair], rate * 1e6);
        }
        net.wait(SECOND);
        assert_rate(&mut net, &all[3..], in_both_groups * 1e6);
        (net, all)
    };
    run(&s, [5.0, 1.0, 3.0, 8.0, 8.0], 8.0);
    // The group and the relay are slower than some of the nodes.
    s.issuers.insert(red.id(), GroupLimits { rate: 2 * MB, node_rate: Some(3 * MB), ..UNLIMITED });
    s.access.rate = 6 * MB;
    let (mut net, all) = run(&s, [5.0, 1.0, 2.0, 6.0, 2.0], 8.0);
    net.wait(SECOND);
    assert_rate(&mut net, &all[..2], 6e6);
    s.total_rate = 4 * MB;
    let (mut net, all) = run(&s, [4.0, 1.0, 2.0, 4.0, 2.0], 4.0);
    net.wait(SECOND);
    assert_rate(&mut net, &all, 4e6);
}

#[test]
fn connecting_again_does_not_help_against_a_limit() {
    let red = network();
    let s = Settings { node_rate: 1_000_000, ..with_networks(&[&red]) };
    let mut net = Net::new(s);
    let to = net.connect(udp(1));
    let (at_to, in_red) = (net.token(to), net.admitted(to, &red));
    let k = key();
    let mut arrived = 0;
    let start = net.now;
    for n in 0..60 {
        // Another session at the same time, for another group.
        for access in [true, false] {
            net.now += Duration::from_millis(50);
            let i = net.connect_as(k.clone(), udp(2 + 2 * n + u8::from(access)));
            let (from, to_addr) = match access {
                true => (net.token(i), at_to),
                false => (net.admitted(i, &red), in_red),
            };
            for _ in 0..100 {
                net.node(i).relay(from, to_addr, &[0; 1000]);
            }
            net.settle();
            arrived += net.node(to).relayed.drain(..).count();
        }
    }
    // One megabyte per second, and a quarter of a second's worth at the start.
    let allowed = (net.now - start).as_millis() as usize + 250;
    assert!((allowed * 9 / 10..=allowed).contains(&arrived), "{arrived} of {allowed}");
}

/// Only those that understand it get the message.
#[test]
fn nodes_learn_their_limit() {
    let red = network();
    let mut s = with_networks(&[&red]);
    s.node_rate = 7;
    s.issuers.insert(red.id(), GroupLimits { node_rate: Some(0), ..UNLIMITED });
    let mut net = Net::new(s);
    let limit = |net: &mut Net, i: usize| match net.node(i).messages.last() {
        Some(FromRelay::Registered { limit, .. }) => *limit,
        other => panic!("{other:?}"),
    };
    let old = net.connect(udp(1));
    net.token(old);
    assert_eq!(limit(&mut net, old), None);
    let (k, relay) = (key(), net.relay_key.node_id());
    net.nodes.push((udp(2), Client::with_features(k, relay, &[99, feature::LIMITS], net.now)));
    net.settle();
    net.token(1);
    assert_eq!(limit(&mut net, 1), Some(Limit { rate: 7, is_shared: true }));
    net.admitted(1, &red);
    assert_eq!(limit(&mut net, 1), Some(Limit { rate: 0, is_shared: false }));
}

/// Packets above the limit of a node do not count towards that of its network.
#[test]
fn a_node_at_its_limit_leaves_room_for_its_network() {
    let access = GroupLimits { rate: 2_000_000, ..UNLIMITED };
    let mut net = Net::new(Settings { node_rate: 1_000_000, access, ..settings() });
    let [a, b, c] = [1, 2, 3].map(|n| net.connect(udp(n)));
    let [at_a, at_b, at_c] = [a, b, c].map(|n| net.token(n));
    throughput(&mut net, (a, at_a), (c, at_c));
    assert!(net.passes((b, at_b), (c, at_c)));
}

#[test]
fn a_node_cannot_register_in_too_many_networks() {
    let keys: Vec<_> = (0..17).map(|_| network()).collect();
    let mut net = Net::new(with_networks(&keys.iter().collect::<Vec<_>>()));
    let a = net.connect(udp(1));
    for k in &keys[..16] {
        net.admitted(a, k);
        net.wait(SECOND);
    }
    let cert = permit(&keys[16], net.node(a).node());
    assert_eq!(net.join(a, &cert), Err(Refusal::Busy));
}

#[test]
fn shutting_down_tells_all_nodes() {
    let mut net = Net::new(settings());
    let [a, b] = [udp(1), tcp(2, 1)].map(|r| net.connect(r));
    net.token(a);
    net.relay.shut_down(net.now);
    net.settle();
    for n in [a, b] {
        assert_eq!(net.node(n).closed, Some(close::SHUTTING_DOWN));
    }
    assert_eq!((net.relay.sessions(), net.relay.registrations()), (0, 0));
}

#[test]
fn a_closed_connection_ends_its_registration() {
    let mut net = Net::new(settings());
    let [a, b] = [udp(1), tcp(2, 1)].map(|r| net.connect(r));
    let (at_a, at_b) = (net.token(a), net.token(b));
    net.relay.on_disconnect(&tcp(2, 1), net.now);
    let node = net.node(b).node();
    assert!(matches!(net.lookup(a, at_a, node), FromRelay::Found { address: None, .. }));
    assert!(!net.passes((a, at_a), (b, at_b)));
}

#[test]
fn a_restarted_relay_is_noticed() {
    let mut net = Net::new(settings());
    let a = net.connect(udp(1));
    let before = net.token(a);
    net.relay = Core::new(net.relay_key.clone(), settings(), Limits::default(), net.now).unwrap();
    let now = net.now;
    net.node(a).send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
    net.settle();
    assert!(net.node(a).session.is_none(), "one round trip is enough");
    let key = net.nodes[a].1.key.clone();
    let again = net.connect_as(key, udp(1));
    assert_eq!(net.token(again), before, "the address stays the same");
}

// Nodes to each other

/// The purpose of it all: two nodes set up a session of their own through the relay.
#[test]
fn nodes_connect_end_to_end_through_the_relay() {
    let mut net = Net::new(settings());
    let [a, b] = [udp(1), tcp(2, 1)].map(|r| net.connect(r));
    let (at_a, at_b) = (net.token(a), net.token(b));
    let config = |key: Arc<SecretKey>| Config::new(key, Purpose::EndToEnd, b"test/1").unwrap();
    let (key_a, key_b) = (net.nodes[a].1.key.clone(), net.nodes[b].1.key.clone());
    let accept = Arc::new(|_, _: &NodeId, _: &[u8]| Decision::Accept(Standing::Idle));
    let mut listener = Listener::new(config(key_b.clone()), Limits::default(), accept).unwrap();
    let mut attempt = Attempt::connect(config(key_a.clone()), key_b.node_id(), net.now).unwrap();
    // To the listener, the other node's address on the relay is what counts.
    let via = Remote::Stream { addr: udp(0).addr().unwrap(), connection: at_a.0 };
    let (mut ours, mut theirs) = (None, None);
    for _ in 0..10 {
        while let Some(p) = attempt.poll(net.now) {
            net.node(a).relay(at_a, at_b, &p);
        }
        while let Some((_, p)) = listener.poll(net.now) {
            net.node(b).relay(at_b, at_a, &p);
        }
        net.settle();
        let now = net.now;
        for (_, p) in std::mem::take(&mut net.node(b).relayed) {
            theirs = listener.receive(via, &p, now).map(|a| a.established).or(theirs);
        }
        for (_, p) in std::mem::take(&mut net.node(a).relayed) {
            ours = attempt.receive(&p, now).unwrap().or(ours);
        }
        net.now += Duration::from_millis(50);
    }
    let (mut ours, mut theirs) = (ours.unwrap(), theirs.unwrap());
    assert_eq!((ours.peer, theirs.peer), (key_b.node_id(), key_a.node_id()));
    let path = ours.session.open_path().unwrap();
    let secret = ours.session.seal(path, b"secret", net.now).unwrap();
    net.node(a).relay(at_a, at_b, &secret);
    net.settle();
    let received = net.node(b).relayed.pop().unwrap().1;
    let event = theirs.session.open(&received, net.now).unwrap().event;
    assert_eq!(event, Event::Data(b"secret".to_vec()));
}

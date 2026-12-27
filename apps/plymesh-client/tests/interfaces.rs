//! Networks with virtual interfaces that the system does not know, so that no privileges are
//! needed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use plymesh::Endpoint;
use plymesh_client::forward;
use plymesh_client::interface::{Interfaces, MemoryInterface};
use plymesh_client::state::State;
use plymesh_client_commands::Command;
use plymesh_netstack::{
    Datagram, Echo, MTU, Packer, Packet, Parts, Progress, Segment, Tcp, refusal, split,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

mod common;

use common::*;

const UDP: u8 = 17;

/// A computer with the other ends of its interfaces.
struct Machine {
    computer: Computer,
    interfaces: mpsc::UnboundedReceiver<MemoryInterface>,
}

impl Machine {
    async fn new() -> Self {
        Self::with("").await
    }

    async fn with(config: &str) -> Self {
        let (sender, interfaces) = mpsc::unbounded_channel();
        let computer = Computer::with(config, Interfaces::Memory(sender)).await;
        Self { computer, interfaces }
    }

    async fn interface(&mut self) -> Port {
        Port(timeout(PATIENCE, self.interfaces.recv()).await.unwrap().unwrap())
    }
}

struct Port(MemoryInterface);

impl Port {
    fn ipv4(&self) -> IpAddr {
        self.0.about.ipv4.0.into()
    }

    fn ipv6(&self) -> IpAddr {
        self.0.about.ipv6.0.into()
    }

    async fn send(&self, packet: &[u8]) {
        self.0.send.send(packet.to_vec()).await.unwrap();
    }

    async fn recv(&mut self) -> Vec<u8> {
        timeout(PATIENCE, self.0.recv.recv()).await.unwrap().unwrap()
    }

    async fn is_silent(&mut self) -> bool {
        timeout(Duration::from_millis(500), self.0.recv.recv()).await.is_err()
    }

    /// Whether a packet arrives there.
    async fn reaches(&self, to: &mut Self, size: usize) {
        for (from, dest) in [(self.ipv4(), to.ipv4()), (self.ipv6(), to.ipv6())] {
            let packet = udp(from, dest, size);
            self.send(&packet).await;
            assert_eq!(to.recv().await, packet);
        }
    }
}

/// A packet of this size.
fn udp(from: IpAddr, to: IpAddr, size: usize) -> Vec<u8> {
    let mut p = match (from, to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let len = (size as u16).to_be_bytes();
            let mut p = vec![0x45, 0, len[0], len[1], 0, 0, 0, 0, 64, UDP, 0, 0];
            p.extend(from.octets().iter().chain(&to.octets()));
            p
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let len = (size as u16 - 40).to_be_bytes();
            let mut p = vec![0x60, 0, 0, 0, len[0], len[1], UDP, 64];
            p.extend(from.octets().iter().chain(&to.octets()));
            p
        }
        _ => panic!("both must be of the same kind"),
    };
    let start = p.len();
    p.extend((start..size).map(|i| i as u8));
    p
}

/// Whether this says that nobody is there who gets the packet.
fn is_refusal(answer: &[u8], packet: &[u8]) -> bool {
    let answer = Packet::parse(answer).unwrap();
    let sent = Packet::parse(packet).unwrap();
    let (header, start) = if answer.source().is_ipv4() { (20, [3, 1]) } else { (40, [1, 3]) };
    let content = &answer.bytes()[header..];
    answer.destination() == sent.source()
        && content[..2] == start
        && packet.starts_with(&content[8..])
}

/// A network of `a` and `b`.
async fn two() -> ([(Machine, Port); 2], Control) {
    two_with(["", ""]).await
}

/// With these configurations.
async fn two_with(config: [&str; 2]) -> ([(Machine, Port); 2], Control) {
    let [a, b] = config.map(Machine::with);
    let (mut a, mut b, control) = tokio::join!(a, b, Control::new(""));
    let code = control.code().await;
    a.computer.join(&code, "a").await.unwrap();
    b.computer.join(&code, "b").await.unwrap();
    let (mut at_a, mut at_b) = tokio::join!(a.interface(), b.interface());
    tokio::join!(a.computer.sees(&["b.home"]), b.computer.sees(&["a.home"]));
    let names = ["b.home.internal", "a.home.internal"];
    tokio::join!(learns(&mut at_a, names[0], true), learns(&mut at_b, names[1], true));
    ([(a, at_a), (b, at_b)], control)
}

#[tokio::test(flavor = "multi_thread")]
async fn packets_reach_other_members() {
    let ([(a, mut at_a), (b, mut at_b)], control) = two().await;
    let network = a.computer.network().await;
    assert_eq!((network.interface.as_deref(), network.interface_error), (Some("memory"), None));
    assert_eq!(network.members[0].addresses[0], at_a.ipv4().to_string());
    for size in [60, 1148, MTU] {
        at_a.reaches(&mut at_b, size).await;
        at_b.reaches(&mut at_a, size).await;
    }
    // Many at once. A busy computer may lose some, as with every network.
    let all: Vec<_> = (0..200).map(|i| udp(at_a.ipv4(), at_b.ipv4(), 1000 + i)).collect();
    for p in &all {
        at_a.send(p).await;
    }
    let mut arrived = Vec::new();
    while let Ok(p) = timeout(Duration::from_millis(500), at_b.0.recv.recv()).await {
        let p = p.unwrap();
        arrived.push(all.iter().position(|sent| *sent == p).expect("it has changed"));
    }
    assert!(arrived.len() >= 150, "only {} have arrived", arrived.len());
    // Only when the connection changes to another path, some overtake others.
    let jumps = arrived.windows(2).filter(|w| w[0] >= w[1]).count();
    assert!(jumps <= 20, "in the wrong order: {arrived:?}");

    // Nobody has these addresses, or nobody should hear about it.
    let IpAddr::V4(own) = at_a.ipv4() else { panic!() };
    let unknown = udp(at_a.ipv4(), Ipv4Addr::from(u32::from(own) + 100).into(), 100);
    at_a.send(&unknown).await;
    assert!(is_refusal(&at_a.recv().await, &unknown));
    let elsewhere: IpAddr = Ipv6Addr::LOCALHOST.into();
    at_a.send(&udp(elsewhere, at_b.ipv6(), 100)).await;
    at_a.send(&udp(at_a.ipv4(), [224, 0, 0, 251].into(), 100)).await;
    at_a.send(b"nonsense").await;
    assert!(at_b.is_silent().await && at_a.is_silent().await);

    // A new member can be reached at once.
    let mut c = Machine::new().await;
    c.computer.join(&control.code().await, "c").await.unwrap();
    let mut at_c = c.interface().await;
    tokio::join!(b.computer.sees(&["a.home", "c.home"]), c.computer.sees(&["a.home", "b.home"]));
    at_c.reaches(&mut at_b, 500).await;
    at_b.reaches(&mut at_c, 500).await;

    // Without the network, there is no interface.
    c.computer.leave().await.unwrap();
    assert!(timeout(PATIENCE, at_c.0.recv.recv()).await.unwrap().is_none());
}

/// Some systems leave it to the interface to return what a computer sends to itself.
#[tokio::test(flavor = "multi_thread")]
async fn computers_reach_themselves() {
    // Others being refused does not matter here.
    let mut a = Machine::with("[[network]]\nname = 'home'\nallow = []").await;
    let control = Control::new("").await;
    a.computer.join(&control.code().await, "a").await.unwrap();
    let mut port = a.interface().await;
    for own in [port.ipv4(), port.ipv6()] {
        let packet = udp(own, own, 100);
        port.send(&packet).await;
        assert_eq!(port.recv().await, packet);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn packets_wait_for_a_connection() {
    let ([(_a, mut at_a), (mut b, at_b)], _control) = two().await;
    b.computer.stop().await;
    let packet = udp(at_a.ipv4(), at_b.ipv4(), 100);
    // The connection may have ended a moment ago, or not yet.
    let start = Instant::now();
    let answer = loop {
        at_a.send(&packet).await;
        if let Ok(answer) = timeout(Duration::from_millis(3500), at_a.0.recv.recv()).await {
            break answer.unwrap();
        }
        assert!(start.elapsed() < PATIENCE);
    };
    assert!(is_refusal(&answer, &packet));
    // Now this is known.
    let start = Instant::now();
    at_a.send(&packet).await;
    assert!(is_refusal(&at_a.recv().await, &packet));
    assert!(start.elapsed() < Duration::from_millis(500), "{:?}", start.elapsed());

    b.computer.start().await;
    let mut at_b = b.interface().await;
    // It has the same address as before.
    at_b.reaches(&mut at_a, 100).await;
    at_a.reaches(&mut at_b, 100).await;
}

/// A member with a program that does not follow the rules.
#[tokio::test(flavor = "multi_thread")]
async fn forged_packets_are_dropped() {
    const PROTOCOL: &[u8] = b"plymesh-client/1";
    let ([(a, mut at_a), (mut b, at_b)], control) = two().await;
    let mut c = Machine::new().await;
    c.computer.join(&control.code().await, "c").await.unwrap();
    let at_c = c.interface().await;
    b.computer.stop().await;
    a.computer.sees(&["c.home"]).await;

    let id = a.computer.network().await.id;
    let directory = b.computer.dir.0.join("networks").join(&id);
    let certificate = std::fs::read(directory.join("certificate")).unwrap();
    let key = State::open(&b.computer.dir.0).unwrap().key().unwrap();
    let end = Endpoint::builder().key(key).protocol(PROTOCOL).start().unwrap();
    let link = end.connect(a.computer.address(), PROTOCOL).await.unwrap();
    let send = |packet: Vec<u8>| {
        let (mut packer, mut out) = (Packer::default(), Vec::new());
        packer.push(0, &packet, |f, d| out.push((f, d)));
        packer.flush(|f, d| out.push((f, d)));
        link.send_datagrams(out).unwrap();
    };
    let right = udp(at_b.ipv4(), at_a.ipv4(), 100);
    // It has not shown its certificate yet, so nothing arrives. What it was allowed to send
    // arrives later.
    let early = udp(at_b.ipv4(), at_a.ipv4(), 50);
    send(udp(at_c.ipv4(), at_a.ipv4(), 50));
    send(early.clone());
    send(udp(at_b.ipv4(), at_c.ipv4(), 50));
    assert!(at_a.is_silent().await);

    let param = |key: u16, value: &str| {
        [&key.to_be_bytes(), &(value.len() as u16).to_be_bytes(), value.as_bytes()].concat()
    };
    let all = [param(1, "plymesh/members"), param(2, &id)].concat();
    let header = [&(all.len() as u16).to_be_bytes(), &all[..]].concat();
    let message = [&[1], &(certificate.len() as u32).to_be_bytes()[..], &certificate].concat();
    let (mut stream, _r) = link.open_bi().await.unwrap();
    stream.write_all(&[header, message].concat()).await.unwrap();
    a.computer.sees(&["b.home", "c.home"]).await;
    assert_eq!(at_a.recv().await, early);
    assert!(at_a.is_silent().await);
    // Addresses of somebody else, of the network but nobody, and of the Internet.
    let IpAddr::V4(own) = at_b.ipv4() else { panic!() };
    let nobody = Ipv4Addr::from(u32::from(own) + 100).into();
    for from in [at_c.ipv4(), at_a.ipv4(), nobody, [9, 9, 9, 9].into()] {
        send(udp(from, at_a.ipv4(), 100));
    }
    send(udp(at_c.ipv6(), at_a.ipv6(), 100));
    // This computer does not pass on anything.
    for to in [at_c.ipv4(), nobody, [9, 9, 9, 9].into(), [255; 4].into(), [224, 0, 0, 1].into()] {
        send(udp(at_b.ipv4(), to, 100));
    }
    link.send_datagram(b"\x80nonsense").unwrap();
    send(right.clone());
    assert_eq!(at_a.recv().await, right);
    assert!(at_a.is_silent().await);
}

/// A UDP packet with these ports.
fn between(from: (IpAddr, u16), to: (IpAddr, u16)) -> Vec<u8> {
    let mut p = udp(from.0, to.0, 100);
    let start = if from.0.is_ipv4() { 20 } else { 40 };
    p[start..][..4].copy_from_slice(&[from.1.to_be_bytes(), to.1.to_be_bytes()].concat());
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn computers_can_refuse_connections() {
    let config = "[[network]]\nname = 'home'\nallow = ['udp:53', 'tcp:22']";
    let ([(a, mut at_a), (b, mut at_b)], _control) = two_with(["", config]).await;
    let open = b.computer.network().await.open;
    assert_eq!(open.unwrap(), ["udp:53", "tcp:22"]);
    assert_eq!(a.computer.network().await.open, None);
    for (a, b) in [(at_a.ipv4(), at_b.ipv4()), (at_a.ipv6(), at_b.ipv6())] {
        let packet = between((a, 4000), (b, 53));
        at_a.send(&packet).await;
        assert_eq!(at_b.recv().await, packet);

        // The other side learns at once that it must not do this.
        let packet = between((a, 4000), (b, 54));
        at_a.send(&packet).await;
        let answer = at_a.recv().await;
        let answer = Packet::parse(&answer).unwrap();
        assert_eq!((answer.source(), answer.destination()), (b, a));
        assert!(answer.bytes().ends_with(&packet));
        let content = &answer.bytes()[if a.is_ipv4() { 20 } else { 40 }..];
        assert_eq!(content[..2], if a.is_ipv4() { [3, 13] } else { [1, 1] });
        assert!(at_b.is_silent().await);

        // Until this one asks for it.
        let question = between((b, 54), (a, 4000));
        at_b.send(&question).await;
        assert_eq!(at_a.recv().await, question);
        at_a.send(&packet).await;
        assert_eq!(at_b.recv().await, packet);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_user_can_keep_others_out() {
    let config = "[[network]]\nname = 'home'\nallow = ['udp:53']";
    let ([(_a, mut at_a), (mut b, mut at_b)], _control) = two_with(["", config]).await;
    let allow = |is_allowed| Command::AllowIncoming { network: None, is_allowed };
    let (from, to) = (at_a.ipv4(), at_b.ipv4());
    let [open, other] = [53, 54].map(|port| between((from, 4000), (to, port)));
    at_a.send(&open).await;
    assert_eq!(at_b.recv().await, open);

    b.computer.ask(allow(false)).await.unwrap();
    b.computer.sees_network("closed", |n| n.open.as_ref().is_some_and(Vec::is_empty)).await;
    assert!(b.computer.network().await.denies_incoming);
    at_a.send(&open).await;
    assert_eq!(Packet::parse(&at_a.recv().await).unwrap().source(), to);
    assert!(at_b.is_silent().await);
    // This computer still gets answers, also when something else about the network changes.
    let question = between((to, 60), (from, 4000));
    at_b.send(&question).await;
    assert_eq!(at_a.recv().await, question);
    b.computer.offer("192.0.2.0/24", false).await.unwrap();
    sleep(Duration::from_millis(200)).await;
    let answer = between((from, 4000), (to, 60));
    at_a.send(&answer).await;
    assert_eq!(at_b.recv().await, answer);

    // It stays like this.
    b.computer.stop().await;
    b.computer.start().await;
    let mut at_b = b.interface().await;
    b.computer.sees(&["a.home"]).await;
    learns(&mut at_b, "a.home.internal", true).await;
    at_a.send(&open).await;
    assert_eq!(Packet::parse(&at_a.recv().await).unwrap().source(), to);
    assert!(at_b.is_silent().await);

    // What the configuration forbids is not up to the user.
    b.computer.ask(allow(true)).await.unwrap();
    b.computer.sees_network("open", |n| n.open.as_ref().is_some_and(|o| o.len() == 1)).await;
    at_a.send(&open).await;
    assert_eq!(at_b.recv().await, open);
    at_a.send(&other).await;
    assert_eq!(Packet::parse(&at_a.recv().await).unwrap().source(), to);
    assert!(at_b.is_silent().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pause_takes_the_interface_away() {
    let ([(a, mut at_a), (mut b, mut at_b)], _control) = two().await;
    let pause = |stop| Command::Pause { network: None, stop };
    let addresses = (at_b.ipv4(), at_b.ipv6());
    b.computer.ask(pause(false)).await.unwrap();
    assert_eq!(b.computer.network().await.interface, None);
    while timeout(PATIENCE, at_b.0.recv.recv()).await.unwrap().is_some() {}
    a.computer.sees(&[]).await;
    b.computer.stop().await;
    b.computer.start().await;
    assert!(timeout(Duration::from_millis(500), b.interfaces.recv()).await.is_err());

    b.computer.ask(pause(true)).await.unwrap();
    let mut at_b = b.interface().await;
    assert_eq!((at_b.ipv4(), at_b.ipv6()), addresses);
    tokio::join!(a.computer.sees(&["b.home"]), b.computer.sees(&["a.home"]));
    learns(&mut at_b, "a.home.internal", true).await;
    at_a.reaches(&mut at_b, 500).await;
    at_b.reaches(&mut at_a, 500).await;
}

/// The addresses that a name has, or the code of the error.
async fn look_up(at: &mut Port, name: &str, kind: u8) -> Result<Vec<u8>, u8> {
    let mut question = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        question.push(label.len() as u8);
        question.extend_from_slice(label.as_bytes());
    }
    question.extend([0, 0, kind, 0, 1]);
    let server = at.0.about.server.into();
    let mut packet = between((at.ipv4(), 4000), (server, 53));
    packet.truncate(28);
    packet[24..26].copy_from_slice(&(8 + question.len() as u16).to_be_bytes());
    packet.extend(&question);
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    at.send(&packet).await;
    let answer = at.recv().await;
    let p = Packet::parse(&answer).unwrap();
    assert_eq!((p.source(), p.destination()), (server, at.ipv4()));
    let message = &answer[28..];
    let code = message[3] & 15;
    if code != 0 {
        return Err(code);
    }
    let rest = &message[question.len()..];
    Ok(if message[7] == 0 { Vec::new() } else { rest[12..].to_vec() })
}

/// Waits until the interface knows who is a member, which is shortly after the client.
async fn learns(at: &mut Port, name: &str, is_member: bool) {
    let wait = async {
        while look_up(at, name, 1).await.is_ok() != is_member {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(PATIENCE, wait).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn members_have_names() {
    let ([(a, mut at_a), (_b, mut at_b)], control) = two().await;
    let zone = a.computer.network().await.zone;
    assert_eq!(zone.as_deref(), Some("home.internal"));
    let bytes = |ip: IpAddr| match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    let (own, other) = ((at_a.ipv4(), at_a.ipv6()), (at_b.ipv4(), at_b.ipv6()));
    for at in [&mut at_a, &mut at_b] {
        for (name, (v4, v6)) in [("a.home.internal", own), ("B.Home.internal", other)] {
            assert_eq!(look_up(at, name, 1).await, Ok(bytes(v4)));
            assert_eq!(look_up(at, name, 28).await, Ok(bytes(v6)));
            assert_eq!(look_up(at, name, 16).await, Ok(Vec::new()));
        }
        assert_eq!(look_up(at, "c.home.internal", 1).await, Err(3));
        assert_eq!(look_up(at, "x.b.home.internal", 1).await, Err(3));
        assert_eq!(look_up(at, "home.internal", 1).await, Ok(Vec::new()));
        assert_eq!(look_up(at, "b.xhome.internal", 1).await, Err(5));
        assert_eq!(look_up(at, "example.com", 1).await, Err(5));
    }
    // New members have names soon, and lose them when they are removed.
    let mut c = Machine::new().await;
    c.computer.join(&control.code().await, "c").await.unwrap();
    let at_c = c.interface().await;
    learns(&mut at_a, "c.home.internal", true).await;
    assert_eq!(look_up(&mut at_a, "c.home.internal", 1).await, Ok(bytes(at_c.ipv4())));
    control.remove("c").await.unwrap();
    learns(&mut at_a, "c.home.internal", false).await;
    // Nothing else is there.
    let packet = between((at_a.ipv4(), 4000), (at_a.0.about.server.into(), 54));
    at_a.send(&packet).await;
    assert!(is_refusal(&at_a.recv().await, &packet));
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_members_get_nothing() {
    let ([(a, mut at_a), (_b, mut at_b)], control) = two().await;
    at_b.reaches(&mut at_a, 100).await;
    control.remove("b").await.unwrap();
    let start = Instant::now();
    // Its interface goes away, too.
    assert!(timeout(PATIENCE, at_b.0.recv.recv()).await.unwrap().is_none());
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    a.computer.sees_network("alone", |n| n.members.len() == 1).await;
    let packet = udp(at_a.ipv4(), at_b.ipv4(), 100);
    at_a.send(&packet).await;
    assert!(is_refusal(&at_a.recv().await, &packet));
}

/// In a large network, computers only talk to those they need.
#[tokio::test(flavor = "multi_thread")]
async fn connections_are_made_on_demand() {
    let machine = || async {
        let (sender, interfaces) = mpsc::unbounded_channel();
        Machine { computer: Computer::in_large(Interfaces::Memory(sender)).await, interfaces }
    };
    let (mut a, mut b, mut c, control) =
        tokio::join!(machine(), machine(), machine(), Control::new(""));
    let code = control.code().await;
    for (m, name) in [(&a, "a"), (&b, "b"), (&c, "c")] {
        m.computer.join(&code, name).await.unwrap();
    }
    let (_at_a, mut at_b, mut at_c) = tokio::join!(a.interface(), b.interface(), c.interface());
    // There may have been a connection before they knew how large the network is.
    tokio::join!(a.computer.sees(&[]), b.computer.sees(&[]), c.computer.sees(&[]));
    learns(&mut at_b, "c.home.internal", true).await;
    let members = b.computer.network().await.members;
    let on_demand = members.iter().map(|m| m.is_on_demand);
    assert_eq!(on_demand.collect::<Vec<_>>(), [true, false, true]);

    at_b.reaches(&mut at_c, 100).await;
    b.computer.sees(&["c.home"]).await;
    // As long as there is traffic, it stays.
    let end = Instant::now() + IDLE + Duration::from_secs(1);
    while Instant::now() < end {
        at_c.reaches(&mut at_b, 100).await;
        sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(b.computer.online().await, ["c.home"]);
    tokio::join!(b.computer.sees(&[]), c.computer.sees(&[]));
    // News still arrive, because everybody is in contact with the one who has them.
    let rename = plymesh_control::commands::Command::RenameMember {
        network: "home".into(),
        member: "a".into(),
        name: "nas".into(),
    };
    control.ask(rename).await.unwrap();
    learns(&mut at_b, "nas.home.internal", true).await;

    // A stream needs the connection even if nothing is sent.
    let (at_b, at_c) = (b.computer.own(), c.computer.own());
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service = format!("echo={}", echo.local_addr().unwrap()).parse().unwrap();
    let (_, shared) =
        forward::share(&at_c, vec![service], vec!["b.home".into()].into()).await.unwrap();
    tokio::spawn(shared);
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = local.local_addr().unwrap();
    let end = forward::forward(&at_b, local, "c.home".into(), "echo".into()).await.unwrap();
    tokio::spawn(end);
    let mut near = TcpStream::connect(address).await.unwrap();
    let (mut far, _) = timeout(PATIENCE, echo.accept()).await.unwrap().unwrap();
    sleep(IDLE + Duration::from_secs(1)).await;
    near.write_all(b"x").await.unwrap();
    let mut buf = [0];
    timeout(PATIENCE, far.read_exact(&mut buf)).await.unwrap().unwrap();
    drop((near, far));
    b.computer.sees(&[]).await;
}

/// A program that has a connection. It takes the place of the system, too.
struct Program {
    tcp: Tcp,
    port: Port,
}

const NOT_ACCELERATED: &str = "[accelerate]\ndefault = false";

impl Program {
    /// Starts to connect. The answer may be anything.
    async fn start(port: Port, from: IpAddr, to: IpAddr) -> (Self, Vec<u8>) {
        Self::start_to(port, from, (to, 80).into()).await
    }

    async fn start_to(port: Port, from: IpAddr, to: SocketAddr) -> (Self, Vec<u8>) {
        let mut tcp = Tcp::connect((from, 5000).into(), to, Instant::now());
        let mut first = Vec::new();
        tcp.poll(Instant::now(), [], &mut |p| first = p.to_vec());
        port.send(&first).await;
        (Self { tcp, port }, first)
    }

    /// Accepts the next connection.
    async fn accept(mut port: Port) -> (Self, Vec<u8>) {
        loop {
            let packet = port.recv().await;
            if let Some(tcp) = Tcp::accept(&Packet::parse(&packet).unwrap(), Instant::now()) {
                return (Self { tcp, port }, packet);
            }
        }
    }

    /// Sends what there is, and waits a short time for packets.
    async fn turn(&mut self) {
        let mut packets = Vec::new();
        if let Ok(Some(p)) = timeout(Duration::from_millis(5), self.port.0.recv.recv()).await {
            packets.push(p);
            while let Ok(p) = self.port.0.recv.try_recv() {
                packets.push(p);
            }
        }
        let mut out = Vec::new();
        let packets = packets.iter().map(|p| &p[..]);
        self.tcp.poll(Instant::now(), packets, &mut |p| out.push(p.to_vec()));
        for p in out {
            self.port.send(&p).await;
        }
    }

    async fn until(&mut self, progress: Progress) {
        timeout(PATIENCE, async {
            while self.tcp.progress() != progress {
                self.turn().await;
            }
        })
        .await
        .unwrap();
    }

    /// Sends and receives until both directions have ended.
    async fn exchange(&mut self, mut data: &[u8]) -> Vec<u8> {
        let mut received = Vec::new();
        timeout(PATIENCE, async {
            while self.tcp.progress() != Progress::Done || !self.tcp.is_at_end() {
                assert_ne!(self.tcp.progress(), Progress::Reset);
                data = &data[self.tcp.write(data)..];
                if data.is_empty() && self.tcp.progress() == Progress::Open {
                    self.tcp.finish();
                }
                self.tcp.read(|d| {
                    received.extend_from_slice(d);
                    d.len()
                });
                self.turn().await;
            }
        })
        .await
        .unwrap();
        received
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_connections_become_streams() {
    for kind in [0, 1] {
        let ([(_a, at_a), (_b, at_b)], _control) = two_with(["", ""]).await;
        let ends = [(at_a.ipv4(), at_b.ipv4()), (at_a.ipv6(), at_b.ipv6())][kind];
        let (mut a, first) = Program::start(at_a, ends.0, ends.1).await;
        let (mut b, arrived) = Program::accept(at_b).await;
        // The service sees who it is, but gets packets of another connection.
        let [sent, arrived] = [&first, &arrived].map(|p| {
            let segment = Segment::of(&Packet::parse(p).unwrap()).unwrap();
            assert_eq!((segment.source, segment.destination), {
                ((ends.0, 5000).into(), (ends.1, 80).into())
            });
            segment.number
        });
        assert_ne!(sent, arrived);
        let data: Vec<u8> = (0..1_000_000_u32).map(|i| (i % 251) as u8).collect();
        let (at_a, at_b) = tokio::join!(a.exchange(&data[1..]), b.exchange(&data));
        assert!(at_a == data && at_b == data[1..]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_connections_can_stay_packets() {
    let ([(_a, at_a), (_b, mut at_b)], _control) = two_with([NOT_ACCELERATED, ""]).await;
    let (from, to) = (at_a.ipv4(), at_b.ipv4());
    let (mut a, first) = Program::start(at_a, from, to).await;
    let packet = at_b.recv().await;
    // Only the size of its segments is smaller, so that packets do not have to be split.
    let number = |p: &[u8]| Segment::of(&Packet::parse(p).unwrap()).unwrap().number;
    assert_eq!(number(&packet), number(&first));
    at_b.send(&refusal(&Packet::parse(&packet).unwrap()).unwrap()).await;
    a.until(Progress::Reset).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refusals_arrive_at_once() {
    let ([(_a, at_a), (_b, mut at_b)], _control) = two_with(["", ""]).await;
    let (from, to) = (at_a.ipv4(), at_b.ipv4());
    let (mut a, _) = Program::start(at_a, from, to).await;
    // Nobody has answered yet.
    assert!(timeout(Duration::from_millis(100), a.port.0.recv.recv()).await.is_err());
    let answer = refusal(&Packet::parse(&at_b.recv().await).unwrap()).unwrap();
    at_b.send(&answer).await;
    a.until(Progress::Reset).await;

    let ([(_a, at_a), (_b, mut at_b)], _control) =
        two_with(["", "[[network]]\nname = 'home'\nallow = ['tcp:22']"]).await;
    let (from, to) = (at_a.ipv4(), at_b.ipv4());
    let (mut a, first) = Program::start(at_a, from, to).await;
    let answer = a.port.recv().await;
    assert_eq!((&answer[20..22], &answer[28..]), (&[3, 13][..], &first[..answer.len() - 28]));
    assert!(at_b.is_silent().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_connections_break_at_the_other_end() {
    let open = async || {
        let ([(a, at_a), (b, at_b)], _control) = two_with(["", ""]).await;
        let (from, to) = (at_a.ipv4(), at_b.ipv4());
        let (mut at_a, _) = Program::start(at_a, from, to).await;
        let (mut at_b, _) = Program::accept(at_b).await;
        tokio::join!(at_a.until(Progress::Open), at_b.until(Progress::Open));
        ((a, at_a), (b, at_b))
    };
    let ((_a, mut at_a), (_b, mut at_b)) = open().await;
    at_a.tcp.reset();
    tokio::join!(at_a.turn(), at_b.until(Progress::Reset));
    let ((_a, mut at_a), (_b, mut at_b)) = open().await;
    at_b.tcp.reset();
    tokio::join!(at_b.turn(), at_a.until(Progress::Reset));
    // The other computer stops.
    let ((_a, mut at_a), (mut b, _at_b)) = open().await;
    tokio::join!(b.computer.stop(), at_a.until(Progress::Reset));
}

#[tokio::test(flavor = "multi_thread")]
async fn ports_can_be_used_again() {
    let ([(_a, at_a), (_b, at_b)], _control) = two_with(["", ""]).await;
    let (from, to) = (at_a.ipv4(), at_b.ipv4());
    let (mut a, _) = Program::start(at_a, from, to).await;
    let (mut b, _) = Program::accept(at_b).await;
    tokio::join!(a.until(Progress::Open), b.until(Progress::Open));
    // The computer has forgotten the first one.
    let (mut a, _) = Program::start(a.port, from, to).await;
    b.until(Progress::Reset).await;
    let (mut b, _) = Program::accept(b.port).await;
    let (at_a, at_b) = tokio::join!(a.exchange(b"question"), b.exchange(b"answer"));
    assert_eq!((&at_a[..], &at_b[..]), (&b"answer"[..], &b"question"[..]));
}

/// The address of this computer in a real network. As a subnet, it has only this one.
fn real_address() -> IpAddr {
    // Nothing is sent.
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("203.0.113.1:9").unwrap();
    socket.local_addr().unwrap().ip()
}

/// `a` uses a subnet of `b`, which has this configuration.
async fn with_subnet(config: &str) -> ([(Machine, Port); 2], IpAddr, Control) {
    let (machines, control) = two_with([NOT_ACCELERATED, config]).await;
    let ip = real_address();
    let subnet = format!("{ip}/32");
    let [(a, _), (b, _)] = &machines;
    let reply = b.computer.offer(&subnet, false).await.unwrap();
    assert_eq!(reply.notes.len(), 1);
    control.sees_request("b").await;
    a.computer.use_subnet(&subnet, false).await.unwrap_err();
    control.approve_subnet("b", &subnet, false).await.unwrap();
    a.computer.sees_route("offered", |r| r.len() == 1 && r[0].is_approved).await;
    b.computer.sees_route("approved", |r| r.len() == 1 && r[0].is_approved && r[0].is_own).await;
    a.computer.use_subnet(&subnet, false).await.unwrap();
    a.computer.sees_route("used", |r| r[0].is_used && r[0].error.is_none()).await;
    // Until both know where packets go.
    sleep(Duration::from_millis(200)).await;
    (machines, ip, control)
}

/// The next message of UDP, which may arrive in parts.
async fn next_message(port: &mut Port, parts: &mut Parts) -> (SocketAddr, SocketAddr, Vec<u8>) {
    loop {
        let packet = port.recv().await;
        assert!(packet.len() <= MTU);
        let p = Packet::parse(&packet).unwrap();
        let whole = parts.add(&p, Instant::now());
        let whole = whole.as_deref().map(|w| Packet::parse(w).unwrap());
        if let Some(d) = Datagram::of(&whole.unwrap_or(p)) {
            return (d.source, d.destination, d.data.to_vec());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn subnets_can_be_reached_over_tcp() {
    let ([(a, at_a), (b, mut at_b)], ip, control) = with_subnet("").await;
    let service = TcpListener::bind((ip, 0)).await.unwrap();
    let address = service.local_addr().unwrap();
    let from = at_a.ipv4();
    // This is accelerated in any case, because there is no other way.
    let (mut program, _) = Program::start_to(at_a, from, address).await;
    let data: Vec<u8> = (0..1_000_000_u32).map(|i| (i % 251) as u8).collect();
    let echo = async {
        let (mut stream, peer) = timeout(PATIENCE, service.accept()).await.unwrap().unwrap();
        // It sees the other computer, which it can answer.
        assert_eq!(peer.ip(), ip);
        let (mut r, mut w) = stream.split();
        tokio::io::copy(&mut r, &mut w).await.unwrap();
        w.shutdown().await.unwrap();
    };
    let (received, ()) = tokio::join!(program.exchange(&data), echo);
    assert!(received == data);

    // Nobody listens any more.
    drop(service);
    let (mut program, _) = Program::start_to(program.port, from, address).await;
    program.until(Progress::Reset).await;

    // The service breaks the connection.
    let service = TcpListener::bind(address).await.unwrap();
    let open = async |port| {
        let (mut program, _) = Program::start_to(port, from, address).await;
        let accept = timeout(PATIENCE, service.accept());
        let (stream, ()) = tokio::join!(accept, program.until(Progress::Open));
        (program, stream.unwrap().unwrap().0)
    };
    let (mut program, stream) = open(program.port).await;
    stream.set_zero_linger().unwrap();
    drop(stream);
    program.until(Progress::Reset).await;

    // Nobody agrees any more, so what is open ends, too.
    let (mut program, mut stream) = open(program.port).await;
    let subnet = format!("{ip}/32");
    control.approve_subnet("b", &subnet, true).await.unwrap();
    program.until(Progress::Reset).await;
    let end = timeout(PATIENCE, stream.read(&mut [0])).await.unwrap();
    assert!(end.is_err() || end.unwrap() == 0);
    let packet = between((from, 5000), (ip, 80));
    program.port.send(&packet).await;
    assert!(is_refusal(&program.port.recv().await, &packet));
    a.computer.sees_route("lost", |r| r.iter().any(|r| r.is_used && !r.is_approved)).await;
    // Nothing of this has reached the interface of the other one.
    assert!(at_b.is_silent().await);
    control.approve_subnet("b", &subnet, false).await.unwrap();
    b.computer.offer(&subnet, true).await.unwrap();
    a.computer.sees_route("withdrawn", |r| r.iter().all(|r| !r.is_approved)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn subnets_can_be_reached_over_udp() {
    let ([(_a, mut at_a), (_b, mut at_b)], ip, _control) = with_subnet("").await;
    let service = UdpSocket::bind((ip, 0)).await.unwrap();
    let address = service.local_addr().unwrap();
    let program = SocketAddr::from((at_a.ipv4(), 6000));
    let (mut parts, mut buf) = (Parts::default(), vec![0; 65536]);
    let mut peers = Vec::new();
    for len in [0, 100, 1252, 1472, 5000] {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let packet = Datagram { source: program, destination: address, data: &data }.packet();
        let mut all = Vec::new();
        split(packet.unwrap(), len as u16, |p| all.push(p));
        for p in &all {
            at_a.send(p).await;
        }
        let (n, peer) = timeout(PATIENCE, service.recv_from(&mut buf)).await.unwrap().unwrap();
        assert!(buf[..n] == data, "{len}");
        peers.push(peer);
        service.send_to(&buf[..n], peer).await.unwrap();
        assert!(next_message(&mut at_a, &mut parts).await == (address, program, data));
    }
    // It is always the same program for the service.
    assert!(peers.iter().all(|p| *p == peers[0]), "{peers:?}");
    // Some services answer from another port.
    let other = UdpSocket::bind((ip, 0)).await.unwrap();
    other.send_to(b"hello", peers[0]).await.unwrap();
    let (from, _, data) = next_message(&mut at_a, &mut parts).await;
    assert_eq!((from, &data[..]), (other.local_addr().unwrap(), &b"hello"[..]));

    // Not all systems permit this.
    let echo = Echo { id: 7, number: 8, data: b"are you there?" };
    let mut packet = echo.answer_from(at_a.ipv4(), ip).unwrap();
    packet.splice(20.., echo.question());
    at_a.send(&packet).await;
    let answer = timeout(Duration::from_secs(5), at_a.0.recv.recv()).await;
    match answer {
        Ok(answer) => assert_eq!(answer.unwrap(), echo.answer_from(ip, at_a.ipv4()).unwrap()),
        Err(_) if cfg!(target_os = "linux") => {}
        Err(_) => panic!("no answer"),
    }
    assert!(at_b.is_silent().await);
}

/// What others may do on a computer does not depend on the address they use for it.
#[tokio::test(flavor = "multi_thread")]
async fn subnets_do_not_open_the_computer_itself() {
    let config = "[[network]]\nname = 'home'\nallow = ['udp:53']";
    let ([(_a, mut at_a), (_b, mut at_b)], ip, _control) = with_subnet(config).await;
    let service = TcpListener::bind((ip, 0)).await.unwrap();
    let address = service.local_addr().unwrap();
    let packet = between((at_a.ipv4(), 4000), (ip, address.port()));
    at_a.send(&packet).await;
    let answer = at_a.recv().await;
    assert_eq!((&answer[20..22], &answer[28..]), (&[3, 13][..], &packet[..]));
    let from = at_a.ipv4();
    let (mut program, first) = Program::start_to(at_a, from, address).await;
    let answer = program.port.recv().await;
    assert_eq!((&answer[20..22], &answer[28..]), (&[3, 13][..], &first[..answer.len() - 28]));
    assert!(at_b.is_silent().await);
    assert!(timeout(Duration::from_millis(100), service.accept()).await.is_err());
}

/// It takes no privileges to let others use a subnet.
#[tokio::test(flavor = "multi_thread")]
async fn subnets_need_no_interface_there() {
    let (mut a, b, control) = tokio::join!(Machine::with(""), Computer::new(""), Control::new(""));
    let code = control.code().await;
    a.computer.join(&code, "a").await.unwrap();
    b.join(&code, "b").await.unwrap();
    let mut at_a = a.interface().await;
    let ip = real_address();
    let subnet = format!("{ip}/32");
    b.offer(&subnet, false).await.unwrap();
    control.sees_request("b").await;
    control.approve_subnet("b", &subnet, false).await.unwrap();
    b.sees_route("approved", |r| r[0].is_approved).await;
    a.computer.sees_route("offered", |r| r.len() == 1).await;
    a.computer.use_subnet(&subnet, false).await.unwrap();
    a.computer.sees_route("used", |r| r[0].is_used && r[0].error.is_none()).await;
    sleep(Duration::from_millis(200)).await;

    let service = UdpSocket::bind((ip, 0)).await.unwrap();
    let (from, to) = ((at_a.ipv4(), 6000).into(), service.local_addr().unwrap());
    let question = Datagram { source: from, destination: to, data: b"hello" };
    at_a.send(&question.packet().unwrap()).await;
    let mut buf = [0; 10];
    let (n, peer) = timeout(PATIENCE, service.recv_from(&mut buf)).await.unwrap().unwrap();
    service.send_to(&buf[..n], peer).await.unwrap();
    let answer = next_message(&mut at_a, &mut Parts::default()).await;
    assert_eq!(answer, (to, from, b"hello".to_vec()));

    let service = TcpListener::bind((ip, 0)).await.unwrap();
    let address = service.local_addr().unwrap();
    let from = at_a.ipv4();
    let (mut program, _) = Program::start_to(at_a, from, address).await;
    let accept = timeout(PATIENCE, service.accept());
    let (stream, ()) = tokio::join!(accept, program.until(Progress::Open));
    stream.unwrap().unwrap();
    // The computer itself cannot be reached in this way, as before.
    let itself = b.network().await.members.into_iter().find(|m| m.name == "b").unwrap();
    let itself = itself.addresses[0].parse().unwrap();
    program.port.send(&between((from, 7000), (itself, address.port()))).await;
    program.port.send(&udp(from, itself, 7000)).await;
    let is_quiet = timeout(Duration::from_millis(500), service.accept()).await.is_err();
    assert!(is_quiet);
}

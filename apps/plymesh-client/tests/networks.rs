//! Computers that form networks, in one process but with the sockets of the system.

use std::fs;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use plymesh::Endpoint;
use plymesh::proto::membership::{Member, NetworkKey};
use plymesh_client::admin::{Command, RouteStatus};
use plymesh_client::forward;
use plymesh_client::interface::Interfaces;
use plymesh_relay::server::Server;
use plymesh_relay::state::StateDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::unbounded_channel;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

mod common;

use common::*;

/// Whether a service of `to` can be used on `from`.
async fn transfer(from: &Computer, to: &Computer, name: &str) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service = format!("echo={}", server.local_addr().unwrap()).parse().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = server.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let own = to.own();
    let nodes = own.or_all(Vec::new()).await.unwrap();
    let share = forward::share(&own, vec![service], nodes).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let own = from.own();
    let forward = forward::forward(&own, listener, name.into(), "echo".into());
    let forward = forward.await.unwrap();
    let work = async {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut answer = [0; 5];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"hello");
    };
    tokio::select! {
        () = work => {}
        e = share => panic!("{e}"),
        e = forward => panic!("{e}"),
        () = sleep(PATIENCE) => panic!("nothing arrives"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn computers_find_each_other_without_a_relay() {
    let [mut a, mut b, c] = three("").await;
    transfer(&b, &c, "c").await;
    transfer(&c, &b, "b.home").await;
    let network = b.network().await;
    assert!(!network.is_admin && !network.is_removed && network.days_left >= 179);
    let is_known = |m: &plymesh_client::admin::MemberStatus| {
        m.addresses.len() == 2 && m.addresses[0].starts_with("10.")
    };
    assert!(network.members.len() == 3 && network.members.iter().all(is_known));

    // The others do not need the computer that manages the network.
    a.stop().await;
    b.stop().await;
    b.start().await;
    tokio::join!(b.sees(&["c.home"]), c.sees(&["b.home"]));
    transfer(&b, &c, "c.home").await;
    a.start().await;
    a.sees(&["b.home", "c.home"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn invitations_can_be_used_once() {
    let a = Computer::new("").await;
    a.create("home", "a").await;
    let (b, c) = tokio::join!(Computer::new(""), Computer::new(""));
    let code = a.invite().await;
    // Copied with an error, or not completely.
    let last = if code.ends_with('a') { "b" } else { "a" };
    for wrong in [format!("{}{last}", &code[..code.len() - 1]), code[..50].into()] {
        assert!(b.join(&wrong, "b").await.unwrap_err().contains("not a complete"));
    }
    assert!(a.join(&code, "x").await.unwrap_err().contains("from this computer"));
    // The name is taken.
    assert_eq!(b.join(&code, "a").await.unwrap(), "a-2.home");
    let error = c.join(&code, "c").await.unwrap_err();
    assert!(error.contains("used already"), "{error}");
    assert!(c.ask(Command::Networks).await.unwrap().networks.is_empty());
    assert_eq!(a.network().await.members.len(), 2);
    let invalid = Command::Invite { network: None, minutes: 0 };
    assert!(a.ask(invalid).await.is_err());
    assert!(b.ask(Command::Invite { network: None, minutes: 5 }).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_members_are_cut_off() {
    let [a, mut b, mut c] = three("").await;
    b.stop().await;
    a.remove("c").await.unwrap();
    let soon = Duration::from_secs(5);
    tokio::join!(a.sees_within(&[], soon), c.sees_within(&[], soon));
    // One that was not there hears about it later, and does not accept it any more.
    c.stop().await;
    c.start().await;
    b.start().await;
    tokio::join!(a.sees(&["b.home"]), b.sees(&["a.home"]));
    let end = Instant::now() + PATIENCE;
    while !c.network().await.is_removed {
        assert!(Instant::now() < end, "it does not learn that it was removed");
        sleep(Duration::from_millis(20)).await;
    }
    assert!(c.online().await.is_empty() && b.online().await == ["a.home"]);
    assert!(a.remove("c").await.is_err() && b.remove("a").await.is_err());
    assert!(a.remove("a").await.is_err());

    // With another invitation, it can come back.
    c.join(&a.invite().await, "c").await.unwrap();
    tokio::join!(b.sees(&["a.home", "c.home"]), c.sees(&["a.home", "b.home"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn members_can_leave() {
    let [a, b, c] = three("").await;
    let reply = b.leave(false).await.unwrap();
    assert!(reply.notes.is_empty(), "{:?}", reply.notes);
    tokio::join!(a.sees(&["c.home"]), c.sees(&["a.home"]));
    assert!(b.ask(Command::Networks).await.unwrap().networks.is_empty());
    assert_eq!(a.network().await.members.len(), 2);
    assert!(a.leave(false).await.unwrap_err().contains("manages"));
    a.leave(true).await.unwrap();
    assert!(a.ask(Command::Networks).await.unwrap().networks.is_empty());
    c.sees(&[]).await;
    assert!(!c.leave(false).await.unwrap().notes.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn another_computer_can_take_over() {
    let [mut a, b, c] = three("").await;
    let backup = Command::BackupNetwork { network: None };
    let backup = a.ask(backup).await.unwrap().text.unwrap();
    assert!(b.ask(Command::BackupNetwork { network: None }).await.is_err());
    a.stop().await;
    let restore = Command::RestoreNetwork { backup, computer: None, name: None };
    assert_eq!(b.ask(restore).await.unwrap().text.unwrap(), "home");
    assert!(b.network().await.is_admin);
    c.sees(&["b.home"]).await;
    let d = Computer::new("").await;
    d.join(&b.invite().await, "d").await.unwrap();
    d.sees(&["b.home", "c.home"]).await;
    // The first one accepts that.
    a.start().await;
    a.sees(&["b.home", "c.home", "d.home"]).await;
    assert!(!a.network().await.is_admin);
    b.remove("a").await.unwrap();
    d.sees(&["b.home", "c.home"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_that_the_user_has_added_stay() {
    let [a, b, _c] = three("").await;
    let address = |x: &Computer| x.address().to_string();
    let (to_a, to_b) = (address(&a), address(&b));
    a.ask(Command::AddPeer { name: "bob".into(), address: to_b }).await.unwrap();
    b.ask(Command::AddPeer { name: "alice".into(), address: to_a }).await.unwrap();
    tokio::join!(a.sees(&["bob", "c.home"]), b.sees(&["alice", "c.home"]));
    // The name in the network can still be used.
    transfer(&a, &b, "b.home").await;
    a.remove("b").await.unwrap();
    tokio::join!(a.sees(&["bob", "c.home"]), b.sees(&["alice"]));
    a.ask(Command::RemovePeer { name: "bob".into() }).await.unwrap();
    a.sees(&["c.home"]).await;
}

/// Whoever does not show that it is a member gets nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn strangers_are_sent_away() {
    const PROTOCOL: &[u8] = b"plymesh-client/1";
    let (a, alone) = tokio::join!(Computer::new(""), Computer::new(""));
    a.create("home", "a").await;
    let stranger = || Endpoint::builder().protocol(PROTOCOL).start().unwrap();
    let address = |x: &Computer| x.address();
    // Without a network, there is not even an answer.
    let end = stranger();
    let attempt = end.connect(address(&alone), PROTOCOL);
    assert!(timeout(Duration::from_secs(3), attempt).await.is_err());

    // A certificate of another network, for this one.
    let key = NetworkKey::generate().unwrap();
    let certificate = key.admit(&Member::new(end.node_id(), 1, 0, u64::MAX / 2)).unwrap();
    let network = a.network().await.id;
    let param = |key: u16, value: &str| {
        [&key.to_be_bytes(), &(value.len() as u16).to_be_bytes(), value.as_bytes()].concat()
    };
    let header = |app: &str, name: &str| {
        let all = [param(1, app), param(2, name)].concat();
        [&(all.len() as u16).to_be_bytes(), &all[..]].concat()
    };
    let started = Instant::now();
    let link = timeout(PATIENCE, end.connect(address(&a), PROTOCOL)).await.unwrap().unwrap();
    let (mut forged, _r) = link.open_bi().await.unwrap();
    forged.write_all(&header("plymesh/members", &network)).await.unwrap();
    let message = [&[1], &(certificate.len() as u32).to_be_bytes()[..], &certificate].concat();
    forged.write_all(&message).await.unwrap();
    let (mut app, mut answer) = link.open_bi().await.unwrap();
    app.write_all(&header("plymesh/files", "send")).await.unwrap();
    let mut answers = Vec::new();
    let _ = timeout(PATIENCE, answer.read_to_end(&mut answers)).await.unwrap();
    assert!(answers.is_empty(), "{answers:?}");
    timeout(PATIENCE, link.closed()).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    assert!(a.online().await.is_empty());
}

/// Those who only hold connections open do not keep out somebody with an invitation.
#[tokio::test(flavor = "multi_thread")]
async fn strangers_make_room() {
    let (a, b) = tokio::join!(Computer::new(""), Computer::new(""));
    a.create("home", "a").await;
    let code = a.invite().await;
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..70 {
        let to = a.address();
        all.spawn(async move {
            let end = Endpoint::builder().protocol(b"plymesh-client/1").start().unwrap();
            let link = timeout(PATIENCE, end.connect(to, b"plymesh-client/1")).await;
            (end, link.map(Result::ok))
        });
    }
    let kept = all.join_all().await;
    assert!(kept.iter().filter(|(_, link)| matches!(link, Ok(Some(_)))).count() > 64);
    // Earlier than they are sent away.
    timeout(Duration::from_secs(4), b.join(&code, "b")).await.unwrap().unwrap();
}

/// Names of members end with that of the network, which is not always welcome.
#[tokio::test(flavor = "multi_thread")]
async fn networks_can_have_another_name_here() {
    let (a, b) = tokio::join!(Computer::new(""), Computer::new(""));
    a.create("home", "a").await;
    let code = a.invite().await;
    let join = |name: &str| {
        let (code, computer) = (code.clone(), Some("b".into()));
        b.ask(Command::Join { code, computer, name: Some(name.into()) })
    };
    assert!(join("not a name").await.unwrap_err().contains("not a name"));
    assert_eq!(join("office").await.unwrap().text.unwrap(), "b.office");
    tokio::join!(a.sees(&["b.home"]), b.sees(&["a.office"]));
    assert!(join("office").await.unwrap_err().contains("already"));
}

/// A relay in a thread of its own.
struct Relay {
    dir: TempDir,
    listen: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Relay {
    fn new(settings: &str) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = listener.local_addr().unwrap();
        drop(listener);
        let mut this = Self { dir: TempDir::new(), listen, stop: None, thread: None };
        this.start(settings);
        this
    }

    fn start(&mut self, settings: &str) {
        let path = self.dir.0.join("relay.toml");
        let text = format!("state_dir = 'state'\nlisten = ['{}']\n{settings}", self.listen);
        fs::write(&path, text).unwrap();
        let config = plymesh_relay::config::Config::load(&path).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let (started, is_started) = std::sync::mpsc::channel();
        self.stop = Some(stop);
        self.thread = Some(std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async move {
                let server = Server::new(&config).unwrap();
                started.send(()).unwrap();
                server.run(async { drop(stopped.await) }).await;
            });
        }));
        is_started.recv().unwrap();
    }

    fn address(&self) -> String {
        let key = StateDir::open(&self.dir.0.join("state")).unwrap().key().unwrap();
        format!("{}@{}", key.node_id(), self.listen)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        drop(self.stop.take());
        let _ = self.thread.take().map(std::thread::JoinHandle::join);
    }
}

/// Nothing goes directly, so that the relay is all that the computers have.
const ONLY: &str = "relay_only = true\n";

#[tokio::test(flavor = "multi_thread")]
async fn invitations_contain_the_token_of_the_relay() {
    let token = "secret-of-the-relay-0123456789abcdef";
    let relay = Relay::new(&format!("[access]\ntokens = ['{token}']"));
    let config = format!("{ONLY}[[relay]]\naddress = '{}'\ntoken = '{token}'", relay.address());
    let a = Computer::new(&config).await;
    a.create("home", "a").await;
    let [mut b, c] = add_two(&a, ONLY).await;
    transfer(&b, &c, "c").await;
    // It was saved.
    b.stop().await;
    b.start().await;
    b.sees(&["a.home", "c.home"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn relays_are_blamed_if_they_are_the_problem() {
    let token = "secret-of-the-relay-0123456789abcdef";
    let relay = Relay::new(&format!("[access]\ntokens = ['{token}']"));
    let config = format!("{ONLY}[[relay]]\naddress = '{}'\ntoken = '{token}'", relay.address());
    let a = Computer::new(&config).await;
    a.create("home", "a").await;
    let code = a.invite().await;
    let b = Computer::new(ONLY).await;
    drop(relay);
    let error = b.join(&code, "b").await.unwrap_err();
    assert!(error.contains("no relay can be used") && error.contains("not answer"), "{error}");
    // It is not needed any more.
    assert!(b.ask(Command::Doctor).await.unwrap().relays.is_empty());
    let relays = a.ask(Command::Doctor).await.unwrap().relays;
    assert!(relays.len() == 1 && relays[0].error.is_some(), "{relays:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn relays_can_serve_a_network() {
    let relay = Relay::new("[access]\ntokens = ['secret-of-the-relay-0123456789abcdef']");
    let address = relay.address();
    let config = format!("{ONLY}[[relay]]\naddress = '{address}'\nnetwork = 'home'");
    // The configuration may be there before the network.
    let a = Computer::new(&config).await;
    let id = a.create("home", "a").await;
    let error = a.ask(Command::Invite { network: None, minutes: 5 }).await.unwrap_err();
    assert!(error.contains("relay 127.0.0.1"), "{error}");

    let mut relay = relay;
    drop(relay.stop.take());
    relay.thread.take().unwrap().join().unwrap();
    relay.start(&format!("[[network]]\nid = '{id}'"));
    let end = Instant::now() + 2 * PATIENCE;
    while let Err(e) = a.ask(Command::Invite { network: None, minutes: 5 }).await {
        assert!(Instant::now() < end, "{e}");
    }
    let [b, c] = add_two(&a, ONLY).await;
    transfer(&c, &b, "b").await;

    a.remove("c").await.unwrap();
    let soon = Duration::from_secs(5);
    tokio::join!(
        a.sees_within(&["b.home"], soon),
        b.sees_within(&["a.home"], soon),
        c.sees_within(&[], soon)
    );
    assert!(c.network().await.is_removed);
    // The invitation is only good for reaching the computer that manages the network.
    let d = Computer::new(ONLY).await;
    d.join(&a.invite().await, "d").await.unwrap();
    d.sees(&["a.home", "b.home"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn subnets_need_an_agreement() {
    let mut a = Computer::new("").await;
    a.create("home", "a").await;
    // Only this one uses something.
    let (interfaces, _others) = unbounded_channel();
    let new = (Computer::new(""), Computer::with("", Interfaces::Memory(interfaces)));
    let (mut b, mut c) = tokio::join!(new.0, new.1);
    b.join(&a.invite().await, "b").await.unwrap();
    c.join(&a.invite().await, "c").await.unwrap();
    let lan = "192.168.77.0/24";
    for (wrong, why) in [
        ("192.168.77.5/24", "its network is 192.168.77.0/24"),
        ("127.0.0.0/8", "not a local network"),
        ("0.0.0.0/0", "not a local network"),
        ("nas", "not a local network"),
    ] {
        assert!(b.offer(wrong, false).await.unwrap_err().contains(why), "{wrong}");
    }
    let own = b.network().await.members[0].addresses[0].clone();
    assert!(b.offer(&format!("{own}/32"), false).await.unwrap_err().contains("itself"));
    // Nobody can agree to something that was not offered, and only one computer can.
    assert!(a.approve("b", lan, false).await.is_err());
    b.offer(lan, false).await.unwrap();
    assert!(b.approve("b", lan, false).await.is_err());
    a.sees_route("requested", |r| r.len() == 1 && !r[0].is_approved && r[0].member == "b").await;
    // Others do not even hear of it.
    assert!(c.network().await.routes.is_empty());
    assert!(c.use_subnet(lan, false).await.unwrap_err().contains("nobody offers"));
    a.approve("b", lan, false).await.unwrap();
    c.sees_route("approved", |r| r.len() == 1 && r[0].is_approved && !r[0].is_used).await;
    c.use_subnet(lan, false).await.unwrap();
    assert!(a.use_subnet(lan, false).await.unwrap_err().contains("needs a virtual interface"));

    // The one who manages the network does not have to ask. Then there is a choice.
    a.offer(lan, false).await.unwrap();
    c.sees_route("offered twice", |r| r.iter().filter(|r| r.is_approved).count() == 2).await;
    assert!(c.use_subnet(lan, false).await.unwrap_err().contains("--through"));
    let used = |r: &[RouteStatus], member: &str| {
        let mut all = r.iter().filter(|r| r.is_used);
        all.next().is_some_and(|r| r.member == member && r.is_approved) && all.next().is_none()
    };
    c.sees_route("used", |r| used(r, "b")).await;

    // Everybody remembers this.
    tokio::join!(a.stop(), b.stop(), c.stop());
    tokio::join!(a.start(), b.start(), c.start());
    c.sees(&["a.home", "b.home"]).await;
    c.sees_route("still used", |r| r.len() == 2 && used(r, "b")).await;
    b.sees_route("still offered", |r| r.iter().any(|r| r.is_own && r.is_approved)).await;

    // While the others are away, one of them changes its mind.
    a.stop().await;
    b.offer(lan, true).await.unwrap();
    a.start().await;
    c.sees_route("withdrawn", |r| r.iter().any(|r| r.is_used && !r.is_approved)).await;
    c.use_subnet(lan, true).await.unwrap();
    assert!(c.use_subnet(lan, true).await.is_err());
    c.sees_route("one left", |r| r.len() == 1 && r[0].member == "a" && !r[0].is_used).await;
    // It may offer it again, but that needs a new agreement.
    b.offer(lan, false).await.unwrap();
    a.sees_route("requested again", |r| r.iter().any(|r| !r.is_approved)).await;
}

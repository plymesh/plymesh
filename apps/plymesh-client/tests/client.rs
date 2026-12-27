//! Clients with applications, in one process but with the sockets of the system.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use plymesh_client::client::{Client, Local};
use plymesh_client::config::Config;
use plymesh_client::files::{self, Received};
use plymesh_client::forward;
use plymesh_client_commands::own::Own;
use plymesh_client_commands::{Command, Reply};
use plymesh_local::{
    App, Code, Entry, Event, Hello, Kind, Refused, Stream, read_datagram, write_datagram,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

const APP: &str = "example.com/test";
const PATIENCE: Duration = Duration::from_secs(20);

type Events = mpsc::UnboundedReceiver<Event>;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("plymesh-ct-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A computer with a client.
struct Computer {
    dir: TempDir,
    local: Local,
    client: Option<Client>,
}

impl Computer {
    async fn new(local: Local) -> Self {
        let mut this = Self { dir: TempDir::new(), local, client: None };
        this.start().await;
        this
    }

    async fn start(&mut self) {
        let started = Client::start(&self.dir.0, &Config::default(), self.local.clone()).await;
        self.client = Some(started.unwrap());
    }

    fn own(&self) -> Own {
        Own::load(&self.dir.0).unwrap()
    }

    fn entry(&self) -> Entry {
        Entry::load(&self.dir.0).unwrap()
    }

    fn address(&self) -> String {
        self.client.as_ref().unwrap().address().to_string()
    }

    async fn ask(&self, command: Command) -> Reply {
        self.own().ask(command).await.unwrap()
    }

    async fn allow(&self, peer: &str, is_allowed: bool) {
        self.ask(Command::Allow { app: APP.into(), peer: peer.into(), is_allowed }).await;
    }

    /// Starts the application, and approves it as the user.
    async fn app(&self) -> (App, Events, String) {
        let (entry, own) = (self.entry(), self.own());
        let hello = Hello { app: APP.into(), ..Hello::default() };
        let (sender, asked) = tokio::sync::oneshot::channel();
        let approve = async {
            asked.await.unwrap();
            own.ask(Command::Approve { app: APP.into() }).await.unwrap();
        };
        let start = App::start(&entry, hello, || sender.send(()).unwrap());
        let (started, ()) = tokio::join!(start, approve);
        let (app, events) = started.unwrap();
        let token = app.welcome().token.clone().unwrap();
        (app, events, token)
    }
}

/// Two that know each other, as `a` and `b`.
async fn pair(local: Local) -> (Computer, Computer) {
    let (a, b) = tokio::join!(Computer::new(local.clone()), Computer::new(local));
    a.ask(Command::AddPeer { name: "b".into(), address: b.address() }).await;
    b.ask(Command::AddPeer { name: "a".into(), address: a.address() }).await;
    (a, b)
}

async fn next(events: &mut Events) -> Event {
    timeout(PATIENCE, events.recv()).await.expect("nothing happens").expect("the client stopped")
}

async fn next_stream(events: &mut Events) -> String {
    match next(events).await {
        Event::Stream { ticket, name, .. } if name == "x" => ticket,
        other => panic!("{other:?}"),
    }
}

/// With the application on both, which can be reached on `b` under the name `x`.
struct Apps {
    a: Computer,
    b: Computer,
    on_a: App,
    events_a: Events,
    on_b: App,
    events_b: Events,
}

impl Apps {
    async fn new(local: Local, kind: Kind) -> Self {
        let (a, b) = pair(local).await;
        let ((on_a, events_a, _), (on_b, events_b, _)) = tokio::join!(a.app(), b.app());
        b.allow("a", true).await;
        on_b.accept("x", kind).await.unwrap();
        Self { a, b, on_a, events_a, on_b, events_b }
    }

    /// A stream from `a` to `b`.
    async fn stream(&mut self, kind: Kind) -> (Stream, Stream) {
        let accept = async {
            let ticket = next_stream(&mut self.events_b).await;
            self.on_b.open(&ticket).await.unwrap()
        };
        let (from, to) = tokio::join!(self.on_a.connect("b", "x", kind), accept);
        (from.unwrap(), to)
    }
}

fn both() -> Vec<Local> {
    if cfg!(unix) { vec![Local::Usual, Local::Tcp] } else { vec![Local::Tcp] }
}

async fn read_all(stream: &mut Stream) -> Vec<u8> {
    let mut all = Vec::new();
    timeout(PATIENCE, stream.read_to_end(&mut all)).await.expect("no end").unwrap();
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn applications_exchange_data() {
    for local in both() {
        let mut apps = Apps::new(local, Kind::Stream).await;
        let (mut a, mut b) = apps.stream(Kind::Stream).await;
        // More than fits into all buffers, in one direction after the other.
        let data: Vec<u8> = (0..5_000_000_u32).map(|i| (i % 251) as u8).collect();
        let (_, received) = tokio::join!(
            async {
                a.write_all(&data).await.unwrap();
                a.shutdown().await.unwrap();
            },
            read_all(&mut b)
        );
        assert!(received == data);
        b.write_all(b"thanks").await.unwrap();
        b.shutdown().await.unwrap();
        assert_eq!(read_all(&mut a).await, b"thanks");
        apps.on_a.check_end(a.ticket()).await.unwrap();
        apps.on_b.check_end(b.ticket()).await.unwrap();

        // Data that was written last arrives although the application is gone.
        let (mut a, mut b) = apps.stream(Kind::Stream).await;
        a.write_all(b"bye").await.unwrap();
        drop((a, apps.on_a));
        assert_eq!(read_all(&mut b).await, b"bye");
    }
}

async fn receive_one(stream: &mut Stream) -> Option<Vec<u8>> {
    timeout(PATIENCE, read_datagram(stream)).await.expect("nothing arrives").unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn datagrams_have_their_own_streams() {
    let mut apps = Apps::new(Local::Usual, Kind::Datagrams).await;
    // Another kind than what is accepted.
    let e = apps.on_a.connect("b", "x", Kind::Stream).await.unwrap_err();
    assert_eq!(Refused::code_of(&e), Some(Code::Unavailable));
    let (mut a1, mut b1) = apps.stream(Kind::Datagrams).await;
    let (mut a2, mut b2) = apps.stream(Kind::Datagrams).await;
    let largest = vec![7; apps.on_a.welcome().max_datagram];
    // Too large ones get lost, and nothing else.
    for data in [&b"one"[..], &vec![1; largest.len() + 1], &largest, b""] {
        write_datagram(&mut a1, data).await.unwrap();
        sleep(Duration::from_millis(50)).await;
    }
    write_datagram(&mut a2, b"two").await.unwrap();
    write_datagram(&mut b2, b"back").await.unwrap();
    for expected in [&b"one"[..], &largest, b""] {
        assert_eq!(receive_one(&mut b1).await.unwrap(), expected);
    }
    assert_eq!(receive_one(&mut b2).await.unwrap(), b"two");
    assert_eq!(receive_one(&mut a2).await.unwrap(), b"back");
    // One side does not want them any more.
    a1.shutdown().await.unwrap();
    assert_eq!(receive_one(&mut b1).await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_permitted_by_default() {
    let (a, b) = pair(Local::Usual).await;
    let ((on_a, ..), (on_b, mut events_b, token)) = tokio::join!(a.app(), b.app());
    on_b.accept("x", Kind::Stream).await.unwrap();
    let connect = async |node: &str, name: &str| {
        let e = timeout(PATIENCE, on_a.connect(node, name, Kind::Stream)).await.unwrap();
        Refused::code_of(&e.unwrap_err()).unwrap()
    };
    // Not even that there is such an application.
    assert_eq!(connect("b", "x").await, Code::Denied);
    assert_eq!(connect("b", "y").await, Code::Denied);
    assert_eq!(connect("nobody", "x").await, Code::Invalid);
    b.allow("a", true).await;
    assert_eq!(connect("b", "y").await, Code::Unavailable);

    // Streams that run end with the permission.
    let accept = async {
        let ticket = next_stream(&mut events_b).await;
        on_b.open(&ticket).await.unwrap()
    };
    let (stream, _on_b) = tokio::join!(on_a.connect("b", "x", Kind::Stream), accept);
    let mut stream = stream.unwrap();
    b.allow("a", false).await;
    assert_eq!(read_all(&mut stream).await, b"");
    let e = on_a.check_end(stream.ticket()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ConnectionReset);
    assert_eq!(connect("b", "x").await, Code::Denied);

    // Another program with the name of the application has to be approved, and then the first
    // one is cut off, and nobody can reach the new one.
    b.allow("a", true).await;
    let (second, _events, new_token) = b.app().await;
    assert_ne!(token, new_token);
    assert!(timeout(PATIENCE, events_b.recv()).await.unwrap().is_none());
    second.accept("x", Kind::Stream).await.unwrap();
    assert_eq!(connect("b", "x").await, Code::Denied);
    // The token is enough from now on.
    let hello = Hello { app: APP.into(), token: Some(new_token), ..Hello::default() };
    let never = || panic!("this was approved");
    let (_third, _events) = App::start(&b.entry(), hello, never).await.unwrap();

    b.ask(Command::RemoveApp { app: APP.into() }).await;
    assert!(second.peers().await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn applications_see_who_is_there() {
    let (a, mut b) = pair(Local::Usual).await;
    let (app, mut events, token) = a.app().await;
    app.peers().await.unwrap();
    let mut wait = async |online: bool, removed: bool| {
        loop {
            match next(&mut events).await {
                Event::Peer(p) if p.name == "b" && (p.online, p.removed) == (online, removed) => {
                    return;
                }
                Event::Peer(_) => {}
                other => panic!("{other:?}"),
            }
        }
    };
    // It may have been there before.
    if !app.peers().await.unwrap()[0].online {
        wait(true, false).await;
    }
    b.client.take().unwrap().stop().await;
    wait(false, false).await;
    let e = Entry::load(&b.dir.0).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotFound);
    b.start().await;
    wait(true, false).await;
    a.ask(Command::RemovePeer { name: "b".into() }).await;
    wait(false, true).await;
    assert!(app.peers().await.unwrap().is_empty());

    // `b` still knows `a`, but is a stranger there.
    sleep(Duration::from_secs(1)).await;
    let status = b.ask(Command::Status).await;
    assert!(status.peers[0].route.is_none(), "{status:?}");
    assert!(!token.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn both_sides_learn_how_a_stream_ends() {
    let mut apps = Apps::new(Local::Usual, Kind::Stream).await;
    let closed = |ticket: &str, code| Event::Closed { ticket: ticket.into(), code };
    // Given up while it runs.
    let (mut a, b) = apps.stream(Kind::Stream).await;
    a.write_all(b"half of").await.unwrap();
    apps.on_a.reset(a.ticket(), 7).await.unwrap();
    assert_eq!(next(&mut apps.events_b).await, closed(b.ticket(), Some(7)));
    // Not every system calls it a proper end if something was not read yet.
    match timeout(PATIENCE, a.read(&mut [0])).await.expect("no end") {
        Ok(len) => assert_eq!(len, 0),
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
    }
    // That was wanted.
    apps.on_a.check_end(a.ticket()).await.unwrap();

    // Refused.
    let refuse = async {
        let ticket = next_stream(&mut apps.events_b).await;
        apps.on_b.reset(&ticket, 9).await.unwrap();
        ticket
    };
    let (a, ticket) = tokio::join!(apps.on_a.connect("b", "x", Kind::Stream), refuse);
    let e = a.unwrap_err();
    let refused: &Refused = e.get_ref().unwrap().downcast_ref().unwrap();
    assert_eq!((refused.code, refused.reset), (Code::Reset, Some(9)));
    assert!(apps.on_b.open(&ticket).await.is_err());

    // Nobody reads any more, and what was written gets lost. But the answer arrives.
    let (mut a, mut b) = apps.stream(Kind::Stream).await;
    b.write_all(b"no thanks").await.unwrap();
    drop(b);
    let write = async {
        // It must not wait forever.
        for _ in 0..200 {
            if a.write_all(&[0; 100_000]).await.is_err() {
                break;
            }
        }
    };
    timeout(PATIENCE, write).await.unwrap();
    let mut answer = [0; 9];
    a.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"no thanks");
    drop(a);
    assert!(matches!(next(&mut apps.events_a).await, Event::Closed { code: Some(0), .. }));

    // The other computer is gone.
    let (mut a, _b) = apps.stream(Kind::Stream).await;
    apps.b.client.take().unwrap().stop().await;
    assert_eq!(read_all(&mut a).await, b"");
    let e = apps.on_a.check_end(a.ticket()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
    drop(apps.a);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broken_application_disturbs_nobody() {
    for local in both() {
        let mut apps = Apps::new(local, Kind::Stream).await;
        let entry = apps.b.entry();
        let secret = &entry.secret;
        let answer = async |text: &str| {
            let mut stream = entry.connect().await.unwrap();
            // The client may close while we still write.
            let _ = stream.write_all(text.as_bytes()).await;
            let _ = stream.shutdown().await;
            let mut out = String::new();
            let _ = timeout(PATIENCE, stream.read_to_string(&mut out)).await.expect("no end");
            out
        };
        for (line, expected) in [
            ("GET / HTTP/1.1\r\n\r\n", "invalid"),
            ("{}\n", "invalid"),
            (r#"{"id":3,"do":"open","ticket":"x"}"#, ""),
            ("{\"id\":3,\"do\":\"open\",\"ticket\":\"x\"}\n", "\"id\":3"),
            ("{\"do\":\"hello\",\"secret\":\"x\",\"app\":\"a/b\"}\n", "denied"),
            ("{\"do\":\"admin\",\"own\":\"x\",\"command\":\"status\"}\n", "not permitted"),
            ("{\"do\":\"peers\"}\n", "invalid"),
        ] {
            let out = answer(line).await;
            assert!(
                out.contains(expected) && out.is_empty() == expected.is_empty(),
                "{line} {out}"
            );
        }
        for (app, more, expected) in [
            ("test", "", "invalid"),
            ("plymesh/forward", "", "denied"),
            ("plymesh/forward", r#","own":"x""#, "denied"),
        ] {
            let hello =
                format!("{{\"do\":\"hello\",\"secret\":\"{secret}\",\"app\":\"{app}\"{more}}}\n");
            let out = answer(&hello).await;
            assert!(out.contains(expected), "{hello} {out}");
        }
        let long = "x".repeat(1_000_000);
        assert_eq!(answer(&long).await, "");

        // The user does not know why it asks, and it goes away.
        let waits = format!("{{\"do\":\"hello\",\"secret\":\"{secret}\",\"app\":\"a/b\"}}\n");
        assert!(answer(&waits).await.contains("approval"));
        assert!(apps.b.ask(Command::Status).await.apps.iter().all(|a| !a.is_waiting));

        let (mut a, mut b) = apps.stream(Kind::Stream).await;
        a.write_all(b"still there").await.unwrap();
        a.shutdown().await.unwrap();
        assert_eq!(read_all(&mut b).await, b"still there");

        // Streams that it does not take do not wait forever, and its names are free again.
        drop(apps.on_b);
        let e = timeout(PATIENCE, apps.on_a.connect("b", "x", Kind::Stream)).await.unwrap();
        assert_eq!(Refused::code_of(&e.unwrap_err()), Some(Code::Unavailable));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn services_are_reachable_through_a_local_port() {
    let (a, b) = pair(Local::Usual).await;
    let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = service.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = service.accept().await.unwrap();
            tokio::spawn(async move {
                let mut question = Vec::new();
                s.read_to_end(&mut question).await.unwrap();
                if question == b"crash" {
                    s.write_all(b"half").await.unwrap();
                    s.set_zero_linger().unwrap();
                    return;
                }
                question.reverse();
                s.write_all(&question).await.unwrap();
            });
        }
    });
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let services =
        vec![format!("web={target}").parse().unwrap(), format!("off={closed}").parse().unwrap()];
    let own = b.own();
    let (_, end) = forward::share(&own, services, vec!["a".into()].into()).await.unwrap();
    tokio::spawn(end);

    let open = async |name: &str| {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let end = forward::forward(&a.own(), listener, "b".into(), name.into()).await.unwrap();
        tokio::spawn(end);
        addr
    };
    let ask = async |addr, question: &[u8]| {
        // If it is reset at once, this may already fail.
        let mut s = TcpStream::connect(addr).await?;
        s.write_all(question).await?;
        s.shutdown().await?;
        let mut out = Vec::new();
        timeout(PATIENCE, s.read_to_end(&mut out)).await.expect("no end")?;
        Ok::<_, std::io::Error>(out)
    };
    let web = open("web").await;
    let (one, two) = tokio::join!(ask(web, b"abc"), ask(web, b"12"));
    assert_eq!((one.unwrap(), two.unwrap()), (b"cba".to_vec(), b"21".to_vec()));
    let large: Vec<u8> = (0..3_000_000_u32).map(|i| (i % 253) as u8).collect();
    let reversed: Vec<u8> = large.iter().rev().copied().collect();
    assert!(ask(web, &large).await.unwrap() == reversed);
    // These must not look like a complete answer.
    ask(web, b"crash").await.unwrap_err();
    ask(open("off").await, b"").await.unwrap_err();
    ask(open("unknown").await, b"").await.unwrap_err();

    // The other direction was not permitted.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let end = forward::forward(&b.own(), listener, "a".into(), "web".into()).await.unwrap();
    tokio::spawn(end);
    ask(addr, b"").await.unwrap_err();
}

/// Without a relay, others only have the address of the last time.
#[tokio::test(flavor = "multi_thread")]
async fn both_find_each_other_after_a_restart() {
    let (mut a, mut b) = pair(Local::Usual).await;
    let port = |address: &str| address.rsplit_once(':').unwrap().1.to_owned();
    let before = port(&b.address());
    tokio::join!(a.client.take().unwrap().stop(), b.client.take().unwrap().stop());
    tokio::join!(a.start(), b.start());
    assert_eq!(port(&b.address()), before);
    let wait = async {
        while a.ask(Command::Status).await.peers[0].route.is_none() {
            sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(PATIENCE, wait).await.unwrap();

    // Someone else has taken the port.
    b.client.take().unwrap().stop().await;
    let local: std::net::SocketAddr = ([0, 0, 0, 0], before.parse().unwrap()).into();
    let _other = std::net::UdpSocket::bind(local);
    b.start().await;
    timeout(PATIENCE, async {
        while a.ask(Command::Status).await.peers[0].route.is_none() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

async fn receive(c: &Computer, dir: &Path) -> mpsc::UnboundedReceiver<std::io::Result<Received>> {
    let (sender, files) = mpsc::unbounded_channel();
    let show = move |f| drop(sender.send(f));
    let (_, end) = files::receive(&c.own(), vec!["a".into()].into(), dir, show).await.unwrap();
    tokio::spawn(end);
    files
}

#[tokio::test(flavor = "multi_thread")]
async fn files_arrive_and_continue() {
    let (a, mut b) = pair(Local::Usual).await;
    let (from, to) = (TempDir::new(), TempDir::new());
    let small = from.0.join("small.txt");
    std::fs::write(&small, "hello").unwrap();
    let e = files::send(&a.own(), "b", &small).await.unwrap_err().to_string();
    assert!(e.contains("does not receive files"), "{e}");
    let mut files = receive(&b, &to.0).await;
    // Nothing gets overwritten.
    for name in ["small.txt", "small (1).txt"] {
        assert_eq!(files::send(&a.own(), "b", &small).await.unwrap(), name);
        let file = files.recv().await.unwrap().unwrap();
        let path = to.0.join(name);
        assert_eq!(std::fs::read(&path).unwrap(), b"hello");
        assert_eq!(file, Received { from: "a".into(), path, size: 5 });
    }
    let empty = from.0.join("empty");
    std::fs::write(&empty, "").unwrap();
    assert_eq!(files::send(&a.own(), "b", &empty).await.unwrap(), "empty");
    files.recv().await.unwrap().unwrap();
    assert!(files::send(&a.own(), "b", &from.0).await.is_err());

    // Large enough to interrupt it.
    let size = 100_000_000;
    let large = from.0.join("large.bin");
    let data: Vec<u8> = (0..size).map(|i: u32| (i % 249) as u8).collect();
    std::fs::write(&large, &data).unwrap();
    let own = a.own();
    let sending = tokio::spawn(async move { files::send(&own, "b", &large).await });
    let find_part = || {
        let all = std::fs::read_dir(&to.0).unwrap().map(|e| e.unwrap().path());
        all.into_iter().find(|p| p.extension().is_some_and(|e| e == "part"))
    };
    let wait = async {
        while find_part().is_none_or(|p| p.metadata().unwrap().len() < 1_000_000) {
            sleep(Duration::from_millis(2)).await;
        }
    };
    timeout(PATIENCE, wait).await.unwrap();
    b.client.take().unwrap().stop().await;
    let e = timeout(PATIENCE, files.recv()).await.unwrap().unwrap().unwrap_err();
    let part = find_part().unwrap();
    let there = part.metadata().unwrap().len();
    println!("{there} bytes before the interruption: {e}");
    assert!(there < u64::from(size));
    assert!(!sending.is_finished());
    // It has to use what is there, so this makes a difference.
    b.start().await;
    // The sender tries it before somebody receives files again, which is not the end.
    sleep(Duration::from_secs(2)).await;
    assert!(!sending.is_finished());
    let mut files = receive(&b, &to.0).await;
    assert_eq!(timeout(PATIENCE, sending).await.unwrap().unwrap().unwrap(), "large.bin");
    let file = files.recv().await.unwrap().unwrap();
    assert!(std::fs::read(file.path).unwrap() == data && find_part().is_none());

    // What is there belongs to another file.
    std::fs::write(&part, "something else").unwrap();
    let large = from.0.join("large.bin");
    assert_eq!(files::send(&a.own(), "b", &large).await.unwrap(), "large (1).bin");
    let file = files.recv().await.unwrap().unwrap();
    assert!(std::fs::read(file.path).unwrap() == data);
}

/// A client that runs as a service lets only some users in.
#[cfg(unix)]
#[tokio::test]
async fn services_have_users() {
    use std::os::unix::fs::MetadataExt;
    let (data, entry) = (TempDir::new(), TempDir::new());
    let user = std::fs::metadata(&entry.0).unwrap().uid();
    for (users, is_allowed) in [(vec![user], true), (vec![user + 1], user == 0)] {
        let local = Local::Service { directory: entry.0.clone(), users };
        let client = Client::start(&data.0, &Config::default(), local).await.unwrap();
        // The key is not where others can look.
        assert!(!entry.0.join("key").exists() && !data.0.join("local.json").exists());
        let result = Own::load(&entry.0).unwrap().ask(Command::Status).await;
        let error = result.err().map(|e| e.kind());
        let expected = (!is_allowed).then_some(std::io::ErrorKind::PermissionDenied);
        assert_eq!(error, expected);
        client.stop().await;
        assert!(Own::load(&entry.0).is_err());
    }
}

/// After a crash, somebody else may listen where the client was.
#[tokio::test]
async fn others_cannot_pretend_to_be_the_client() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = TempDir::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let entry = format!(r#"{{"address":"tcp:{}","secret":"x"}}"#, listener.local_addr().unwrap());
    std::fs::write(dir.0.join("local.json"), entry).unwrap();
    std::fs::write(dir.0.join("own"), "confidential").unwrap();
    let pretend = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut got = vec![0; 1000];
        let n = stream.read(&mut got).await.unwrap();
        stream.write_all(b"{\"proof\":\"00\"}\n").await.unwrap();
        got.truncate(n);
        let _ = stream.read_to_end(&mut got).await;
        String::from_utf8(got).unwrap()
    });
    let error = Own::load(&dir.0).unwrap().ask(Command::Status).await.err().unwrap();
    assert!(error.to_string().contains("another program"), "{error}");
    let got = pretend.await.unwrap();
    assert!(got.contains("prove") && !got.contains("confidential"), "{got}");
}

/// Those who have not said who they are cannot keep others from using the client.
#[tokio::test]
async fn long_lines_of_nobody_do_no_harm() {
    use tokio::io::AsyncWriteExt;
    let dir = TempDir::new();
    let client = Client::start(&dir.0, &Config::default(), Local::Tcp).await.unwrap();
    let entry = plymesh_local::Entry::load(&dir.0).unwrap();
    let mut open = Vec::new();
    for _ in 0..30 {
        let mut stream = entry.connect().await.unwrap();
        stream.write_all(&[b'x'; 70_000]).await.unwrap();
        open.push(stream);
    }
    Own::load(&dir.0).unwrap().ask(Command::Status).await.unwrap();
    client.stop().await;
}

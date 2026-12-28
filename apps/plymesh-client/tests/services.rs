//! Networks where a service of the operator decides who can join.

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command as Program, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::hmac;
use common::{Computer, Control, PATIENCE, TempDir};
use plymesh_client_commands::{Command, Progress, Reply};
use plymesh_control::commands as control;
use plymesh_control::events::{Action, By, Deed, Source};
use plymesh_control::network::KeyKind;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const SECRET: &str = "0123456789abcdef0123456789abcdef";

/// What an operator would write. It answers what the test wants.
struct Service {
    port: u16,
    state: Arc<Mutex<State>>,
}

/// Nothing is a failure.
type Answers = Box<dyn Fn(&Value) -> Option<Value> + Send>;

struct State {
    answer: Answers,
    requests: Vec<Value>,
}

impl Service {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = State { answer: Box::new(|_| None), requests: Vec::new() };
        let state = Arc::new(Mutex::new(state));
        let shared = state.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(answer(stream, shared.clone()));
            }
        });
        Self { port, state }
    }

    fn config(&self) -> String {
        config(self.port)
    }

    fn answers(&self, f: impl Fn(&Value) -> Option<Value> + Send + 'static) {
        self.state.lock().unwrap().answer = Box::new(f);
    }

    /// The questions of this kind so far.
    fn asked(&self, event: &str) -> Vec<Value> {
        let all = &self.state.lock().unwrap().requests;
        all.iter().filter(|r| r["event"] == event).cloned().collect()
    }

    async fn is_asked(&self, event: &str, count: usize) {
        let asked = async {
            while self.asked(event).len() < count {
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(PATIENCE, asked).await.expect("the service was not asked");
    }
}

fn config(port: u16) -> String {
    format!(
        "[[auth]]\nname = 'login'\nurl = 'http://127.0.0.1:{port}/plymesh'\nsecret = '{SECRET}'\n"
    )
}

async fn answer(mut stream: TcpStream, state: Arc<Mutex<State>>) {
    let mut request = Vec::new();
    let (head, body) = loop {
        if stream.read_buf(&mut request).await.unwrap_or(0) == 0 {
            return;
        }
        let text = str::from_utf8(&request).unwrap();
        let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
        let len = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap();
        if body.len() == len.parse::<usize>().unwrap() {
            break (head, body);
        }
    };
    let header = |name: &str| head.lines().find_map(|l| l.strip_prefix(name)).unwrap();
    assert_eq!(header("User-Agent: "), "plymesh-control");
    let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes());
    let signed = [header("Plymesh-Timestamp: "), body].concat();
    let tag = plymesh_system::files::unhex(header("Plymesh-Signature: ")).unwrap();
    hmac::verify(&key, signed.as_bytes(), &tag).expect("a wrong signature");
    let request: Value = serde_json::from_str(body).unwrap();
    assert_eq!((&request["version"], &request["network"]), (&json!(1), &json!("home")));
    let answer = {
        let mut state = state.lock().unwrap();
        let answer = (state.answer)(&request);
        state.requests.push(request);
        answer
    };
    let answer = match answer {
        None => "HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n".into(),
        Some(a) => {
            let a = a.to_string();
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{a}", a.len())
        }
    };
    let _ = stream.write_all(answer.as_bytes()).await;
}

fn kind() -> KeyKind {
    KeyKind { service: Some("login".into()), ..KeyKind::default() }
}

type Joining = (JoinHandle<Result<Reply, String>>, UnboundedReceiver<String>);

/// What the user hears while joining comes out of the channel.
fn join(computer: &Computer, code: &str, name: &str, credential: Option<&str>) -> Joining {
    let (own, code) = (computer.own(), code.to_owned());
    let (computer, credential) = (Some(name.to_owned()), credential.map(Into::into));
    let (told, notes) = unbounded_channel();
    let task = tokio::spawn(async move {
        let show = |p: &Progress| drop(told.send(p.to_string()));
        let command =
            Command::Join { code, computer, name: None, credential, deny_incoming: false };
        own.ask_with(command, show).await.map_err(|e| e.to_string())
    });
    (task, notes)
}

async fn end((task, _notes): Joining) -> Result<String, String> {
    timeout(PATIENCE, task).await.unwrap().unwrap().map(|r| r.text.unwrap())
}

async fn next(notes: &mut UnboundedReceiver<String>) -> String {
    timeout(PATIENCE, notes.recv()).await.unwrap().unwrap()
}

async fn services(control: &Control) -> Vec<(String, Option<String>)> {
    let services = control.ask(control::Command::Status).await.unwrap().services;
    services.into_iter().map(|s| (s.name, s.error)).collect()
}

/// While the control program is off, so that it asks about all members when it starts.
fn make_all_due(dir: &Path) {
    let network = fs::read_dir(dir.join("networks")).unwrap().next().unwrap().unwrap();
    let path = network.path().join("network.json");
    let mut saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for approval in saved["approvals"].as_object_mut().unwrap().values_mut() {
        approval["ask_at"] = json!(0);
    }
    fs::write(&path, saved.to_string()).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_decides_who_can_join() {
    let service = Service::new().await;
    let config = service.config();
    let (control, a, b) = tokio::join!(Control::new(&config), Computer::new(""), Computer::new(""));
    let other = KeyKind { service: Some("other".into()), ..KeyKind::default() };
    assert!(control.try_code(other).await.unwrap_err().contains("no service \"other\""));

    // The user hears at once if the service does not work. The key can be used later.
    let create = || control::Command::CreateKey { network: "home".into(), kind: kind() };
    let reply = control.ask(create()).await.unwrap();
    assert!(reply.notes.iter().any(|n| n.text.contains("status 500")), "{:?}", reply.notes);
    assert_eq!(services(&control).await, [("login".into(), Some("status 500".into()))]);
    service.answers(|_| Some(json!({})));
    let reply = control.ask(create()).await.unwrap();
    assert!(!reply.notes.iter().any(|n| n.text.contains("service")), "{:?}", reply.notes);
    assert_eq!(services(&control).await, [("login".into(), None)]);
    let code = reply.text.unwrap();

    // The reason gets to the user.
    service.answers(|_| Some(json!({"allow": false, "reason": "账号已停用"})));
    let error = end(join(&a, &code, "a", Some("wrong"))).await.unwrap_err();
    assert!(error.contains("not let in: 账号已停用"), "{error}");
    let node = a.address().node.to_string();
    let expected = json!({"version": 1, "event": "join", "network": "home", "node": node,
        "computer": "a", "credential": "wrong"});
    assert_eq!(service.asked("join"), [expected]);

    // First it does not answer, and then the user has to log in.
    service.answers(|_| None);
    let mut joining = join(&a, &code, "a", None);
    let note = next(&mut joining.1).await;
    assert!(note.contains("does not answer"), "{note}");
    let url = "https://login.example.com/1";
    service.answers(move |_| Some(json!({"wait": true, "url": url, "text": "please log in"})));
    assert_eq!(next(&mut joining.1).await, format!("please log in: {url}"));
    let count = service.asked("join").len();
    service.is_asked("join", count + 2).await;
    assert!(control.status().await.members.is_empty() && !joining.0.is_finished());
    assert!(joining.1.try_recv().is_err(), "the same again");
    service.answers(|r| {
        assert!(r.get("credential").is_none_or(|c| c == "right"));
        Some(json!({"allow": true, "user": "ann", "name": "Ann's box", "valid_seconds": 600}))
    });
    assert_eq!(end(joining).await.unwrap(), "ann-s-box.home");
    assert_eq!(end(join(&b, &code, "b", Some("right"))).await.unwrap(), "ann-s-box-2.home");
    tokio::join!(a.sees(&["ann-s-box-2.home"]), b.sees(&["ann-s-box.home"]));
    let status = control.status().await;
    assert!(status.members.iter().all(|m| m.user.as_deref() == Some("ann")));
    let used = status.keys.iter().find(|k| k.uses > 0).unwrap();
    assert_eq!((used.uses, used.service.as_deref()), (2, Some("login")));
    let last = control.events().await.pop().unwrap();
    assert_eq!(last.by, By::new(Source::Service, "login"));
    let expected = Deed::new(Action::MemberJoined).object("ann-s-box-2").detail(Some("ann"));
    assert_eq!(last.deed, expected.node(b.address().node));

    // Without the key, nobody has to be asked.
    let count = service.asked("join").len();
    control.remove("ann-s-box-2").await.unwrap();
    let network = "home".to_owned();
    control.ask(control::Command::RemoveKey { network, id: used.id.clone() }).await.unwrap();
    assert!(end(join(&b, &code, "b", None)).await.unwrap_err().contains("has ended"));
    assert_eq!(service.asked("join").len(), count);
}

#[tokio::test(flavor = "multi_thread")]
async fn members_stay_while_the_service_is_down() {
    let service = Service::new().await;
    let config = service.config();
    let (mut control, a, b, c) = tokio::join!(
        Control::new(&config),
        Computer::new(""),
        Computer::new(""),
        Computer::new("")
    );
    service.answers(|r| Some(json!({"allow": true, "user": r["computer"]})));
    let code = control.try_code(kind()).await.unwrap();
    for (computer, name) in [(&a, "a"), (&b, "b")] {
        assert_eq!(end(join(computer, &code, name, None)).await.unwrap(), format!("{name}.home"));
    }
    // Nobody asks about this one.
    assert_eq!(c.join(&control.code().await, "c").await.unwrap(), "c.home");
    a.sees(&["b.home", "c.home"]).await;

    service.answers(|_| None);
    control.stop().await;
    make_all_due(&control.dir.0);
    control.start().await;
    service.is_asked("renew", 1).await;
    control.sees("all of them", |n| n.members.iter().all(|m| m.route.is_some())).await;
    assert_eq!(services(&control).await, [("login".into(), Some("status 500".into()))]);
    let all = control.status().await.members;
    assert_eq!(all.len(), 3);
    tokio::join!(
        a.sees(&["b.home", "c.home"]),
        b.sees(&["a.home", "c.home"]),
        c.sees(&["a.home", "b.home"])
    );
    // Even if somebody forgets to configure it.
    control.stop().await;
    fs::write(control.dir.0.join("config.toml"), "").unwrap();
    control.start().await;
    let known = services(&control).await;
    assert!(known.len() == 1 && known[0].1.as_ref().unwrap().contains("no [[auth]]"), "{known:?}");
    assert_eq!(control.status().await.members.len(), 3);

    // Only a clear answer removes somebody.
    control.stop().await;
    fs::write(control.dir.0.join("config.toml"), &config).unwrap();
    service.answers(|r| Some(json!({"allow": r["user"] != "b", "reason": "they have left"})));
    let count = service.asked("renew").len();
    control.start().await;
    service.is_asked("renew", count + 2).await;
    tokio::join!(a.sees(&["c.home"]), b.sees(&[]), c.sees(&["a.home"]));
    assert!(b.network().await.is_removed);
    let last = control.events().await.pop().unwrap();
    let deed = Deed::new(Action::MemberRemoved).object("b").detail(Some("b"));
    assert_eq!((last.by.source, last.deed), (Source::Service, deed.node(b.address().node)));
    let users = service.asked("renew").into_iter().map(|r| r["user"].clone());
    assert!(users.clone().any(|u| u == "a") && users.clone().all(|u| u == "a" || u == "b"));
    // Nobody is asked about again so soon.
    control.stop().await;
    let count = service.asked("renew").len();
    control.start().await;
    control.sees("both of them", |n| n.members.iter().all(|m| m.route.is_some())).await;
    assert_eq!(service.asked("renew").len(), count);
}

/// Not the one of the Windows store, which only opens the store.
fn python() -> Option<String> {
    let names = [std::env::var("PYTHON").unwrap_or_default(), "python3".into(), "python".into()];
    names.into_iter().filter(|n| !n.is_empty()).find(|name| {
        let out = Program::new(name).args(["-c", "print(6 * 7)"]).output();
        out.is_ok_and(|o| o.stdout.starts_with(b"42"))
    })
}

struct Example {
    python: String,
    dir: TempDir,
    port: u16,
    child: Option<Child>,
}

impl Drop for Example {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Example {
    fn program(&self, args: &[&str]) -> Program {
        let path = Path::new("../../examples/access-login/service.py").canonicalize().unwrap();
        let mut program = Program::new(&self.python);
        program.arg("-B").arg(path).args(args).current_dir(&self.dir.0);
        let listen = format!("127.0.0.1:{}", self.port);
        program.env("SECRET", SECRET).env("LISTEN", listen);
        program.stdin(Stdio::piped()).stdout(Stdio::piped());
        program
    }

    fn run(&self, args: &[&str], input: &str) {
        let mut child = self.program(args).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        assert!(child.wait().unwrap().success());
    }

    fn start(&mut self) {
        let mut child = self.program(&[]).spawn().unwrap();
        let mut line = String::new();
        let mut lines = BufReader::new(child.stdout.take().unwrap());
        self.child = Some(child);
        lines.read_line(&mut line).unwrap();
        assert!(line.starts_with("listening"), "{line}");
        // It must be able to write more.
        std::thread::spawn(move || std::io::copy(&mut lines, &mut std::io::sink()));
    }

    /// Like a browser. Returns the status line with the headers, and the page.
    async fn open(&self, path: &str, form: Option<&str>) -> (String, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let method = if form.is_some() { "POST" } else { "GET" };
        let form = form.unwrap_or_default();
        let request =
            format!("{method} {path} HTTP/1.0\r\nContent-Length: {}\r\n\r\n{form}", form.len());
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        timeout(PATIENCE, stream.read_to_string(&mut answer)).await.unwrap().unwrap();
        let (head, page) = answer.split_once("\r\n\r\n").unwrap();
        (head.into(), page.into())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_example_works() {
    let Some(python) = python() else {
        // CI has it.
        assert!(std::env::var_os("CI").is_none(), "there is no Python");
        eprintln!("skipped, because there is no Python");
        return;
    };
    let port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let mut example = Example { python, dir: TempDir::new(), port, child: None };
    example.run(&["add", "ann"], "correct horse\n");
    example.start();

    let config = config(port);
    let (mut control, a) = tokio::join!(Control::new(&config), Computer::new(""));
    let create = control::Command::CreateKey { network: "home".into(), kind: kind() };
    let reply = control.ask(create).await.unwrap();
    assert!(!reply.notes.iter().any(|n| n.text.contains("service")), "{:?}", reply.notes);
    let code = reply.text.unwrap();

    let mut joining = join(&a, &code, "<b>laptop", None);
    let note = next(&mut joining.1).await;
    let start = format!("log in to continue: http://127.0.0.1:{port}");
    let path = note.strip_prefix(&start).unwrap_or_else(|| panic!("{note}")).to_owned();
    let (head, page) = example.open(&path, None).await;
    assert!(head.contains(" 200 ") && head.contains("frame-ancestors 'none'"), "{head}");
    let node = a.address().node.to_string();
    assert!(page.contains(&node[..12]) && page.contains("&lt;b&gt;laptop"), "{page}");
    for wrong in ["user=ann&password=wrong", "user=bob&password=correct+horse", "x"] {
        let (_, page) = example.open(&path, Some(wrong)).await;
        assert!(page.contains("is wrong"), "{page}");
    }
    assert!(example.open("/login/x", None).await.0.contains(" 404 "));
    // Without the signature.
    let forged = r#"{"event":"join","node":"x","network":"home","computer":"x"}"#;
    assert!(example.open("/plymesh", Some(forged)).await.0.contains(" 403 "));
    assert!(control.status().await.members.is_empty());
    let (_, page) = example.open(&path, Some("user=ann&password=correct+horse")).await;
    assert!(page.contains("Done"), "{page}");
    assert_eq!(end(joining).await.unwrap(), "b-laptop.home");
    assert_eq!(control.status().await.members[0].user.as_deref(), Some("ann"));

    // The account has gone.
    example.run(&["remove", "ann"], "");
    control.stop().await;
    make_all_due(&control.dir.0);
    control.start().await;
    a.sees_network("removed", |n| n.is_removed).await;
}

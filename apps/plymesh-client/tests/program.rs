//! The program itself, and an application in another language.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

mod common;

const PATIENCE: Duration = Duration::from_secs(30);

/// Is killed at the end.
struct Running {
    child: Child,
    input: ChildStdin,
    /// Lines from both outputs.
    lines: Receiver<String>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    fn new(command: &mut Command) -> Self {
        let command = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let (sender, lines) = channel();
        let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let other = sender.clone();
        spawn(move || {
            BufReader::new(out).lines().map_while(Result::ok).try_for_each(|l| sender.send(l))
        });
        spawn(move || {
            BufReader::new(err).lines().map_while(Result::ok).try_for_each(|l| other.send(l))
        });
        Self { input: child.stdin.take().unwrap(), child, lines }
    }

    fn wait_for(&self, text: &str) -> String {
        let deadline = Instant::now() + PATIENCE;
        let mut seen = Vec::new();
        while let Ok(line) = self.lines.recv_timeout(deadline - Instant::now()) {
            let is_there = line.contains(text);
            if is_there {
                return line;
            }
            seen.push(line);
        }
        panic!("no {text:?} in {seen:#?}");
    }
}

struct Computer {
    dir: PathBuf,
    _client: Running,
}

impl Drop for Computer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn client(dir: &Path, args: &[&str]) -> Command {
    // The tests may run elsewhere than where they were built.
    let path = std::env::var_os("CARGO_BIN_EXE_plymesh-client");
    let mut command = Command::new(path.unwrap_or(env!("CARGO_BIN_EXE_plymesh-client").into()));
    command.arg("--dir").arg(dir).args(args);
    command
}

impl Computer {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("plymesh-pt-{}-{name}", std::process::id()));
        let running = Running::new(&mut client(&dir, &["run"]));
        running.wait_for("started");
        let deadline = Instant::now() + PATIENCE;
        while !dir.join("local.json").exists() {
            assert!(Instant::now() < deadline);
            sleep(Duration::from_millis(10));
        }
        Self { dir, _client: running }
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        let out = client(&self.dir, args).output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap().trim().to_owned();
        if out.status.success() { Ok(text(out.stdout)) } else { Err(text(out.stderr)) }
    }

    fn start(&self, args: &[&str]) -> Running {
        Running::new(&mut client(&self.dir, args))
    }

    fn chat(&self, python: &str, node: &str) -> Running {
        let package = std::env::var_os("CARGO_MANIFEST_DIR");
        let package = PathBuf::from(package.unwrap_or(env!("CARGO_MANIFEST_DIR").into()));
        let mut command = Command::new(python);
        // Otherwise pipes have another encoding on Windows.
        command
            .args(["-X", "utf8"])
            .arg(package.join("../../examples/chat/chat.py"))
            .arg(node)
            .env("PLYMESH_DIR", &self.dir);
        Running::new(command.env("CHAT_TOKEN", self.dir.join("chat-token")))
    }
}

fn pair(name: &str) -> (Computer, Computer) {
    let (a, b) = (Computer::new(&format!("{name}-a")), Computer::new(&format!("{name}-b")));
    a.run(&["peer", "add", "bob", &b.run(&["address"]).unwrap()]).unwrap();
    b.run(&["peer", "add", "alice", &a.run(&["address"]).unwrap()]).unwrap();
    (a, b)
}

/// Not the one of the Windows store, which only opens the store.
fn python() -> Option<String> {
    let names = [std::env::var("PYTHON").unwrap_or_default(), "python3".into(), "python".into()];
    names.into_iter().filter(|n| !n.is_empty()).find(|name| {
        let out = Command::new(name).args(["-c", "print(6 * 7)"]).output();
        out.is_ok_and(|o| o.stdout.starts_with(b"42"))
    })
}

#[test]
fn the_example_works() {
    let Some(python) = python() else {
        // CI has it.
        assert!(std::env::var_os("CI").is_none(), "there is no Python");
        eprintln!("skipped, because there is no Python");
        return;
    };
    const APP: &str = "example.com/chat";
    let (a, b) = pair("chat");
    let (mut on_a, mut on_b) = (a.chat(&python, "bob"), b.chat(&python, "alice"));
    for (computer, chat, peer) in [(&a, &on_a, "bob"), (&b, &on_b, "alice")] {
        chat.wait_for("please run");
        assert!(computer.run(&["status"]).unwrap().contains("waits for"));
        computer.run(&["app", "approve", APP]).unwrap();
        chat.wait_for("ready");
        if peer == "bob" {
            computer.run(&["app", "allow", APP, peer]).unwrap();
        }
    }
    on_b.input.write_all("hello, 你好\n".as_bytes()).unwrap();
    on_a.wait_for("bob: hello, 你好");
    on_a.input.write_all(b"too early\n").unwrap();
    on_a.wait_for("not sent: the other node does not permit this");
    b.run(&["app", "allow", APP, "alice"]).unwrap();
    on_a.input.write_all(b"hi\n").unwrap();
    on_b.wait_for("alice: hi");
    // The approval stays.
    drop(on_a);
    on_a = a.chat(&python, "bob");
    on_a.wait_for("ready");
    on_a.input.write_all(b"again\n").unwrap();
    on_b.wait_for("alice: again");
    let status = a.run(&["status"]).unwrap();
    assert!(status.contains("running, reachable by bob") && status.contains("direct"), "{status}");
}

#[test]
fn networks_can_be_joined() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let control = runtime.block_on(common::Control::new(""));
    let code = runtime.block_on(control.code());
    let (a, b) = (Computer::new("net-a"), Computer::new("net-b"));
    assert!(a.run(&["network", "list"]).unwrap().contains("in no network"));
    for bad in [&["network"][..], &["network", "join"], &["network", "list", "--all"]] {
        assert!(a.run(bad).unwrap_err().starts_with("Usage"), "{bad:?}");
    }
    let join = ["network", "join", &code, "--computer", "nas"];
    assert_eq!(a.run(&join).unwrap(), "joined, this computer is nas.home");
    // In two parts, like a copy with a line break.
    let (first, second) = code.split_at(40);
    let join = ["network", "join", first, second, "--computer", "laptop", "--name", "office"];
    assert_eq!(b.run(&join).unwrap(), "joined, this computer is laptop.office");
    let list = b.run(&["network", "list"]).unwrap();
    assert!(list.contains("office  10.") && list.contains("nas"), "{list}");

    let wait_until = |what: &str, f: &dyn Fn() -> bool| {
        let end = Instant::now() + PATIENCE;
        while !f() {
            assert!(Instant::now() < end, "not {what}");
            sleep(Duration::from_millis(50));
        }
    };
    let is_connected = || {
        let text = b.run(&["doctor"]);
        text.is_ok_and(|text| text.contains("office: connected to 1 others"))
    };
    wait_until("connected", &is_connected);

    let route = |rest: &[&'static str]| [&["network", "route"], rest].concat();
    let lan = "192.168.77.0/24";
    for bad in [&[][..], &["list", "x"], &["use"], &["advertise", lan, "home", "x"], &["x", lan]] {
        assert!(b.run(&route(bad)).is_err(), "{bad:?}");
    }
    assert!(b.run(&route(&["list"])).unwrap().contains("there are none"));
    a.run(&route(&["advertise", lan])).unwrap();
    runtime.block_on(control.sees_request("nas"));
    runtime.block_on(control.approve_subnet("nas", lan, false)).unwrap();
    let is_offered = || b.run(&route(&["list"])).unwrap().contains("behind nas, see");
    wait_until("offered", &is_offered);
    let error = b.run(&route(&["use", lan, "--through", "nas"])).unwrap_err();
    assert!(error.contains("needs a virtual interface"), "{error}");
    a.run(&route(&["advertise", lan, "--stop"])).unwrap();
    // The approval ends as soon as the other program has heard about it.
    let is_gone = || a.run(&route(&["list"])).unwrap().contains("there are none");
    wait_until("gone", &is_gone);

    assert_eq!(b.run(&["network", "leave"]).unwrap(), "left office");
    assert!(b.run(&["network", "list"]).unwrap().contains("in no network"));
    runtime.block_on(control.sees("alone", |n| n.members.len() == 1));
}

#[test]
fn commands_do_what_they_say() {
    let missing = client(Path::new("/nonexistent/plymesh"), &["status"]).output().unwrap();
    let text = String::from_utf8(missing.stderr).unwrap();
    assert!(!missing.status.success() && text.contains("not running"), "{text}");

    let (a, b) = pair("cmd");
    let e = client(&a.dir, &["run"]).output().unwrap();
    assert!(String::from_utf8(e.stderr).unwrap().contains("already running"));
    for bad in [&["fly"][..], &["send", "bob"], &["share"], &["peer", "add", "x"], &[]] {
        assert!(a.run(bad).unwrap_err().starts_with("Usage"), "{bad:?}");
    }
    assert!(a.run(&["peer", "add", "x", "nonsense"]).is_err());
    assert!(a.run(&["send", "nobody", "x"]).is_err());

    let file = a.dir.join("letter.txt");
    std::fs::write(&file, "dear bob").unwrap();
    let inbox = b.dir.join("inbox");
    let receiving = b.start(&["receive", "--from", "alice", inbox.to_str().unwrap()]);
    receiving.wait_for("ready, for alice");
    let sent = a.run(&["send", "bob", file.to_str().unwrap()]).unwrap();
    assert!(sent.ends_with("received as letter.txt"), "{sent}");
    receiving.wait_for("letter.txt (8 bytes)");
    assert_eq!(std::fs::read(inbox.join("letter.txt")).unwrap(), b"dear bob");

    let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = service.local_addr().unwrap().port();
    spawn(move || service.accept().unwrap().0.write_all(b"welcome\n").unwrap());
    let sharing = b.start(&["share", "--with", "alice", &format!("web={port}")]);
    sharing.wait_for("ready, for alice");
    let forwarding = a.start(&["forward", "0", "bob", "web"]);
    let line = forwarding.lines.recv_timeout(PATIENCE).unwrap();
    let addr = line.strip_prefix("listening on ").expect(&line);
    let mut answer = String::new();
    let connection = std::net::TcpStream::connect(addr).unwrap();
    BufReader::new(connection).read_line(&mut answer).unwrap();
    assert_eq!(answer, "welcome\n");

    a.run(&["peer", "remove", "bob"]).unwrap();
    assert!(a.run(&["status"]).unwrap().contains("none, see"));
}

/// Neither computer has a client that runs.
#[test]
fn codes_are_enough() {
    let dir =
        |name: &str| std::env::temp_dir().join(format!("plymesh-pt-{}-{name}", std::process::id()));
    let (a, b) = (dir("code-a"), dir("code-b"));
    std::fs::create_dir_all(&b).unwrap();
    let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = service.local_addr().unwrap().port();
    spawn(move || service.accept().unwrap().0.write_all(b"welcome\n").unwrap());
    let web = format!("web={port}");
    for bad in [&["share", "--code"][..], &["share", "--once", &web], &["receive", "--once"]] {
        let out = client(&a, bad).output().unwrap();
        assert!(String::from_utf8(out.stderr).unwrap().starts_with("Usage"), "{bad:?}");
    }
    let sharing = Running::new(&mut client(&a, &["share", "--code", &web]));
    let code = sharing.wait_for("plymesh1");
    let forwarding = Running::new(&mut client(&b, &["forward", "0", &code, "web"]));
    let line = forwarding.wait_for("listening on ");
    let connection = std::net::TcpStream::connect(&line["listening on ".len()..]).unwrap();
    let mut answer = String::new();
    BufReader::new(connection).read_line(&mut answer).unwrap();
    assert_eq!(answer, "welcome\n");

    let file = b.join("letter.txt");
    std::fs::write(&file, "dear bob").unwrap();
    let inbox = b.join("inbox");
    let receive = ["receive", inbox.to_str().unwrap(), "--code", "--once"];
    let receiving = Running::new(&mut client(&a, &receive));
    let code = receiving.wait_for("plymesh1");
    let send = |code: &str| client(&b, &["send", code, file.to_str().unwrap()]).output().unwrap();
    let sent = send(&code);
    assert!(sent.status.success(), "{sent:?}");
    receiving.wait_for("letter.txt (8 bytes)");
    // The next command is another computer, as far as anybody can tell.
    let error = String::from_utf8(send(&code).stderr).unwrap();
    assert!(error.contains("used it already") && !error.contains(&code), "{error}");
    std::fs::remove_dir_all(&b).unwrap();
    // Nothing is left of the clients.
    assert!(!a.exists());
}

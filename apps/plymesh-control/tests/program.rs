//! The program itself, with a member that only knows the protocol.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

use plymesh::proto::code::Code;
use plymesh::{Connection, Endpoint, NodeAddr, RecvStream, SendStream};
use plymesh_network::messages::{self as msg, Join, Rejection};
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(30);

/// Is killed at the end.
struct Program {
    dir: PathBuf,
    child: Child,
    lines: Receiver<String>,
}

impl Drop for Program {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn control(dir: &Path, args: &[&str]) -> Command {
    // The tests may run elsewhere than where they were built.
    let path = std::env::var_os("CARGO_BIN_EXE_plymesh-control");
    let mut command = Command::new(path.unwrap_or(env!("CARGO_BIN_EXE_plymesh-control").into()));
    command.arg("--dir").arg(dir).args(args);
    command
}

impl Program {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("plymesh-ct-{}-{name}", std::process::id()));
        let (child, lines) = Self::start(&dir);
        Self { dir, child, lines }
    }

    fn start(dir: &Path) -> (Child, Receiver<String>) {
        let mut command = control(dir, &["run"]);
        let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
        let (sender, lines) = channel();
        let err = child.stderr.take().unwrap();
        spawn(move || {
            BufReader::new(err).lines().map_while(Result::ok).try_for_each(|l| sender.send(l))
        });
        let end = Instant::now() + PATIENCE;
        // An old one may still be there.
        while !control(dir, &["status"]).output().unwrap().status.success() {
            assert!(Instant::now() < end, "{:?}", lines.try_iter().collect::<Vec<_>>());
            sleep(Duration::from_millis(20));
        }
        (child, lines)
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        let out = control(&self.dir, args).output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap().trim().to_owned();
        if out.status.success() { Ok(text(out.stdout)) } else { Err(text(out.stderr)) }
    }

    fn does(&self, args: &[&str]) -> String {
        self.run(args).unwrap_or_else(|e| panic!("{args:?}: {e}"))
    }
}

async fn ask(connection: &Connection, code: &str, computer: &str) -> (SendStream, RecvStream) {
    let proof = Code::decode(code).unwrap().secret.proof();
    let (mut send, recv) = connection.open_bi().await.unwrap();
    let join = Join { proof, computer: computer.into(), credential: None }.encode();
    msg::write(&mut send, msg::JOIN, &join).await.unwrap();
    (send, recv)
}

/// Returns the kinds of all messages, and the body of the last one.
async fn answers(recv: &mut RecvStream, until: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut kinds = Vec::new();
    loop {
        let (kind, body) =
            timeout(PATIENCE, msg::read(recv, true)).await.unwrap().unwrap().unwrap();
        kinds.push(kind);
        if until.contains(&kind) {
            return (kinds, body);
        }
    }
}

#[test]
fn networks_can_be_managed() {
    let mut program = Program::new("manage");
    assert!(program.does(&["status"]).contains("no networks"));
    for bad in [
        &["fly"][..],
        &[],
        &["network", "create"],
        &["key", "create"],
        &["key", "list", "home", "x"],
        &["member", "approve", "home"],
        &["route", "approve", "home", "nas"],
        &["status", "--force"],
        &["member", "list", "--auth", "login"],
        &["service", "fly"],
    ] {
        assert!(program.run(bad).unwrap_err().starts_with("Usage"), "{bad:?}");
    }
    assert!(program.run(&["network", "create", "Not A Name"]).is_err());
    assert!(program.run(&["network", "create", "home", "--range", "8.8.8.0/24"]).is_err());
    let created = program.does(&["network", "create", "home", "--range", "10.9.0.0/24"]);
    assert!(created.contains("pn1"), "{created}");
    assert!(program.run(&["network", "create", "home"]).is_err());
    assert!(program.run(&["key", "create", "work"]).unwrap_err().contains("no network"));
    assert!(program.run(&["key", "create", "home", "--hours", "0"]).is_err());
    let unknown = program.run(&["key", "create", "home", "--auth", "login"]).unwrap_err();
    assert!(unknown.contains("no service \"login\""), "{unknown}");

    let code = program.does(&["key", "create", "home", "--hours", "5", "--approve"]);
    assert!(code.starts_with("plymesh1") && code.lines().count() == 1, "{code}");
    let keys = program.does(&["key", "list"]);
    assert!(keys.contains("0 computers have joined, ends in 5 hours, with an approval"), "{keys}");

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _inside = runtime.enter();
    let node = Endpoint::builder().start().unwrap();
    let to = NodeAddr::try_from(&Code::decode(&code).unwrap()).unwrap();
    let connect = || {
        let connection = node.connect(to.clone(), msg::CONTROL);
        runtime.block_on(timeout(PATIENCE, connection)).unwrap().unwrap()
    };
    let link = connect();
    let (send, mut recv) = runtime.block_on(ask(&link, &code, "nas"));
    let (kinds, _) = runtime.block_on(answers(&mut recv, &[msg::WAIT]));
    assert_eq!(kinds, [msg::WAIT]);
    let members = program.does(&["member", "list", "home"]);
    assert!(members.contains("nas") && members.contains("waits for"), "{members}");
    assert!(program.does(&["status"]).contains("1 wait"));
    assert!(program.run(&["member", "approve", "home", "other"]).is_err());
    program.does(&["member", "approve", "home", "nas"]);
    let (mut kinds, _) = runtime.block_on(answers(&mut recv, &[msg::DONE, msg::REJECTED]));
    kinds.sort();
    let expected = [msg::ROSTER, msg::REVOCATIONS, msg::PAPERS, msg::ADDRESSES, msg::DONE];
    assert!(expected.iter().all(|k| kinds.contains(k)), "{kinds:?}");
    drop((send, recv, link));

    program.does(&["member", "rename", "home", "nas", "box"]);
    // Everything is still there after a crash.
    program.stop();
    let dir = program.dir.clone();
    (program.child, program.lines) = Program::start(&dir);
    let members = program.does(&["member", "list"]);
    assert!(members.contains("home  10.9.0.0/24") && members.contains("box"), "{members}");
    assert!(members.contains("10.9.0.") && members.contains("offline"), "{members}");
    let keys = program.does(&["key", "list", "home"]);
    assert!(keys.contains("1 computer has joined"), "{keys}");
    assert!(program.does(&["route", "list"]).contains("there are none"));
    assert!(program.run(&["route", "approve", "home", "box", "192.168.7.0/24"]).is_err());

    // The key ends.
    let id = keys.split_whitespace().nth(1).unwrap();
    program.does(&["key", "remove", "home", id]);
    assert!(program.does(&["key", "list"]).contains("there are none"));
    let link = connect();
    let (_send, mut recv) = runtime.block_on(ask(&link, &code, "nas"));
    let (kinds, body) = runtime.block_on(answers(&mut recv, &[msg::DONE, msg::REJECTED]));
    assert_eq!(kinds, [msg::REJECTED]);
    Rejection::decode(&body).unwrap();

    program.does(&["member", "remove", "home", "box"]);
    assert!(program.does(&["member", "list"]).contains("nobody"));
    program.does(&["network", "remove", "home"]);
    assert!(program.does(&["status"]).contains("no networks"));
}

#[test]
fn only_one_can_run() {
    let missing = control(Path::new("/nonexistent/plymesh"), &["status"]).output().unwrap();
    let text = String::from_utf8(missing.stderr).unwrap();
    assert!(!missing.status.success() && text.contains("not running"), "{text}");
    let program = Program::new("one");
    let out = control(&program.dir, &["run"]).output().unwrap();
    assert!(String::from_utf8(out.stderr).unwrap().contains("already running"));
    let version = control(&program.dir, &["--version"]).output().unwrap();
    assert!(version.stdout.starts_with(b"plymesh-control "));
}

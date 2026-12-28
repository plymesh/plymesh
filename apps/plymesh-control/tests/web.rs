//! The web page of the program itself, with requests as browsers and others send them.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(30);
const PASSWORD: &str = "correct horse battery";

struct Program {
    dir: PathBuf,
    child: Option<Child>,
    page: SocketAddr,
}

impl Drop for Program {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Answer {
    status: u16,
    head: String,
    body: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }

    fn code(&self) -> String {
        self.json()["error"]["code"].as_str().unwrap_or_default().to_owned()
    }
}

fn read_answer(stream: TcpStream) -> std::io::Result<Answer> {
    stream.set_read_timeout(Some(PATIENCE))?;
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head)? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
    }
    let head = head.to_lowercase();
    let length = head.split("content-length: ").nth(1).and_then(|l| l.lines().next());
    let mut body = vec![0; length.map_or(0, |l| l.parse().unwrap())];
    reader.read_exact(&mut body)?;
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    Ok(Answer { status, head, body: String::from_utf8(body).unwrap() })
}

impl Program {
    fn new(name: &str, config: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("plymesh-web-{}-{name}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        // The system chooses a port that is free, at least for now.
        let page = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let config = config.replace("PORT", &page.port().to_string());
        std::fs::write(dir.join("config.toml"), config).unwrap();
        let mut this = Self { dir, child: None, page };
        this.start();
        this
    }

    fn command(&self, args: &[&str]) -> Command {
        // The tests may run elsewhere than where they were built.
        let path = std::env::var_os("CARGO_BIN_EXE_plymesh-control");
        let path = path.unwrap_or(env!("CARGO_BIN_EXE_plymesh-control").into());
        let mut command = Command::new(path);
        command.arg("--dir").arg(&self.dir).args(args);
        command
    }

    fn start(&mut self) {
        self.child = Some(self.command(&["run"]).stderr(Stdio::null()).spawn().unwrap());
        let end = Instant::now() + PATIENCE;
        while !self.command(&["status"]).output().unwrap().status.success() {
            assert!(Instant::now() < end, "it does not start");
            sleep(Duration::from_millis(20));
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn does(&self, args: &[&str], input: &str) -> String {
        let mut command = self.command(args);
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        assert!(out.status.success(), "{args:?}: {}", text(out.stderr));
        text(out.stdout)
    }

    fn with_password(name: &str, config: &str) -> Self {
        let this = Self::new(name, config);
        this.does(&["web", "password"], &format!("{PASSWORD}\n"));
        this
    }

    fn connect(&self) -> TcpStream {
        TcpStream::connect(self.page).unwrap()
    }

    fn send(&self, start: &str, headers: &[(&str, &str)], body: &str) -> Answer {
        let mut stream = self.connect();
        let mut text = format!("{start} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n", body.len());
        headers.iter().for_each(|(name, value)| text += &format!("{name}: {value}\r\n"));
        stream.write_all(format!("{text}\r\n{body}").as_bytes()).unwrap();
        read_answer(stream).unwrap()
    }

    fn post(&self, path: &str, token: &str, body: &Value) -> Answer {
        let token = format!("Bearer {token}");
        let headers = [("Content-Type", "application/json"), ("Authorization", &token)];
        self.send(&format!("POST /api/{path}"), &headers, &body.to_string())
    }

    fn log_in(&self, password: &str, is_remembered: bool) -> Answer {
        self.post("login", "", &json!({ "password": password, "remember": is_remembered }))
    }

    fn token(&self, is_remembered: bool) -> String {
        let answer = self.log_in(PASSWORD, is_remembered);
        assert_eq!(answer.status, 200, "{}", answer.body);
        answer.json()["token"].as_str().unwrap().to_owned()
    }

    fn status(&self, token: &str) -> u16 {
        self.post("command", token, &json!({ "command": "status" })).status
    }

    fn events(&self) -> String {
        std::fs::read_to_string(self.dir.join("events.jsonl")).unwrap()
    }
}

const USUAL: &str = "[web]\nlisten = ['127.0.0.1:PORT']";

#[test]
fn there_is_no_page_without_a_password() {
    let mut program = Program::new("none", USUAL);
    assert!(TcpStream::connect(program.page).is_err());
    assert!(program.does(&["web"], "").contains("no web page"));
    let out = program.command(&["web", "password"]).stdin(Stdio::null()).output().unwrap();
    assert!(String::from_utf8(out.stderr).unwrap().contains("at least 12 characters"));
    assert!(TcpStream::connect(program.page).is_err());

    let shown = program.does(&["web", "password"], &format!("{PASSWORD}\r\n"));
    assert!(shown.contains(&format!("http://{}/", program.page)), "{shown}");
    assert!(shown.contains("nobody is logged in") && !shown.contains("HTTPS"), "{shown}");
    let page = program.send("GET /", &[], "");
    assert!(page.status == 200 && page.body.contains("app.js"));
    for header in [
        "content-type: text/html",
        "content-security-policy: default-src 'none'; script-src 'self'",
        "frame-ancestors 'none'",
        "x-content-type-options: nosniff",
        "referrer-policy: no-referrer",
        "cache-control: no-store",
    ] {
        assert!(page.head.contains(header), "no {header} in {}", page.head);
    }
    assert!(!page.head.contains("access-control") && !page.head.contains("set-cookie"));
    let token = program.token(false);
    assert_eq!(program.status(&token), 200);
    assert!(program.does(&["web"], "").contains("1 browser is logged in"));

    // It is still there after the next start, but this login is not.
    program.stop();
    program.start();
    let end = Instant::now() + PATIENCE;
    while TcpStream::connect(program.page).is_err() {
        assert!(Instant::now() < end, "there is no page");
    }
    assert_eq!(program.status(&token), 401);
    let token = program.token(true);
    program.stop();
    program.start();
    while TcpStream::connect(program.page).is_err() {
        assert!(Instant::now() < end, "there is no page");
    }
    assert_eq!(program.status(&token), 200, "the browser should be remembered");

    let open = program.connect();
    program.does(&["web", "off"], "");
    assert!(TcpStream::connect(program.page).is_err());
    assert!(read_answer(open).is_err(), "the connection should have ended");
    assert!(program.does(&["web"], "").contains("no web page"));
    program.does(&["web", "password"], &format!("{PASSWORD}\n"));
    assert_eq!(program.status(&token), 401);
    let files = ["web.json", "events.jsonl"].map(|f| std::fs::read_to_string(program.dir.join(f)));
    for text in files.map(Result::unwrap) {
        assert!(!text.contains(PASSWORD) && !text.contains(&token));
    }
}

#[test]
fn only_those_who_are_logged_in_can_do_something() {
    let program = Program::with_password("login", USUAL);
    let status = json!({ "command": "status" });
    for token in ["", "x", &"0".repeat(64)] {
        for path in ["command", "logout"] {
            let answer = program.post(path, token, &status);
            assert_eq!((answer.status, &answer.code()[..]), (401, "not_logged_in"));
        }
    }
    let token = program.token(false);
    let bearer = format!("Bearer {token}");
    let kind = ("Content-Type", "application/json; charset=utf-8");
    let auth = ("Authorization", &bearer[..]);
    let text = status.to_string();
    let post = "POST /api/command";
    assert_eq!(program.send(post, &[kind, auth], &text).status, 200);
    for (start, headers, body, expected) in [
        (post, &[auth][..], &text[..], 415),
        // What a form of another page can send.
        (post, &[auth, ("Content-Type", "text/plain")], &text, 415),
        ("POST /api/login", &[("Content-Type", "text/plain")], "{}", 415),
        (post, &[kind, auth], &" ".repeat(70_000), 413),
        (post, &[kind, auth], "{", 400),
        (post, &[kind, auth], r#"{"command":"fly"}"#, 400),
        ("POST /api/login", &[kind], "{}", 400),
        ("GET /api/command", &[auth], "", 405),
        ("OPTIONS /api/command", &[], "", 405),
        ("POST /", &[], "", 405),
        ("GET /web.json", &[], "", 404),
        ("GET /../web.json", &[], "", 404),
        ("GET /shared/%2e%2e/web.json", &[], "", 404),
    ] {
        let answer = program.send(start, headers, body);
        assert_eq!(answer.status, expected, "{start}: {}", answer.body);
        assert!(!answer.head.contains("access-control"), "{}", answer.head);
        assert!(answer.head.contains("content-security-policy"));
    }
    assert_eq!(program.post("logout", &token, &json!({})).status, 200);
    assert_eq!(program.status(&token), 401);

    // A new password ends all logins.
    let (a, b) = (program.token(false), program.token(true));
    let change = |current: &str, new: &str| {
        let body = json!({ "command": "set_password", "current": current, "password": new });
        program.post("command", &a, &body)
    };
    assert_eq!(change("something else", "another password").code(), "wrong_password");
    let missing = json!({ "command": "set_password", "password": "another password" });
    assert_eq!(program.post("command", &a, &missing).code(), "wrong_password");
    assert_eq!(change(PASSWORD, "short").code(), "short_password");
    assert!(program.status(&a) == 200 && program.status(&b) == 200);
    assert!(change(PASSWORD, "another password").json()["error"].is_null());
    assert!(program.status(&a) == 401 && program.status(&b) == 401);
    assert_eq!(program.log_in(PASSWORD, false).code(), "wrong_password");
    let answer = program.log_in("another password", false);
    let token = answer.json()["token"].as_str().unwrap().to_owned();
    let off = program.post("command", &token, &json!({ "command": "web_off" }));
    assert_eq!(off.code(), "not_here");
    assert!(program.post("command", &token, &json!({ "command": "end_logins" })).status == 200);
    assert_eq!(program.status(&token), 401);
}

#[test]
fn networks_can_be_managed_with_the_page() {
    let program = Program::with_password("manage", USUAL);
    let token = program.token(false);
    let run = |body: Value| program.post("command", &token, &body).json();
    let made = run(json!({ "command": "create_network", "name": "home", "range": "10.9.0.0/24" }));
    let id = made["text"].as_str().unwrap().to_owned();
    let again = run(json!({ "command": "create_network", "name": "home", "range": null }));
    assert_eq!(again["error"]["code"], "network_exists");
    assert_eq!(again["error"]["args"], json!({ "network": "home" }));
    let kind =
        json!({ "lifetime": 86400, "is_once": true, "needs_approval": false, "service": null });
    let made = run(json!({ "command": "create_key", "network": id, "kind": kind }));
    let code = made["text"].as_str().unwrap().to_owned();
    assert!(code.starts_with("plymesh1") && made["notes"][0]["code"] == "no_relay", "{made}");
    let relay = json!({ "command": "add_relay", "network": id, "address": "x", "token": "tok-en" });
    assert_eq!(run(relay)["error"]["code"], "bad_relay");
    let status = run(json!({ "command": "status" }));
    let network = &status["networks"][0];
    assert!(network["name"] == "home" && network["keys"][0]["is_once"] == true, "{status}");
    // The commands see the same.
    assert!(program.does(&["key", "list"], "").contains("for one computer, ends in 24 hours"));
    run(json!({ "command": "remove_key", "network": id, "id": network["keys"][0]["id"] }));
    program.does(&["network", "remove", "home"], "");

    let events = run(json!({ "command": "events", "count": 9 }));
    let all: Vec<_> = events["events"].as_array().unwrap().iter().rev().collect();
    let all: Vec<_> = all
        .iter()
        .map(|e| (e["source"].as_str().unwrap(), e["action"].as_str().unwrap()))
        .collect();
    let expected = [
        ("command", "password_set"),
        ("web", "logged_in"),
        ("web", "network_created"),
        ("web", "key_created"),
        ("web", "key_removed"),
        ("command", "network_removed"),
    ];
    assert_eq!(all, expected);
    assert!(events["events"][0]["network"] == "home" && events["events"][1]["who"] == "127.0.0.1");
    let shown = program.does(&["events", "2"], "");
    assert!(shown.lines().count() == 2 && shown.contains("home: removed the network"), "{shown}");
    let file = program.events();
    for secret in [&code[..], &token, PASSWORD, "tok-en"] {
        assert!(!file.contains(secret));
    }
}

#[test]
fn whoever_guesses_has_to_wait() {
    let program = Program::with_password("guess", USUAL);
    let token = program.token(false);
    // At the same time.
    let codes: Vec<_> = std::thread::scope(|s| {
        let guess = || program.log_in("not the password", false).code();
        let all: Vec<_> = (0..12).map(|_| s.spawn(guess)).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(codes.iter().filter(|c| *c == "wrong_password").count(), 5, "{codes:?}");
    // Without a known proxy, nobody can say that it comes from elsewhere.
    let kind = ("Content-Type", "application/json");
    let body = json!({ "password": PASSWORD }).to_string();
    for headers in [&[kind][..], &[kind, ("X-Forwarded-For", "192.0.2.77")]] {
        let answer = program.send("POST /api/login", headers, &body);
        assert_eq!((answer.status, &answer.code()[..]), (429, "too_many_attempts"));
        let seconds = answer.json()["error"]["args"]["seconds"].as_str().unwrap().parse::<u32>();
        assert!((1..=60).contains(&seconds.unwrap()));
    }
    assert_eq!(program.status(&token), 200);
    assert_eq!(program.events().matches("login_failed").count(), 1, "too much for the list");
}

#[test]
fn proxies_say_who_it_is() {
    let config = "[web]\nlisten = ['127.0.0.1:PORT', '[::1]:PORT']\nproxies = ['127.0.0.1']";
    let mut program = Program::with_password("proxy", config);
    let log_in = |program: &Program, from: &str, password: &str| {
        let headers = [("Content-Type", "application/json"), ("X-Forwarded-For", from)];
        program.send("POST /api/login", &headers, &json!({ "password": password }).to_string())
    };
    for _ in 0..5 {
        assert_eq!(log_in(&program, "192.0.2.1", "not the password").status, 401);
    }
    assert_eq!(log_in(&program, "192.0.2.1", PASSWORD).status, 429);
    assert_eq!(log_in(&program, "192.0.2.9, 192.0.2.1", PASSWORD).status, 429);
    assert_eq!(log_in(&program, "192.0.2.2", PASSWORD).status, 200);
    assert!(program.events().contains("192.0.2.2"));
    // With IPv6, too, but nobody has said that this is a proxy.
    program.page = SocketAddr::new("::1".parse().unwrap(), program.page.port());
    assert_eq!(log_in(&program, "192.0.2.1", PASSWORD).status, 200);
    assert!(program.events().contains("\"who\":\"::1\""));
}

#[test]
fn strangers_cannot_take_all_connections() {
    let program = Program::with_password("many", USUAL);
    let token = program.token(false);
    // The browser of somebody who is logged in keeps its connection.
    let mut own = program.connect();
    let body = r#"{"command":"status"}"#;
    let request = format!(
        "POST /api/command HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
         Authorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    own.write_all(request.as_bytes()).unwrap();
    assert_eq!(read_answer(own.try_clone().unwrap()).unwrap().status, 200);
    let start = Instant::now();
    let mut strangers: Vec<_> = (0..200).map(|_| program.connect()).collect();
    strangers.iter_mut().for_each(|s| drop(s.write_all(b"GET / HTTP/1.1\r\n")));
    assert_eq!(program.send("GET /", &[], "").status, 200);
    own.write_all(request.as_bytes()).unwrap();
    assert_eq!(read_answer(own).unwrap().status, 200);
    // Those who never finish their request do not stay.
    let last = strangers.pop().unwrap();
    last.set_read_timeout(Some(PATIENCE)).unwrap();
    let _ = (&last).read(&mut [0; 1000]);
    assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
}

#[test]
fn a_missing_address_is_no_problem_for_others() {
    // Nobody has this one.
    let config = "[web]\nlisten = ['192.0.2.1:PORT', '127.0.0.1:PORT']";
    let program = Program::with_password("missing", config);
    let shown = program.does(&["web"], "");
    assert!(shown.contains("cannot listen on 192.0.2.1"), "{shown}");
    assert!(shown.contains(&format!("http://{}/", program.page)) && shown.contains("HTTPS"));
    program.token(false);
}

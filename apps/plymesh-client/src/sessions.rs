//! The applications of this computer, and what they do with other nodes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use plymesh::{MAX_DATAGRAM, NodeId, RecvStream, SendStream, StreamError};
use plymesh_client_commands::{Code as About, Command, Message, PROGRAM, Reply, Request};
use plymesh_local::format::{self, is_app, is_name};
use plymesh_local::{
    Action, Answer, Code, Event, Hello, Kind, Refused, Stream, Welcome, read_datagram, read_line,
    write_datagram, write_line,
};
use plymesh_system::commands::{Challenge, read_line_with};
use plymesh_system::files::{is_same, new_secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{
    AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split,
};
use tokio::sync::{Notify, Semaphore, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tracing::{debug, info, warn};

use crate::codes::{Codes, OpenCode, Visit};
use crate::networks::Networks;
use crate::peers::{Channel, InUse, Incoming, Link, Peers, send_datagram};
use crate::state::State;
use crate::{admin, lock, wire};

/// Applications with this prefix are commands of the client.
pub const OWN_PREFIX: &str = "plymesh/";

/// For the first line of a connection.
const FIRST_LINE: Duration = Duration::from_secs(10);
/// For taking a stream.
const TICKET: Duration = Duration::from_secs(10);
/// For reaching another node.
const REACH: Duration = Duration::from_secs(15);
/// For the application on another node to take a stream. Longer than it can wait there.
const ANSWER: Duration = Duration::from_secs(15);
/// For an application to stop writing after nobody wants its data any more.
const LAST_WORDS: Duration = Duration::from_secs(5);
/// The number of a channel is before each datagram.
const CHANNEL_NUMBER: usize = 4;
const BUFFER: usize = 32 * 1024;

const MAX_SESSIONS: usize = 64;
/// Connections that have not said who they are. Where there are no sockets of the system, these
/// can be from any user, and must not use up the memory.
const MAX_EARLY: usize = 1024;
/// How many of them can send long lines at the same time.
const MAX_LONG: usize = 8;
const MAX_APPROVALS: usize = 16;
/// Names under which one application accepts streams.
const MAX_NAMES: usize = 64;
/// Streams of one application.
const MAX_STREAMS: usize = 1024;
/// Actions of one application that take time.
const MAX_ACTIONS: usize = 64;
/// Lines that wait for one application. If it does not read them, it is cut off.
const MAX_LINES: usize = 1024;

type Reader = BufReader<ReadHalf<Stream>>;
type Writer = WriteHalf<Stream>;

pub struct Sessions {
    pub state: Arc<State>,
    pub peers: Arc<Peers>,
    pub networks: Arc<Networks>,
    codes: Arc<Codes>,
    node: NodeId,
    /// What applications must know to be let in.
    secret: String,
    /// What the commands of the client must know in addition.
    own: String,
    next: AtomicU64,
    registry: Mutex<Registry>,
    /// Connections before their first line, the oldest first.
    early: Mutex<BTreeMap<u64, oneshot::Sender<()>>>,
    long: Semaphore,
}

#[derive(Default)]
struct Registry {
    sessions: HashMap<u64, Session>,
    /// Which application accepts streams under a name.
    names: HashMap<(String, String), (u64, Kind)>,
    /// By ticket.
    streams: HashMap<String, Running>,
    /// Applications that wait until the user approves them.
    approvals: HashMap<String, oneshot::Sender<String>>,
}

struct Session {
    app: String,
    /// Who can reach it if it is a command of the client. Otherwise, [`State`] knows.
    nodes: Option<HashSet<NodeId>>,
    /// With which others can reach it, too.
    code: Option<OpenCode>,
    /// The code of another computer that it uses.
    visit: Option<(String, Arc<Visit>)>,
    out: mpsc::Sender<Vec<u8>>,
    end: Arc<Notify>,
}

/// What an application may do, see [`Session`].
#[derive(Default)]
struct Admitted {
    nodes: Option<HashSet<NodeId>>,
    code: Option<OpenCode>,
    visit: Option<(String, Arc<Visit>)>,
    /// If the user had to approve it.
    token: Option<String>,
    /// The text of `code`, and what the user should know.
    text: Option<String>,
    notes: Vec<String>,
}

/// A stream that an application has, or is about to take.
struct Running {
    session: u64,
    app: String,
    node: NodeId,
    /// Until it is taken.
    open: Option<oneshot::Sender<(Reader, Writer)>>,
    reset: Option<oneshot::Sender<u64>>,
}

/// The other end of [`Running`], which is removed together with this.
struct Ticket {
    sessions: Arc<Sessions>,
    id: String,
    open: oneshot::Receiver<(Reader, Writer)>,
    reset: oneshot::Receiver<u64>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        lock(&self.sessions.registry).streams.remove(&self.id);
    }
}

enum Taken {
    Open(Reader, Writer),
    /// Refused with this code.
    Reset(u64),
    /// The application does not react.
    No,
}

impl Ticket {
    async fn taken(&mut self) -> Taken {
        tokio::select! {
            Ok((reader, writer)) = &mut self.open => Taken::Open(reader, writer),
            Ok(code) = &mut self.reset => Taken::Reset(code),
            () = sleep(TICKET) => Taken::No,
            else => Taken::No,
        }
    }
}

type Outcome<T = Answer> = Result<T, Refused>;

fn refuse<T>(code: Code, text: impl Into<String>) -> Outcome<T> {
    Err(Refused { code, reset: None, text: text.into() })
}

/// Something about a code did not work.
fn fail<T>(e: &io::Error) -> Outcome<T> {
    let code = match e.kind() {
        io::ErrorKind::InvalidInput => Code::Invalid,
        io::ErrorKind::PermissionDenied => Code::Denied,
        _ => Code::Offline,
    };
    refuse(code, e.to_string())
}

fn answer(id: Option<u64>, outcome: Outcome) -> Answer {
    match outcome {
        Ok(a) => Answer { id, ok: true, ..a },
        Err(Refused { code, reset, text }) => {
            let (error, text) = (Some(code), Some(text));
            Answer { id, ok: false, error, code: reset, text, ..Answer::default() }
        }
    }
}

/// The `id` and the action, if it is one.
fn parse(line: &[u8]) -> (Option<u64>, Outcome<Action>) {
    let Ok(value) = serde_json::from_slice::<Value>(line) else {
        return (None, refuse(Code::Invalid, "this is not JSON"));
    };
    let id = value["id"].as_u64();
    // Without the message, which may contain a secret.
    let action = Action::deserialize(value);
    (id, action.or_else(|_| refuse(Code::Invalid, "something in the action is missing or wrong")))
}

impl Sessions {
    pub fn new(
        state: Arc<State>,
        peers: Arc<Peers>,
        networks: Arc<Networks>,
        codes: Arc<Codes>,
        node: NodeId,
        secret: String,
        own: String,
    ) -> Self {
        let (next, registry) = (AtomicU64::new(0), Mutex::default());
        let (early, long) = (Mutex::default(), Semaphore::new(MAX_LONG));
        Self { state, peers, networks, codes, node, secret, own, next, registry, early, long }
    }

    /// The first line of a connection. Those that wait for too long make room for others.
    async fn first_line(&self, reader: &mut Reader) -> Option<Vec<u8>> {
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        let (place, lost) = oneshot::channel::<()>();
        {
            let mut early = lock(&self.early);
            early.insert(number, place);
            if early.len() > MAX_EARLY {
                early.pop_first();
            }
        }
        let read = timeout(FIRST_LINE, read_line_with(reader, self.long.acquire()));
        let line = tokio::select! {
            line = read => line.ok().and_then(Result::ok).flatten(),
            _ = lost => None,
        };
        lock(&self.early).remove(&number);
        line
    }

    /// Serves a connection of an application.
    pub async fn serve(self: Arc<Self>, stream: Stream) {
        let (reader, mut writer) = split(stream);
        let mut reader = BufReader::with_capacity(BUFFER, reader);
        let Some(mut line) = self.first_line(&mut reader).await else { return };
        if let Ok(challenge) = serde_json::from_slice::<Challenge>(&line) {
            if write_line(&mut writer, &challenge.answer(PROGRAM, &self.own)).await.is_err() {
                return;
            }
            let Some(next) = self.first_line(&mut reader).await else { return };
            line = next;
        }
        if let Some(request) = Request::parse(&line) {
            if !is_same(&request.own, &self.own) {
                let reply =
                    Reply::error(Message::new(About::NotPermitted, &[], "this is not permitted"));
                let _ = write_line(&mut writer, &reply).await;
                return;
            }
            // It may take very long, until somebody ends the command.
            let can_wait = matches!(request.command, Command::Join { .. });
            let (progress, mut news) = mpsc::unbounded_channel();
            let mut work = pin!(admin::run(&self, request.command, &progress));
            let reply = loop {
                tokio::select! {
                    biased;
                    Some(text) = news.recv() => {
                        let reply = Reply::progress(text);
                        if write_line(&mut writer, &reply).await.is_err() && can_wait {
                            return;
                        }
                    }
                    reply = &mut work => break reply,
                    () = ended(&mut reader), if can_wait => return,
                }
            };
            let _ = write_line(&mut writer, &reply).await;
            return;
        }
        let (id, outcome) = match parse(&line) {
            (id, Ok(Action::Hello(hello))) => {
                self.hello(id, hello, reader, writer).await;
                return;
            }
            (id, Ok(Action::Open { ticket })) => {
                let open = {
                    let mut registry = lock(&self.registry);
                    registry.streams.get_mut(&ticket).and_then(|s| s.open.take())
                };
                if let Some(open) = open {
                    // The data comes after this line.
                    let ok = answer(id, Ok(Answer::default()));
                    if write_line(&mut writer, &ok).await.is_ok() {
                        let _ = open.send((reader, writer));
                    }
                    return;
                }
                (id, refuse(Code::Invalid, "there is no such ticket, or it is too late"))
            }
            (id, Ok(_)) => (id, refuse(Code::Invalid, "a connection starts with hello or open")),
            (id, Err(e)) => (id, Err(e)),
        };
        let _ = write_line(&mut writer, &answer(id, outcome)).await;
    }

    async fn hello(
        self: Arc<Self>,
        id: Option<u64>,
        hello: Hello,
        mut reader: Reader,
        mut writer: Writer,
    ) {
        let app = hello.app.clone();
        let admitted = match self.admit(hello, &mut reader, &mut writer).await {
            Ok(Some(x)) => x,
            // It is gone.
            Ok(None) => return,
            Err(e) => {
                let _ = write_line(&mut writer, &answer(id, Err(e))).await;
                return;
            }
        };
        let welcome = Welcome {
            version: format::VERSION,
            node: self.node.to_string(),
            token: admitted.token,
            max_datagram: MAX_DATAGRAM - CHANNEL_NUMBER,
            code: admitted.text,
            notes: admitted.notes,
        };
        let (out, lines) = mpsc::channel(MAX_LINES);
        let end = Arc::new(Notify::new());
        let Admitted { nodes, code, visit, .. } = admitted;
        let session = Session { app: app.clone(), nodes, code, visit, out, end: end.clone() };
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        let is_full = {
            let mut registry = lock(&self.registry);
            let is_full = registry.sessions.len() >= MAX_SESSIONS;
            if !is_full {
                registry.sessions.insert(number, session);
            }
            is_full
        };
        if is_full {
            let busy = refuse(Code::Busy, "too many applications are running");
            let _ = write_line(&mut writer, &answer(id, busy)).await;
            return;
        }
        info!(app, "an application has started");
        let welcome = Some(welcome);
        self.tell(number, &answer(id, Ok(Answer { welcome, ..Answer::default() })));
        tokio::select! {
            () = self.listen(number, &app, reader) => {}
            () = write_lines(lines, writer) => {}
            () = end.notified() => {}
        }
        let mut registry = lock(&self.registry);
        let ended = registry.sessions.remove(&number);
        registry.names.retain(|_, (s, _)| *s != number);
        // Those that it has continue, because it may just have written its last bytes.
        registry.streams.retain(|_, s| s.session != number || s.open.is_none());
        drop(registry);
        // With its code.
        drop(ended);
        info!(app, "an application has stopped");
    }

    /// Whether the application may talk to the client. Returns nothing if it is gone.
    async fn admit(
        self: &Arc<Self>,
        hello: Hello,
        reader: &mut Reader,
        writer: &mut Writer,
    ) -> Outcome<Option<Admitted>> {
        if !is_same(&hello.secret, &self.secret) {
            return refuse(Code::Denied, "the secret is wrong");
        }
        if !is_app(&hello.app) {
            return refuse(Code::Invalid, "this cannot be the name of an application");
        }
        if let Some(own) = &hello.own {
            if !hello.app.starts_with(OWN_PREFIX) || !is_same(own, &self.own) {
                return refuse(Code::Denied, "this is not a command of the client");
            }
            let find = |n: &String| self.find(n);
            let nodes = hello.nodes.iter().map(find).collect::<Outcome<_>>()?;
            let mut admitted = Admitted { nodes: Some(nodes), ..Admitted::default() };
            if let Some(text) = hello.code {
                let visit = self.codes.visit(&text).or_else(|e| fail(&e))?;
                // Tell the user about mistakes now.
                visit.reach().await.or_else(|e| fail(&e))?;
                admitted.visit = Some((text, Arc::new(visit)));
            }
            if let Some(offer) = hello.offer {
                let opened = self.codes.open(offer.once).await;
                let (code, text, notes) = opened.or_else(|e| fail(&e))?;
                (admitted.code, admitted.text, admitted.notes) = (Some(code), Some(text), notes);
            }
            return Ok(Some(admitted));
        }
        if hello.app.starts_with(OWN_PREFIX) {
            return refuse(Code::Denied, "this name is reserved");
        }
        if hello.token.is_some_and(|token| self.state.is_approved(&hello.app, &token)) {
            return Ok(Some(Admitted::default()));
        }
        let (sender, approved) = oneshot::channel();
        {
            let mut registry = lock(&self.registry);
            if registry.approvals.contains_key(&hello.app) {
                return refuse(Code::Busy, "another application with this name waits already");
            }
            if registry.approvals.len() >= MAX_APPROVALS {
                return refuse(Code::Busy, "too many applications wait for approval");
            }
            registry.approvals.insert(hello.app.clone(), sender);
        }
        info!(app = hello.app, "an application waits for approval");
        let is_told = write_line(writer, &Event::Approval).await.is_ok();
        let token = tokio::select! {
            token = approved => token.ok(),
            () = ended(reader), if is_told => None,
        };
        if token.is_none() {
            lock(&self.registry).approvals.remove(&hello.app);
        }
        Ok(token.map(|token| Admitted { token: Some(token), ..Admitted::default() }))
    }

    /// Finds a node by its name or ID. Those that the user has added are the first.
    pub fn find_node(&self, text: &str) -> Option<NodeId> {
        self.state.find(text).or_else(|| self.networks.find(text))
    }

    fn find(&self, node: &str) -> Outcome<NodeId> {
        let text = || format!("there is no node {node:?} in the list");
        self.find_node(node).map_or_else(|| refuse(Code::Invalid, text()), Ok)
    }

    /// Sends a line to an application.
    fn tell(&self, session: u64, message: &impl Serialize) {
        let mut line = serde_json::to_vec(message).expect("text and numbers can be written");
        line.push(b'\n');
        let registry = lock(&self.registry);
        let Some(s) = registry.sessions.get(&session) else { return };
        if s.out.try_send(line).is_err() {
            warn!(app = s.app, "the application does not read what it is told");
            s.end.notify_one();
        }
    }

    /// Does what an application asks for.
    async fn listen(self: &Arc<Self>, session: u64, app: &str, mut reader: Reader) {
        // They end with the session.
        let mut tasks = JoinSet::new();
        let mut watches = false;
        while let Ok(Some(line)) = read_line(&mut reader).await {
            while tasks.try_join_next().is_some() {}
            let (id, action) = parse(&line);
            let outcome = match action {
                Ok(Action::Accept { name, kind }) => self.accept(session, app, name, kind),
                Ok(Action::Connect { node, name, kind }) if tasks.len() < MAX_ACTIONS => {
                    let (this, app) = (self.clone(), app.to_owned());
                    tasks.spawn(async move {
                        let outcome = this.connect(session, app, &node, name, kind).await;
                        this.tell(session, &answer(id, outcome));
                    });
                    continue;
                }
                Ok(Action::Connect { .. }) => refuse(Code::Busy, "too much at the same time"),
                Ok(Action::Reset { ticket, code }) => {
                    let mut registry = lock(&self.registry);
                    // If it has ended already, that is what was wanted.
                    if let Some(reset) =
                        registry.streams.get_mut(&ticket).and_then(|s| s.reset.take())
                    {
                        let _ = reset.send(code);
                    }
                    Ok(Answer::default())
                }
                Ok(Action::Peers) => {
                    let changes = (!watches).then(|| self.peers.subscribe());
                    let peers = Some(self.peers.list());
                    self.tell(session, &answer(id, Ok(Answer { peers, ..Answer::default() })));
                    watches = true;
                    if let Some(changes) = changes {
                        tasks.spawn(self.clone().watch(session, changes));
                    }
                    continue;
                }
                Ok(Action::Ping) => Ok(Answer::default()),
                Ok(Action::Hello(_) | Action::Open { .. }) => {
                    refuse(Code::Invalid, "this is only for the start of a connection")
                }
                Ok(_) => refuse(Code::Unknown, "this version of the client cannot do this"),
                Err(e) => Err(e),
            };
            self.tell(session, &answer(id, outcome));
        }
    }

    async fn watch(
        self: Arc<Self>,
        session: u64,
        mut changes: broadcast::Receiver<plymesh_local::Peer>,
    ) {
        loop {
            match changes.recv().await {
                Ok(peer) => self.tell(session, &Event::Peer(peer)),
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let all = self.peers.list();
                    all.into_iter().for_each(|p| self.tell(session, &Event::Peer(p)));
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    }

    fn accept(&self, session: u64, app: &str, name: String, kind: Kind) -> Outcome {
        if !is_name(&name) {
            return refuse(Code::Invalid, "this cannot be a name");
        }
        let mut registry = lock(&self.registry);
        if registry.names.values().filter(|(s, _)| *s == session).count() >= MAX_NAMES {
            return refuse(Code::Busy, "too many names");
        }
        let key = (app.to_owned(), name);
        if registry.names.get(&key).is_some_and(|(s, _)| *s != session) {
            return refuse(Code::Busy, "the application runs already and has this name");
        }
        registry.names.insert(key, (session, kind));
        Ok(Answer::default())
    }

    /// Something that the application can take within a few seconds.
    fn ticket(self: &Arc<Self>, session: u64, app: String, node: NodeId) -> Option<Ticket> {
        let id = new_secret().ok()?;
        let ((open, opened), (reset, resets)) = (oneshot::channel(), oneshot::channel());
        let mut registry = lock(&self.registry);
        if registry.streams.values().filter(|s| s.app == app).count() >= MAX_STREAMS {
            return None;
        }
        let running = Running { session, app, node, open: Some(open), reset: Some(reset) };
        registry.streams.insert(id.clone(), running);
        drop(registry);
        Some(Ticket { sessions: self.clone(), id, open: opened, reset: resets })
    }

    /// Opens a stream to another node. The application gets a ticket for it.
    async fn connect(
        self: &Arc<Self>,
        session: u64,
        app: String,
        node: &str,
        name: String,
        kind: Kind,
    ) -> Outcome {
        if !is_name(&name) {
            return refuse(Code::Invalid, "this cannot be a name");
        }
        let visit = {
            let registry = lock(&self.registry);
            let visit = registry.sessions.get(&session).and_then(|s| s.visit.as_ref());
            visit.filter(|(text, _)| text == node).map(|(_, visit)| visit.clone())
        };
        let (node, link) = match visit {
            Some(visit) => {
                let link = visit.reach().await.or_else(|e| fail(&e))?;
                (link.connection.peer(), link)
            }
            None => {
                let node = self.find(node)?;
                let Some(link) = self.peers.reach(&node, REACH).await else {
                    return refuse(Code::Offline, "the node cannot be reached");
                };
                (node, link)
            }
        };
        let channel = (kind == Kind::Datagrams).then(|| link.channel());
        let number = channel.as_ref().map(|c| c.number);
        let header = wire::Header { app: app.clone(), name, channel: number };
        let ask = async {
            let (mut send, mut recv) = link.connection.open_bi().await.map_err(io::Error::other)?;
            header.write(&mut send).await?;
            Ok::<_, io::Error>((wire::read_answer(&mut recv).await?, send, recv))
        };
        let (theirs, send, recv) = match timeout(ANSWER, ask).await {
            Ok(Ok((Ok(theirs), send, recv))) => (theirs, send, recv),
            Ok(Ok((Err(Code::Denied), ..))) => {
                return refuse(Code::Denied, "the other node does not permit this");
            }
            Ok(Ok((Err(_), ..))) => {
                return refuse(Code::Unavailable, "the application does not run on the other node");
            }
            Ok(Err(error)) => {
                debug!(%error, "cannot open a stream");
                if let Some(code) = early(&error) {
                    let text = format!("the application there refused with code {code}");
                    return Err(Refused { code: Code::Reset, reset: Some(code), text });
                }
                return refuse(Code::Offline, "the connection to the node was lost");
            }
            Err(_) => return refuse(Code::Offline, "the other node does not answer"),
        };
        let channels = match (channel, theirs) {
            (None, _) => None,
            (Some(ours), Some(theirs)) => Some((ours, theirs)),
            (Some(_), None) => return refuse(Code::Unavailable, "the other node is too old"),
        };
        let Some(mut ticket) = self.ticket(session, app, node) else {
            return refuse(Code::Busy, "too many streams");
        };
        let id = ticket.id.clone();
        let mut carried = Carried { _in_use: link.hold(), link, send, recv, channels };
        tokio::spawn(async move {
            match ticket.taken().await {
                Taken::Open(reader, writer) => carried.run(session, ticket, reader, writer).await,
                Taken::Reset(code) => carried.give_up(code),
                Taken::No => {}
            }
        });
        Ok(Answer { ticket: Some(id), ..Answer::default() })
    }

    /// Whether another node can reach a name of an application now.
    fn admits(&self, header: &wire::Header, node: &NodeId) -> Outcome<(u64, Kind)> {
        let key = (header.app.clone(), header.name.clone());
        let registry = lock(&self.registry);
        let found = registry.names.get(&key).copied();
        let session = found.and_then(|(s, _)| registry.sessions.get(&s));
        let is_allowed = match session.and_then(|s| Some((s.nodes.as_ref()?, &s.code))) {
            Some((nodes, code)) => {
                nodes.contains(node) || code.as_ref().is_some_and(|c| c.admits(node))
            }
            None => self.state.is_allowed(&header.app, node),
        };
        if !is_allowed {
            return refuse(Code::Denied, "not permitted");
        }
        let wanted = if header.channel.is_some() { Kind::Datagrams } else { Kind::Stream };
        match found {
            Some((session, kind)) if kind == wanted => Ok((session, kind)),
            _ => refuse(Code::Unavailable, "nobody accepts this"),
        }
    }

    /// Offers a stream of another node to the application that it is for.
    pub async fn dispatch(self: Arc<Self>, incoming: Incoming) {
        let Incoming { header, link, mut send, recv } = incoming;
        let node = link.connection.peer();
        let offer = self.admits(&header, &node).and_then(|(session, kind)| {
            let ticket = self.ticket(session, header.app.clone(), node);
            let busy = || refuse(Code::Busy, "too many streams");
            ticket.map_or_else(busy, |ticket| Ok((session, kind, ticket)))
        });
        let (session, kind, mut ticket) = match offer {
            Ok(offer) => offer,
            Err(e) => {
                debug!(app = header.app, %node, code = ?e.code, "refused a stream");
                let _ = wire::write_answer(&mut send, Err(e.code)).await;
                let _ = send.finish();
                return;
            }
        };
        let event = Event::Stream {
            ticket: ticket.id.clone(),
            node: node.to_string(),
            name: header.name,
            kind,
        };
        self.tell(session, &event);
        let (reader, writer) = match ticket.taken().await {
            Taken::Open(reader, writer) => (reader, writer),
            // Before the answer, this means that the application has refused.
            Taken::Reset(code) => return send.reset(code),
            Taken::No => {
                let _ = wire::write_answer(&mut send, Err(Code::Unavailable)).await;
                let _ = send.finish();
                return;
            }
        };
        let channels = header.channel.map(|theirs| (link.channel(), theirs));
        let ours = channels.as_ref().map(|(ours, _)| ours.number);
        if wire::write_answer(&mut send, Ok(ours)).await.is_err() {
            return self.tell(session, &Event::Closed { ticket: ticket.id.clone(), code: None });
        }
        let mut carried = Carried { _in_use: link.hold(), link, send, recv, channels };
        carried.run(session, ticket, reader, writer).await;
    }

    /// Applications that wait for approval.
    pub fn waiting(&self) -> Vec<String> {
        lock(&self.registry).approvals.keys().cloned().collect()
    }

    pub fn is_running(&self, app: &str) -> bool {
        lock(&self.registry).sessions.values().any(|s| s.app == app)
    }

    /// Lets an application in that waits. Returns whether there is one.
    pub fn approve(&self, app: &str) -> io::Result<bool> {
        let Some(sender) = lock(&self.registry).approvals.remove(app) else { return Ok(false) };
        let token = self.state.approve(app)?;
        // Another program may have had the name.
        self.end(app);
        if sender.send(token).is_err() {
            self.state.remove_app(app)?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Cuts off an application.
    pub fn end(&self, app: &str) {
        let sessions = lock(&self.registry);
        sessions.sessions.values().filter(|s| s.app == app).for_each(|s| s.end.notify_one());
        drop(sessions);
        self.cut(app, None);
    }

    /// Ends the streams of an application, all or those with one node.
    pub fn cut(&self, app: &str, node: Option<&NodeId>) {
        let mut registry = lock(&self.registry);
        for s in registry.streams.values_mut() {
            if s.app == app && node.is_none_or(|n| s.node == *n) {
                s.reset.take().map(|r| r.send(0));
            }
        }
    }
}

/// Until the application has closed the connection, or sends something.
async fn ended(reader: &mut Reader) {
    if reader.fill_buf().await.is_ok_and(|b| !b.is_empty()) {
        std::future::pending::<()>().await;
    }
}

async fn write_lines(mut lines: mpsc::Receiver<Vec<u8>>, mut writer: Writer) {
    while let Some(line) = lines.recv().await {
        if writer.write_all(&line).await.is_err() {
            return;
        }
    }
}

/// A stream between an application and another node.
struct Carried {
    _in_use: InUse,
    link: Link,
    send: SendStream,
    recv: RecvStream,
    /// For datagrams, ours and theirs. The stream only shows how long they are wanted.
    channels: Option<(Channel, u32)>,
}

/// Why a stream ended early: the code of the other side, or nothing if the connection was lost.
type Early = Option<u64>;

fn early(e: &io::Error) -> Early {
    match e.get_ref().and_then(|e| e.downcast_ref()) {
        Some(StreamError::Reset(code) | StreamError::Stopped(code)) => Some(*code),
        _ => None,
    }
}

impl Carried {
    fn give_up(&mut self, code: u64) {
        self.send.reset(code);
        self.recv.stop(code);
    }

    async fn run(
        &mut self,
        session: u64,
        mut ticket: Ticket,
        mut reader: Reader,
        mut writer: Writer,
    ) {
        let connection = self.link.connection.clone();
        let (down_ended, is_down_ended) = watch::channel(false);
        let wait_down = || {
            let mut ended = is_down_ended.clone();
            async move { drop(ended.wait_for(|e| *e).await) }
        };
        let (link, send, recv) = (&self.link, &mut self.send, &mut self.recv);
        let (ours, theirs) = match &mut self.channels {
            Some((ours, theirs)) => (Some(ours), Some(*theirs)),
            None => (None, None),
        };
        let up = async {
            let result = tokio::select! {
                biased;
                result = async {
                    match theirs {
                        Some(theirs) => datagrams_up(&mut reader, link, theirs, send).await,
                        None => stream_up(&mut reader, send).await,
                    }
                } => result,
                _ = connection.closed() => Err(None),
            };
            if let Err(Some(_)) = result {
                // Otherwise the application could wait forever to write, and not read.
                tokio::select! {
                    () = discard(&mut reader) => {}
                    () = async { wait_down().await; sleep(LAST_WORDS).await } => {}
                }
            }
            // Something may still be there to read, even if the connection was lost.
            wait_down().await;
            result
        };
        let down = async {
            let result = match ours {
                Some(ours) => datagrams_down(ours, recv, &mut writer).await,
                None => stream_down(recv, &mut writer).await,
            };
            if let Err(e) = result {
                return e;
            }
            down_ended.send_replace(true);
            std::future::pending().await
        };
        let result = tokio::select! {
            Ok(code) = &mut ticket.reset => {
                self.give_up(code);
                return;
            }
            result = up => result,
            e = down => Err(e),
        };
        if let Err(code) = result {
            // Before the connection of the application ends.
            ticket.sessions.tell(session, &Event::Closed { ticket: ticket.id.clone(), code });
        }
    }
}

async fn discard(reader: &mut Reader) {
    while let Ok(data @ [_, ..]) = reader.fill_buf().await {
        let len = data.len();
        reader.consume(len);
    }
}

/// Until everything from the application has arrived on the other side.
async fn stream_up(reader: &mut Reader, send: &mut SendStream) -> Result<(), Early> {
    loop {
        let len = match reader.fill_buf().await {
            Ok([]) => break,
            Ok(data) => send.write(data).await.map_err(|e| early(&e))?,
            Err(_) => {
                // The application has crashed.
                send.reset(0);
                return Ok(());
            }
        };
        reader.consume(len);
    }
    send.shutdown().await.map_err(|e| early(&e))?;
    send.delivered().await.map_err(|e| early(&e.into()))
}

async fn stream_down(recv: &mut RecvStream, writer: &mut Writer) -> Result<(), Early> {
    let mut buf = vec![0; BUFFER];
    loop {
        let len = recv.read(&mut buf).await.map_err(|e| early(&e))?;
        if len == 0 {
            // If the application is gone, it does not matter.
            let _ = writer.shutdown().await;
            return Ok(());
        }
        if writer.write_all(&buf[..len]).await.is_err() {
            recv.stop(0);
            return Ok(());
        }
    }
}

async fn datagrams_up(
    reader: &mut Reader,
    link: &Link,
    theirs: u32,
    send: &mut SendStream,
) -> Result<(), Early> {
    while let Ok(Some(data)) = read_datagram(reader).await {
        send_datagram(link, theirs, &data).map_err(|_| None)?;
    }
    send.shutdown().await.map_err(|e| early(&e))
}

async fn datagrams_down(
    ours: &mut Channel,
    recv: &mut RecvStream,
    writer: &mut Writer,
) -> Result<(), Early> {
    let mut buf = [0; 1];
    let end = recv.read(&mut buf);
    tokio::pin!(end);
    loop {
        tokio::select! {
            biased;
            Some(data) = ours.datagrams.recv() => {
                if write_datagram(writer, &data).await.is_err() {
                    return Ok(());
                }
            }
            end = &mut end => {
                end.map_err(|e| early(&e))?;
                let _ = writer.shutdown().await;
                return Ok(());
            }
        }
    }
}

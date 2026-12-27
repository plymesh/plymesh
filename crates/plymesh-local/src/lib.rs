//! Lets applications use the Plymesh node of their computer, so that they need neither keys nor
//! connections of their own.
//!
//! The node is `plymesh-client`. It only talks to nodes that the user has added, and other nodes
//! can only reach an application if the user permits it.
//!
//! ```no_run
//! use plymesh_local::{App, Entry, Event, Hello, Kind};
//! use tokio::io::{AsyncReadExt, AsyncWriteExt};
//!
//! # async fn run(token: Option<String>) -> std::io::Result<()> {
//! let entry = Entry::load(&plymesh_local::directory()?)?;
//! // Without a token, this waits until the user approves the application.
//! let hello = Hello { app: "example.com/greeter".into(), token, ..Hello::default() };
//! let (app, mut events) = App::start(&entry, hello, || eprintln!("please approve")).await?;
//! // Keep `app.welcome().token` for the next time.
//!
//! app.accept("greet", Kind::Stream).await?;
//! while let Some(event) = events.recv().await {
//!     if let Event::Stream { ticket, node, .. } = event {
//!         let mut stream = app.open(&ticket).await?;
//!         stream.write_all(format!("hello {node}").as_bytes()).await?;
//!         stream.shutdown().await?;
//!     }
//! }
//!
//! // On another node:
//! let mut stream = app.connect("laptop", "greet", Kind::Stream).await?;
//! let mut greeting = String::new();
//! stream.read_to_string(&mut greeting).await?;
//! # Ok(())
//! # }
//! ```
//!
//! Applications in other languages need no library, see `docs/app/local.md`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::task::{Context, Poll};
use std::{env, fmt, fs, io};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    ReadBuf, ReadHalf, WriteHalf, split,
};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};

pub mod format;

pub use format::{Action, Answer, Code, Event, Hello, Kind, Offer, Peer, Welcome};

/// The file that tells where the client is, in its [`directory`].
pub const ENTRY_FILE: &str = "local.json";
/// Another directory, instead of the usual one.
pub const DIRECTORY_VARIABLE: &str = "PLYMESH_DIR";

/// Where the client is that applications of this user should use: the one that the user runs, or
/// otherwise the one that runs as a service of the system.
pub fn directory() -> io::Result<PathBuf> {
    let user = user_directory();
    if env::var_os(DIRECTORY_VARIABLE).is_some_and(|v| !v.is_empty())
        || user.as_ref().is_ok_and(|dir| is_running(dir))
    {
        return user;
    }
    match service_directory() {
        // Not everybody may be allowed to use it.
        Some(dir) if Entry::load(&dir).is_ok() => Ok(dir),
        _ => user,
    }
}

/// Where the client keeps its files if this user runs it.
pub fn user_directory() -> io::Result<PathBuf> {
    let usual = || {
        if cfg!(windows) {
            return get("LOCALAPPDATA").map(|dir| dir.join("Plymesh"));
        }
        if cfg!(target_os = "macos") {
            return get("HOME").map(|home| home.join("Library/Application Support/Plymesh"));
        }
        let config = || get("HOME").map(|home| home.join(".config"));
        get("XDG_CONFIG_HOME").or_else(config).map(|dir| dir.join("plymesh"))
    };
    get(DIRECTORY_VARIABLE)
        .or_else(usual)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "this user has no home directory"))
}

/// Where the [`ENTRY_FILE`] is if the client runs as a service. Only administrators can create
/// this directory, so nobody else can pretend to be the service.
pub fn service_directory() -> Option<PathBuf> {
    if cfg!(windows) {
        return get("ProgramFiles").map(|dir| dir.join("Plymesh").join("run"));
    }
    Some(if cfg!(target_os = "macos") { "/var/run/plymesh" } else { "/run/plymesh" }.into())
}

fn get(name: &str) -> Option<PathBuf> {
    env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// The file stays after a crash.
fn is_running(directory: &Path) -> bool {
    let Ok(entry) = Entry::load(directory) else { return false };
    match entry.address.split_once(':') {
        Some(("tcp", addr)) => std::net::TcpStream::connect(addr).is_ok(),
        #[cfg(unix)]
        Some(("unix", path)) => std::os::unix::net::UnixStream::connect(path).is_ok(),
        _ => false,
    }
}

/// Where the client is, and proof that the application may talk to it. Only the user can read
/// the file, and it changes with every start.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// `unix:` and a path, or `tcp:` and an address.
    pub address: String,
    pub secret: String,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Entry({})", self.address)
    }
}

impl Entry {
    pub fn load(directory: &Path) -> io::Result<Self> {
        let path = directory.join(ENTRY_FILE);
        let text = fs::read_to_string(&path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => {
                io::Error::new(io::ErrorKind::NotFound, "plymesh-client is not running")
            }
            kind => io::Error::new(kind, format!("{}: {e}", path.display())),
        })?;
        serde_json::from_str(&text).map_err(|e| invalid(format!("{}: {e}", path.display())))
    }

    /// A new connection to the client.
    pub async fn connect(&self) -> io::Result<Stream> {
        let result = match self.address.split_once(':') {
            Some(("tcp", addr)) => TcpStream::connect(addr).await.map(Stream::from),
            #[cfg(unix)]
            Some(("unix", path)) => UnixStream::connect(path).await.map(Stream::from),
            _ => Err(invalid("the client has an address of an unknown kind")),
        };
        result.map_err(|e| match e.kind() {
            // It left the file behind.
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                io::Error::new(e.kind(), "plymesh-client is not running")
            }
            _ => e,
        })
    }
}

fn invalid(text: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.into())
}

/// The client did not do something. [`io::Error`]s of this crate contain this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: Code,
    /// Only for [`Code::Reset`]: what the application on the other node said.
    pub reset: Option<u64>,
    pub text: String,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Refused {}

impl Refused {
    /// The reason, if the client refused something.
    pub fn code_of(e: &io::Error) -> Option<Code> {
        e.get_ref()?.downcast_ref::<Self>().map(|r| r.code)
    }

    fn check(answer: Answer) -> io::Result<Answer> {
        if answer.ok {
            return Ok(answer);
        }
        let code = answer.error.unwrap_or(Code::Other);
        let text = answer.text.unwrap_or_else(|| format!("the client refused: {code:?}"));
        Err(io::Error::other(Self { code, reset: answer.code, text }))
    }
}

/// An application that the client knows. It stays registered as long as this exists.
pub struct App {
    entry: Entry,
    welcome: Welcome,
    writer: tokio::sync::Mutex<WriteHalf<Stream>>,
    next: AtomicU64,
    waiting: Arc<Mutex<Waiting>>,
    streams: Arc<Mutex<Streams>>,
    reader: tokio::task::JoinHandle<()>,
}

/// Set once a stream has ended before its end. There is no code if the connection was lost.
type Ending = OnceLock<Option<u64>>;
/// The streams that the application still has, by ticket.
type Streams = HashMap<String, Weak<Ending>>;

/// Who waits for which answer. Nothing after the connection has ended.
type Waiting = Option<HashMap<u64, oneshot::Sender<Answer>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl App {
    /// Registers an application, with the secret of `entry`. Calls `on_approval` if the user
    /// has to approve it first, and then waits for that. The events end when the client stops.
    pub async fn start(
        entry: &Entry,
        mut hello: Hello,
        on_approval: impl FnOnce(),
    ) -> io::Result<(Self, mpsc::UnboundedReceiver<Event>)> {
        hello.secret.clone_from(&entry.secret);
        let (reader, mut writer) = split(entry.connect().await?);
        let mut reader = BufReader::new(reader);
        write_line(&mut writer, &numbered(0, &Action::Hello(hello))).await?;
        let mut on_approval = Some(on_approval);
        let welcome = loop {
            match read_message(&mut reader).await? {
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
                Some(Message::Event(Event::Approval)) => {
                    on_approval.take().into_iter().for_each(|f| f());
                }
                Some(Message::Event(_)) => {}
                Some(Message::Answer(a)) => {
                    let welcome = Refused::check(a)?.welcome;
                    break welcome.ok_or_else(|| invalid("the answer is incomplete"))?;
                }
            }
        };
        if welcome.version != format::VERSION {
            return Err(invalid("this version of plymesh-client is not supported"));
        }
        let (events, received) = mpsc::unbounded_channel();
        let waiting = Arc::new(Mutex::new(Some(HashMap::new())));
        let streams = Arc::default();
        let reader = tokio::spawn(read_all(reader, waiting.clone(), Arc::clone(&streams), events));
        let (entry, writer, next) =
            (entry.clone(), tokio::sync::Mutex::new(writer), AtomicU64::new(1));
        Ok((Self { entry, welcome, writer, next, waiting, streams, reader }, received))
    }

    pub fn welcome(&self) -> &Welcome {
        &self.welcome
    }

    async fn ask(&self, action: &Action) -> io::Result<Answer> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (sender, answer) = oneshot::channel();
        match &mut *lock(&self.waiting) {
            Some(waiting) => drop(waiting.insert(id, sender)),
            None => return Err(stopped()),
        }
        write_line(&mut *self.writer.lock().await, &numbered(id, action)).await?;
        Refused::check(answer.await.map_err(|_| stopped())?)
    }

    /// From now on, other nodes can open streams under this name if the user permits it. Each
    /// is an [`Event::Stream`].
    pub async fn accept(&self, name: &str, kind: Kind) -> io::Result<()> {
        self.ask(&Action::Accept { name: name.into(), kind }).await.map(drop)
    }

    /// Opens a stream to the same application on another node, given by its ID or the name that
    /// the user gave it.
    pub async fn connect(&self, node: &str, name: &str, kind: Kind) -> io::Result<Stream> {
        let action = Action::Connect { node: node.into(), name: name.into(), kind };
        let ticket = self.ask(&action).await?.ticket;
        self.open(&ticket.ok_or_else(|| invalid("the answer is incomplete"))?).await
    }

    /// Takes a stream from an [`Event::Stream`].
    pub async fn open(&self, ticket: &str) -> io::Result<Stream> {
        let ending = Arc::default();
        {
            let mut streams = lock(&self.streams);
            streams.retain(|_, s| s.strong_count() > 0);
            streams.insert(ticket.into(), Arc::downgrade(&ending));
        }
        let mut stream = self.entry.connect().await?;
        write_line(&mut stream, &Action::Open { ticket: ticket.into() }).await?;
        // The data follows immediately, so nothing more may be read.
        let mut line = Vec::new();
        loop {
            match stream.read_u8().await? {
                b'\n' => break,
                b => line.push(b),
            }
            if line.len() > format::MAX_LINE {
                return Err(invalid("the answer is too long"));
            }
        }
        Refused::check(serde_json::from_slice(&line)?)?;
        (stream.ticket, stream.ending) = (ticket.into(), ending);
        Ok(stream)
    }

    /// Whether a stream has really ended, after its last byte was read. Otherwise the other
    /// side gave it up, or the connection was lost: these look the same when reading. The
    /// [`Stream`] must still exist, or a half of it.
    pub async fn check_end(&self, ticket: &str) -> io::Result<()> {
        let ending = lock(&self.streams).get(ticket).and_then(Weak::upgrade);
        // The event was sent before the end, so it is here before this answer.
        self.ask(&Action::Ping).await?;
        match ending.as_ref().and_then(|e| e.get()) {
            None => Ok(()),
            Some(Some(code)) => {
                let text = format!("the other side gave up the stream with code {code}");
                Err(io::Error::new(io::ErrorKind::ConnectionReset, text))
            }
            Some(None) => {
                let text = "the connection to the other node was lost";
                Err(io::Error::new(io::ErrorKind::ConnectionAborted, text))
            }
        }
    }

    /// Gives up a stream in both directions, or refuses one before it was opened. The other
    /// side gets the code, as [`Event::Closed`] or [`Code::Reset`].
    pub async fn reset(&self, ticket: &str, code: u64) -> io::Result<()> {
        self.ask(&Action::Reset { ticket: ticket.into(), code }).await.map(drop)
    }

    /// The nodes that the user has added. From now on, there is an [`Event::Peer`] whenever one
    /// of them changes.
    pub async fn peers(&self) -> io::Result<Vec<Peer>> {
        Ok(self.ask(&Action::Peers).await?.peers.unwrap_or_default())
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "plymesh-client has stopped")
}

enum Message {
    Answer(Answer),
    Event(Event),
}

/// Returns nothing at the end.
async fn read_message(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Message>> {
    let Some(line) = read_line(reader).await? else { return Ok(None) };
    let value: Value = serde_json::from_slice(&line)?;
    let is_event = value.get("event").is_some();
    Ok(Some(match is_event {
        true => Message::Event(serde_json::from_value(value)?),
        false => Message::Answer(serde_json::from_value(value)?),
    }))
}

async fn read_all(
    mut reader: BufReader<ReadHalf<Stream>>,
    waiting: Arc<Mutex<Waiting>>,
    streams: Arc<Mutex<Streams>>,
    events: mpsc::UnboundedSender<Event>,
) {
    while let Ok(Some(message)) = read_message(&mut reader).await {
        match message {
            Message::Event(e) => {
                if let Event::Closed { ticket, code } = &e
                    && let Some(ending) = lock(&streams).get(ticket).and_then(Weak::upgrade)
                {
                    let _ = ending.set(*code);
                }
                // Nobody has to want them.
                let _ = events.send(e);
            }
            Message::Answer(a) => {
                let id = a.id.unwrap_or_default();
                if let Some(sender) = lock(&waiting).as_mut().and_then(|w| w.remove(&id)) {
                    let _ = sender.send(a);
                }
            }
        }
    }
    *lock(&waiting) = None;
}

fn numbered(id: u64, action: &Action) -> Value {
    let mut value = serde_json::to_value(action).expect("text and numbers can be written");
    value["id"] = id.into();
    value
}

/// The next line without its end, or nothing if there are no more.
pub async fn read_line(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let mut limited = reader.take(format::MAX_LINE as u64);
    if limited.read_until(b'\n', &mut line).await? == 0 {
        return Ok(None);
    }
    match line.pop() {
        Some(b'\n') => Ok(Some(line)),
        _ => Err(invalid("a line is too long or incomplete")),
    }
}

pub async fn write_line(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &impl Serialize,
) -> io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    writer.write_all(&line).await
}

/// Sends a datagram into a stream of [`Kind::Datagrams`]. One that is larger than
/// [`Welcome::max_datagram`] gets lost.
pub async fn write_datagram(writer: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    writer.write_all(&[&len.to_be_bytes(), data].concat()).await
}

/// The next datagram from a stream of [`Kind::Datagrams`], or nothing after its end.
pub async fn read_datagram(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0; 2];
    if reader.read(&mut len[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut len[1..]).await?;
    let mut data = vec![0; u16::from_be_bytes(len).into()];
    reader.read_exact(&mut data).await?;
    Ok(Some(data))
}

/// A connection to the client, which carries a stream or datagrams to another node.
///
/// Shutting down the writing half ends that direction. If the program ends instead, the other
/// side sees the same, so say at the end of your data that it is complete if that matters.
/// [`App::check_end`] tells whether the end is one, as far as the client knows.
#[derive(Debug)]
pub struct Stream {
    inner: Inner,
    ticket: String,
    ending: Arc<Ending>,
}

#[cfg(unix)]
const UNIX_BUFFER: usize = 128 * 1024;

#[derive(Debug)]
enum Inner {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl Stream {
    fn new(inner: Inner) -> Self {
        Self { inner, ticket: String::new(), ending: Arc::default() }
    }

    /// For [`App::reset`] and [`App::check_end`], and to recognise an [`Event::Closed`].
    pub fn ticket(&self) -> &str {
        &self.ticket
    }
}

impl From<TcpStream> for Stream {
    fn from(stream: TcpStream) -> Self {
        // Small messages should not wait. If this fails, they do.
        let _ = stream.set_nodelay(true);
        Self::new(Inner::Tcp(stream))
    }
}

#[cfg(unix)]
impl From<UnixStream> for Stream {
    fn from(stream: UnixStream) -> Self {
        // macOS has only 8 KiB otherwise. If this fails, it is just slower.
        let socket = socket2::SockRef::from(&stream);
        if socket.send_buffer_size().is_ok_and(|size| size < UNIX_BUFFER) {
            let _ = socket.set_send_buffer_size(UNIX_BUFFER);
            let _ = socket.set_recv_buffer_size(UNIX_BUFFER);
        }
        Self::new(Inner::Unix(stream))
    }
}

macro_rules! forward {
    ($self:ident, $s:ident => $e:expr) => {
        match &mut $self.inner {
            Inner::Tcp($s) => $e,
            #[cfg(unix)]
            Inner::Unix($s) => $e,
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        forward!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        forward!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        forward!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        forward!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}

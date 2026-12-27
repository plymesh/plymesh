//! Sends files to another node. A transfer that was interrupted continues where it stopped.
//!
//! Each file has a stream of its own. First come lines of JSON: the sender's [`Offer`], the
//! [`Reply`] with what is there already, and where the sender [`Start`]s. Then come the rest of
//! the file and the SHA-256 of all of it, and at last a [`Done`] from the other side.

use std::collections::HashSet;
use std::io::{self, IsTerminal, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use plymesh_local::{App, Code, Event, Kind, Refused, Stream, Welcome, read_line, write_line};
use plymesh_system::files::hex;
use serde::{Deserialize, Serialize};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::time::{Instant, sleep};

use crate::lock;
use plymesh_client_commands::is_code;
use plymesh_client_commands::own::{Audience, Own, shown, stopped};

const APP: &str = "plymesh/files";
const NAME: &str = "send";
const BUFFER: usize = 128 * 1024;
const HASH: usize = 32;
/// Between attempts to continue.
const RETRY: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(30)];
/// Most bytes in the name of a file, so that there is space for an addition.
const MAX_FILE_NAME: usize = 200;

#[derive(Serialize, Deserialize)]
struct Offer {
    name: String,
    size: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Reply {
    /// So many bytes are there from an earlier attempt, with this hash.
    offset: u64,
    sha256: String,
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Start {
    /// Zero if the file is another one.
    offset: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Done {
    /// The name that the file has there.
    name: String,
    error: Option<String>,
}

fn failed(text: impl Into<String>) -> io::Error {
    io::Error::other(text.into())
}

fn at(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

async fn read_json<T: serde::de::DeserializeOwned>(
    stream: &mut BufReader<Stream>,
) -> io::Result<T> {
    let line = read_line(stream).await?.ok_or(io::ErrorKind::UnexpectedEof)?;
    Ok(serde_json::from_slice(&line)?)
}

/// Copies exactly `len` bytes, and hashes them. `progress` gets the size of each part.
async fn copy(
    from: &mut (impl AsyncReadExt + Unpin),
    to: &mut (impl AsyncWriteExt + Unpin),
    hash: &mut Context,
    mut len: u64,
    mut progress: impl FnMut(u64),
) -> io::Result<()> {
    let mut buf = vec![0; BUFFER];
    while len > 0 {
        let max = usize::try_from(len).map_or(BUFFER, |l| l.min(BUFFER));
        let n = from.read(&mut buf[..max]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        hash.update(&buf[..n]);
        to.write_all(&buf[..n]).await?;
        len -= n as u64;
        progress(n as u64);
    }
    Ok(())
}

/// Why sending failed.
enum Failure {
    /// The connection was lost. It can continue later.
    Lost(io::Error),
    Final(io::Error),
}

/// Sends a file to a node, or to whoever a code is from. Returns its name there. If the connection is lost in the meantime, this
/// continues once the other node is there again.
pub async fn send(own: &Own, node: &str, path: &Path) -> io::Result<String> {
    let (app, _events) = own.start_for(APP, node).await?;
    let mut delay = RETRY[0];
    let mut has_started = false;
    let mut progress = Progress::new(path);
    loop {
        let error = match attempt(&app, node, path, &mut has_started, &mut progress).await {
            Ok(name) => return Ok(name),
            Err(Failure::Final(e)) => return Err(e),
            Err(Failure::Lost(e)) if !has_started => return Err(e),
            Err(Failure::Lost(e)) => e,
        };
        // Also if the client itself has stopped.
        app.peers().await?;
        progress.note(&format!("{error}, trying again"));
        sleep(delay).await;
        delay = (2 * delay).min(RETRY[1]);
    }
}

async fn attempt(
    app: &App,
    node: &str,
    path: &Path,
    has_started: &mut bool,
    progress: &mut Progress,
) -> Result<String, Failure> {
    use Failure::{Final, Lost};
    let file = |e: io::Error| Final(at(path, &e));
    let mut source = File::open(path).await.map_err(file)?;
    let meta = source.metadata().await.map_err(file)?;
    if !meta.is_file() {
        return Err(Final(failed(format!("{}: only files can be sent", path.display()))));
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let size = meta.len();
    let stream =
        app.connect(node, NAME, Kind::Stream).await.map_err(|e| match Refused::code_of(&e) {
            Some(Code::Offline) => Lost(e),
            // The code has ended, and will not be valid again.
            Some(Code::Denied) if *has_started && is_code(node) => Final(e),
            Some(Code::Denied | Code::Unavailable) => {
                let node = shown(node);
                let e = format!("{node} does not receive files, or not from this computer");
                // Later, the other client may only be there earlier than who receives files.
                if *has_started { Lost(failed(e)) } else { Final(failed(e)) }
            }
            _ => Final(e),
        })?;
    let mut stream = BufReader::new(stream);
    write_line(&mut stream, &Offer { name, size }).await.map_err(Lost)?;
    let there: Reply = read_json(&mut stream).await.map_err(Lost)?;
    if let Some(e) = there.error {
        let e = failed(format!("{}: {}", shown(node), printable(&e)));
        // The other side may not have noticed yet that the last attempt has ended.
        return Err(if *has_started { Lost(e) } else { Final(e) });
    }
    *has_started = true;

    let mut hash = Context::new(&SHA256);
    let mut offset = 0;
    if (1..=size).contains(&there.offset) {
        let nowhere = &mut tokio::io::sink();
        copy(&mut source, nowhere, &mut hash, there.offset, |_| {}).await.map_err(file)?;
        offset = there.offset;
        if hex(hash.clone().finish().as_ref()) != there.sha256 {
            (offset, hash) = (0, Context::new(&SHA256));
            source.seek(SeekFrom::Start(0)).await.map_err(file)?;
        }
    }
    write_line(&mut stream, &Start { offset }).await.map_err(Lost)?;
    progress.start(offset, size);
    // Reading and writing fail for different reasons.
    let mut buf = vec![0; BUFFER];
    let mut left = size - offset;
    while left > 0 {
        let max = usize::try_from(left).map_or(BUFFER, |l| l.min(BUFFER));
        let n = source.read(&mut buf[..max]).await.map_err(file)?;
        if n == 0 {
            return Err(Final(failed(format!("{} became shorter", path.display()))));
        }
        hash.update(&buf[..n]);
        stream.write_all(&buf[..n]).await.map_err(Lost)?;
        left -= n as u64;
        progress.add(n as u64);
    }
    stream.write_all(hash.finish().as_ref()).await.map_err(Lost)?;
    stream.shutdown().await.map_err(Lost)?;
    let done: Done = read_json(&mut stream).await.map_err(Lost)?;
    progress.end();
    match done.error {
        Some(e) => Err(Final(failed(format!("{}: {}", shown(node), printable(&e))))),
        None => Ok(printable(&done.name)),
    }
}

/// Shows how far it is, if someone looks.
struct Progress {
    name: String,
    is_shown: bool,
    done: u64,
    size: u64,
    /// When it was shown last, and what was done then.
    last: (Instant, u64),
}

impl Progress {
    fn new(path: &Path) -> Self {
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let is_shown = io::stderr().is_terminal();
        Self { name, is_shown, done: 0, size: 0, last: (Instant::now(), 0) }
    }

    fn start(&mut self, done: u64, size: u64) {
        (self.done, self.size, self.last) = (done, size, (Instant::now(), done));
    }

    fn add(&mut self, len: u64) {
        self.done += len;
        let (then, before) = self.last;
        let passed = then.elapsed();
        if !self.is_shown || passed < Duration::from_secs(1) {
            return;
        }
        let speed = (self.done - before) as f64 / passed.as_secs_f64();
        let percent = 100 * self.done / self.size.max(1);
        let speed = format_size(speed as u64);
        eprint!("\r\x1b[K{}: {percent}% of {}, {speed}/s", self.name, format_size(self.size));
        self.last = (Instant::now(), self.done);
    }

    fn end(&self) {
        if self.is_shown {
            eprint!("\r\x1b[K");
        }
    }

    fn note(&self, text: &str) {
        self.end();
        eprintln!("{}: {text}", self.name);
    }
}

pub fn format_size(bytes: u64) -> String {
    let units = ["kB", "MB", "GB", "TB"];
    if bytes < 1000 {
        return format!("{bytes} bytes");
    }
    let mut size = bytes as f64 / 1000.0;
    let mut unit = 0;
    while size >= 1000.0 && unit + 1 < units.len() {
        size /= 1000.0;
        unit += 1;
    }
    format!("{size:.1} {}", units[unit])
}

/// A file that has arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// The name or ID of the sender.
    pub from: String,
    pub path: PathBuf,
    pub size: u64,
}

/// Puts files from others into `directory`, as long as the client runs. Returns after everything
/// is ready, what the client has said, and something to wait for the end.
pub async fn receive<F: Fn(io::Result<Received>) + Send + Sync + 'static>(
    own: &Own,
    audience: Audience,
    directory: &Path,
    on_file: F,
) -> io::Result<(Welcome, impl Future<Output = io::Error> + use<F>)> {
    let directory = directory.to_owned();
    fs::create_dir_all(&directory).await.map_err(|e| at(&directory, &e))?;
    let (app, mut events) = own.start(APP, audience).await?;
    app.accept(NAME, Kind::Stream).await?;
    let (app, on_file) = (Arc::new(app), Arc::new(on_file));
    let busy = Arc::new(Mutex::new(HashSet::new()));
    let welcome = app.welcome().clone();
    let work = async move {
        while let Some(event) = events.recv().await {
            let Event::Stream { ticket, node, .. } = event else { continue };
            let (app, on_file) = (app.clone(), on_file.clone());
            let (directory, busy) = (directory.clone(), busy.clone());
            tokio::spawn(async move {
                let Ok(stream) = app.open(&ticket).await else { return };
                let result = take(stream, &node, &directory, &busy).await;
                let peers = app.peers().await.unwrap_or_default();
                let from = peers.into_iter().find(|p| p.node == node).map_or(node, |p| p.name);
                on_file(match result {
                    Ok((path, size)) => Ok(Received { from, path, size }),
                    Err(e) => Err(io::Error::new(e.kind(), format!("a file from {from}: {e}"))),
                });
            });
        }
        stopped()
    };
    Ok((welcome, work))
}

/// The files that are being received.
type Busy = Mutex<HashSet<PathBuf>>;

struct Claim<'a> {
    busy: &'a Busy,
    path: PathBuf,
}

impl<'a> Claim<'a> {
    fn new(busy: &'a Busy, path: PathBuf) -> Option<Self> {
        lock(busy).insert(path.clone()).then_some(Self { busy, path })
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        lock(self.busy).remove(&self.path);
    }
}

async fn take(
    stream: Stream,
    node: &str,
    directory: &Path,
    busy: &Busy,
) -> io::Result<(PathBuf, u64)> {
    let mut stream = BufReader::new(stream);
    let offer: Offer = read_json(&mut stream).await?;
    let name = clean(&offer.name);
    let id: String = node.chars().rev().take(8).collect();
    let part = directory.join(format!("{name}.{id}.part"));
    let Some(claim) = Claim::new(busy, part) else {
        let error = Some("this file is being received already".into());
        write_line(&mut stream, &Reply { error, ..Reply::default() }).await?;
        return Err(failed("it is being received already"));
    };
    let result = store(&mut stream, &offer, &name, &claim.path, directory).await;
    let done = match &result {
        Ok(path) => {
            let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
            Done { name, error: None }
        }
        // The other side cannot be told if it is gone.
        Err(_) => Done { error: Some("the file could not be stored".into()), ..Done::default() },
    };
    let is_told = write_line(&mut stream, &done).await;
    let path = result?;
    // It is here in any case.
    let _ = is_told;
    let _ = stream.shutdown().await;
    Ok((path, offer.size))
}

async fn store(
    stream: &mut BufReader<Stream>,
    offer: &Offer,
    name: &str,
    part: &Path,
    directory: &Path,
) -> io::Result<PathBuf> {
    let error = |e: io::Error| at(part, &e);
    let mut options = OpenOptions::new();
    let mut file = options.read(true).write(true).create(true).open(part).await.map_err(error)?;
    let mut there = file.metadata().await.map_err(error)?.len();
    let mut hash = Context::new(&SHA256);
    if there > offer.size {
        there = 0;
    }
    let nowhere = &mut tokio::io::sink();
    copy(&mut file, nowhere, &mut hash, there, |_| {}).await.map_err(error)?;
    let sha256 = hex(hash.clone().finish().as_ref());
    write_line(stream, &Reply { offset: there, sha256, error: None }).await?;
    let start: Start = read_json(stream).await?;
    if start.offset != there {
        if start.offset != 0 {
            return Err(failed("the sender starts at a wrong place"));
        }
        there = 0;
        hash = Context::new(&SHA256);
    }
    file.set_len(there).await.map_err(error)?;
    file.seek(SeekFrom::Start(there)).await.map_err(error)?;
    let result = copy(stream, &mut file, &mut hash, offer.size - there, |_| {}).await;
    // What has arrived is there for the next time.
    file.flush().await.map_err(error)?;
    result?;
    let mut theirs = [0; HASH];
    stream.read_exact(&mut theirs).await?;
    if hash.finish().as_ref() != theirs {
        drop(file);
        fs::remove_file(part).await.map_err(error)?;
        return Err(failed("it was damaged on the way"));
    }
    file.sync_all().await.map_err(error)?;
    drop(file);
    let path = reserve(directory, name).await?;
    fs::rename(part, &path).await.map_err(|e| at(&path, &e))?;
    Ok(path)
}

/// Creates an empty file, so that nothing gets overwritten.
async fn reserve(directory: &Path, name: &str) -> io::Result<PathBuf> {
    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem, format!(".{extension}")),
        _ => (name, String::new()),
    };
    for n in 0..10_000 {
        let path = match n {
            0 => directory.join(name),
            n => directory.join(format!("{stem} ({n}){extension}")),
        };
        match OpenOptions::new().write(true).create_new(true).open(&path).await {
            Ok(_) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(at(&path, &e)),
        }
    }
    Err(failed(format!("there are too many files with the name {name}")))
}

/// Whether it could control the terminal, or make a text look like another one.
fn is_invisible(c: char) -> bool {
    let is_direction = matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    c.is_control() || is_direction
}

/// What another computer says, so that it can be shown.
fn printable(text: &str) -> String {
    text.chars().map(|c| if is_invisible(c) { '\u{fffd}' } else { c }).collect()
}

/// Makes a name that is only a name, and possible on all systems.
fn clean(name: &str) -> String {
    let is_bad = |c: char| is_invisible(c) || r#"/\:*?"<>|"#.contains(c);
    let mut out: String = name.chars().map(|c| if is_bad(c) { '_' } else { c }).collect();
    // Shells and other programs execute or obey files such as .zshenv.
    if out.starts_with('.') {
        out.replace_range(..1, "_");
    }
    let end = out.char_indices().map(|(i, c)| i + c.len_utf8()).take_while(|e| *e <= MAX_FILE_NAME);
    out.truncate(end.last().unwrap_or(0));
    // Windows removes these.
    out.truncate(out.trim_end_matches(['.', ' ']).len());
    let base = out.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    let is_numbered = |device: &str| {
        let number = base.strip_prefix(device);
        number.is_some_and(|n| {
            n.chars().count() == 1 && n.chars().all(|c| "123456789¹²³".contains(c))
        })
    };
    let devices = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    if devices.contains(&base.as_str()) || is_numbered("COM") || is_numbered("LPT") {
        out.insert(0, '_');
    }
    if out.is_empty() { "file".into() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_files_are_harmless() {
        for (name, cleaned) in [
            ("photo.jpg", "photo.jpg"),
            ("名前 1.txt", "名前 1.txt"),
            ("../../etc/passwd", "_._.._etc_passwd"),
            (".zshenv", "_zshenv"),
            ("invoice\u{202e}fdp.exe", "invoice_fdp.exe"),
            (r"C:\x\y", "C__x_y"),
            ("a:stream", "a_stream"),
            ("..", "_"),
            ("", "file"),
            ("x. . ", "x"),
            ("nul.txt", "_nul.txt"),
            ("COM1", "_COM1"),
            ("common.txt", "common.txt"),
            ("a\nb\0", "a_b_"),
        ] {
            assert_eq!(clean(name), cleaned, "{name:?}");
        }
        assert_eq!(clean(&"ä".repeat(300)).len(), MAX_FILE_NAME);
    }

    #[test]
    fn sizes_are_readable() {
        for (size, text) in [(0, "0 bytes"), (999, "999 bytes"), (1500, "1.5 kB")] {
            assert_eq!(format_size(size), text);
        }
        assert_eq!(format_size(2_000_000_000), "2.0 GB");
        assert_eq!(format_size(u64::MAX), "18446744.1 TB");
    }
}

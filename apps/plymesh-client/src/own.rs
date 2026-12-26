//! How the commands of the client reach the running one.

use std::io;
use std::path::Path;

use aws_lc_rs::hmac;
use plymesh_local::{App, Entry, Event, Hello, Stream, write_line};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::sync::mpsc;

use crate::admin::{Command, Reply, Request};
use crate::client::OWN_FILE;
use crate::state::{hex, is_same, new_secret};

/// The backup of a network can be long.
const MAX_LINE: u64 = 8 << 20;

/// Asks the client to show that it knows the secret. After a crash, any user could wait at the
/// port that it had, for example for a code or the key of a network.
#[derive(Serialize, Deserialize)]
#[serde(tag = "do", rename = "prove")]
pub(crate) struct Challenge {
    random: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Proof {
    proof: String,
}

impl Challenge {
    pub(crate) fn answer(&self, secret: &str) -> Proof {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let text = format!("plymesh-client {}", self.random);
        Proof { proof: hex(hmac::sign(&key, text.as_bytes()).as_ref()) }
    }
}

pub struct Own {
    entry: Entry,
    secret: String,
}

impl Own {
    pub fn load(directory: &Path) -> io::Result<Self> {
        let entry = Entry::load(directory)?;
        let path = directory.join(OWN_FILE);
        let secret = std::fs::read_to_string(&path)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        Ok(Self { entry, secret })
    }

    pub async fn ask(&self, command: Command) -> io::Result<Reply> {
        let mut stream = self.connect().await?;
        write_line(&mut stream, &Request::new(self.secret.clone(), command)).await?;
        let line = read_long_line(&mut stream).await?.ok_or(io::ErrorKind::ConnectionReset)?;
        let reply: Reply = serde_json::from_slice(&line)?;
        match reply.error {
            Some(e) => Err(io::Error::other(e)),
            None => Ok(reply),
        }
    }

    /// A connection to the client, and not to somebody else.
    async fn connect(&self) -> io::Result<BufReader<Stream>> {
        let mut stream = BufReader::new(self.entry.connect().await?);
        let challenge = Challenge { random: new_secret()? };
        let line = async {
            write_line(&mut stream, &challenge).await?;
            read_long_line(&mut stream).await?.ok_or(io::ErrorKind::ConnectionReset.into())
        };
        let line = line.await.map_err(|e: io::Error| match e.kind() {
            // It hangs up at once.
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => {
                let text = "the client does not take commands from this user";
                io::Error::new(io::ErrorKind::PermissionDenied, text)
            }
            _ => e,
        })?;
        let answer = serde_json::from_slice(&line).ok().map(|p: Proof| p.proof);
        if !answer.is_some_and(|a| is_same(&a, &challenge.answer(&self.secret).proof)) {
            let text = "plymesh-client is not running, and another program answers instead of it";
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, text));
        }
        Ok(stream)
    }

    /// Starts as an application that only `nodes` can reach.
    pub async fn start(
        &self,
        app: &str,
        nodes: Vec<String>,
    ) -> io::Result<(App, mpsc::UnboundedReceiver<Event>)> {
        self.connect().await?;
        let own = Some(self.secret.clone());
        let hello = Hello { app: app.into(), own, nodes, ..Hello::default() };
        App::start(&self.entry, hello, || {}).await
    }

    /// The names of all nodes, if none are given.
    pub async fn or_all(&self, nodes: Vec<String>) -> io::Result<Vec<String>> {
        if !nodes.is_empty() {
            return Ok(nodes);
        }
        let all = self.ask(Command::Status).await?.peers;
        Ok(all.into_iter().map(|p| p.name).collect())
    }
}

/// For answers to commands.
async fn read_long_line(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    read_line_with(reader, async {}).await
}

/// For somebody who may be anybody: more than a usual line is only read with a `permit`.
pub(crate) async fn read_line_with<T>(
    reader: &mut (impl AsyncBufRead + Unpin),
    permit: impl Future<Output = T>,
) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let usual = plymesh_local::format::MAX_LINE as u64;
    if (&mut *reader).take(usual).read_until(b'\n', &mut line).await? == 0 {
        return Ok(None);
    }
    if !line.ends_with(b"\n") && line.len() as u64 == usual {
        let _permit = permit.await;
        reader.take(MAX_LINE - usual).read_until(b'\n', &mut line).await?;
    }
    let is_complete = line.pop() == Some(b'\n');
    is_complete.then_some(Some(line)).ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

pub fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "plymesh-client has stopped")
}

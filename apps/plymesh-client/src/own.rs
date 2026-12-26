//! How the commands of the client reach the running one.

use std::io;
use std::path::Path;

use plymesh_local::{App, Entry, Event, Hello, write_line};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::sync::mpsc;

use crate::admin::{Command, Reply, Request};
use crate::client::OWN_FILE;

/// The backup of a network can be long.
const MAX_LINE: u64 = 8 << 20;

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
        let mut stream = BufReader::new(self.entry.connect().await?);
        let request = Request::new(self.secret.clone(), command);
        let line = async {
            write_line(&mut stream, &request).await?;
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
        let reply: Reply = serde_json::from_slice(&line)?;
        match reply.error {
            Some(e) => Err(io::Error::other(e)),
            None => Ok(reply),
        }
    }

    /// Starts as an application that only `nodes` can reach.
    pub async fn start(
        &self,
        app: &str,
        nodes: Vec<String>,
    ) -> io::Result<(App, mpsc::UnboundedReceiver<Event>)> {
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

/// For commands and their answers.
pub(crate) async fn read_long_line(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    if reader.take(MAX_LINE).read_until(b'\n', &mut line).await? == 0 {
        return Ok(None);
    }
    let is_complete = line.pop() == Some(b'\n');
    is_complete.then_some(Some(line)).ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

pub fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "plymesh-client has stopped")
}

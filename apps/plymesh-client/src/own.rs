//! How the commands of the client reach the running one.

use std::io;
use std::path::Path;

use plymesh_local::{App, Entry, Event, Hello, read_line, write_line};
use tokio::io::BufReader;
use tokio::sync::mpsc;

use crate::admin::{Command, Reply, Request};
use crate::client::OWN_FILE;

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
        write_line(&mut stream, &Request::new(self.secret.clone(), command)).await?;
        let line = read_line(&mut stream).await?.ok_or(io::ErrorKind::UnexpectedEof)?;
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

pub fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "plymesh-client has stopped")
}

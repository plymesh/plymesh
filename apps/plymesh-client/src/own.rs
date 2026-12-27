//! How the commands of the client reach the running one.

use std::io;
use std::path::Path;

use plymesh_local::{App, Event, Hello, Offer};
use plymesh_system::commands::Running;
use tokio::sync::mpsc;

use crate::PROGRAM;
use crate::admin::{Command, Reply, Request};
use crate::codes::is_code;

/// Who can reach a command.
#[derive(Debug, Clone, Default)]
pub struct Audience {
    pub nodes: Vec<String>,
    /// Those with a new code, too.
    pub offer: Option<Offer>,
}

impl From<Vec<String>> for Audience {
    fn from(nodes: Vec<String>) -> Self {
        Self { nodes, offer: None }
    }
}

pub struct Own(Running);

impl Own {
    pub fn load(directory: &Path) -> io::Result<Self> {
        Running::load(directory, PROGRAM).map(Self)
    }

    pub async fn ask(&self, command: Command) -> io::Result<Reply> {
        self.ask_with(command, |_| {}).await
    }

    /// The same for a command that may take long. `show` gets what the user has to know or do
    /// before it is done.
    pub async fn ask_with(&self, command: Command, show: impl Fn(&str)) -> io::Result<Reply> {
        let is_last = |r: &Reply| {
            r.progress.iter().for_each(|text| show(text));
            r.progress.is_none()
        };
        let reply = self.0.ask(&Request::new(self.0.secret.clone(), command), is_last).await?;
        match reply.error {
            Some(e) => Err(io::Error::other(e)),
            None => Ok(reply),
        }
    }

    /// Whether the client runs. After a crash, its files are still there.
    pub async fn is_running(&self) -> io::Result<bool> {
        self.0.is_there().await
    }

    /// Starts as an application that only these can reach.
    pub async fn start(
        &self,
        app: &str,
        Audience { nodes, offer }: Audience,
    ) -> io::Result<(App, mpsc::UnboundedReceiver<Event>)> {
        self.start_with(Hello { app: app.into(), nodes, offer, ..Hello::default() }).await
    }

    /// Starts as an application that uses what `node` offers. This can be a code, too.
    pub async fn start_for(
        &self,
        app: &str,
        node: &str,
    ) -> io::Result<(App, mpsc::UnboundedReceiver<Event>)> {
        let mut code = None;
        if is_code(node) {
            code = Some(node.to_owned());
        } else {
            // Tell the user about mistakes now, and not with the first connection.
            self.ask(Command::Find { node: node.to_owned() }).await?;
        }
        self.start_with(Hello { app: app.into(), code, ..Hello::default() }).await
    }

    async fn start_with(&self, hello: Hello) -> io::Result<(App, mpsc::UnboundedReceiver<Event>)> {
        self.0.connect().await?;
        let own = Some(self.0.secret.clone());
        App::start(&self.0.entry, Hello { own, ..hello }, || {}).await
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

/// What to call a node in messages. A code must not be there.
pub(crate) fn shown(node: &str) -> &str {
    if is_code(node) { "the other computer" } else { node }
}

pub fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, format!("{PROGRAM} has stopped"))
}

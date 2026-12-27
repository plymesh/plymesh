//! How the commands of the client reach the running one.

use std::io;
use std::path::Path;

use plymesh_local::{App, Event, Hello, Offer};
use plymesh_system::commands::Running;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::{Code, Command, Message, PROGRAM, Progress, Reply, Request, VERSION, is_code};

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

/// Tells the reason in a way that programs understand, too.
fn explain(e: io::Error) -> io::Error {
    let code = match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Code::NotRunning,
        io::ErrorKind::PermissionDenied => Code::NotPermitted,
        io::ErrorKind::AddrInUse => Code::Impostor,
        _ => return e,
    };
    Message::new(code, &[], e.to_string()).error(e.kind())
}

fn read(line: Value) -> io::Result<Reply> {
    let theirs = line["version"].as_str().unwrap_or_default().to_owned();
    serde_json::from_value(line).map_err(|e| {
        if theirs == VERSION {
            return e.into();
        }
        let text = format!("another version of {PROGRAM} is running, start it again");
        let message = Message::new(Code::OtherVersion, &[("version", &theirs)], text);
        message.error(io::ErrorKind::InvalidData)
    })
}

impl Own {
    pub fn load(directory: &Path) -> io::Result<Self> {
        Running::load(directory, PROGRAM).map(Self).map_err(explain)
    }

    pub async fn ask(&self, command: Command) -> io::Result<Reply> {
        self.ask_with(command, |_| {}).await
    }

    /// The same for a command that may take long. `show` gets what the user has to know or do
    /// before it is done. An error may be a [`Message`].
    pub async fn ask_with(&self, command: Command, show: impl Fn(&Progress)) -> io::Result<Reply> {
        let is_last = |line: &Value| {
            let progress = serde_json::from_value(line["progress"].clone()).unwrap_or(None);
            progress.iter().for_each(&show);
            progress.is_none()
        };
        let request = Request::new(self.0.secret.clone(), command);
        let mut reply = read(self.0.ask(&request, is_last).await.map_err(explain)?)?;
        match reply.error.take() {
            Some(e) => Err(e.error(io::ErrorKind::Other)),
            None => Ok(reply),
        }
    }

    /// Whether the client runs. After a crash, its files are still there.
    pub async fn is_running(&self) -> io::Result<bool> {
        self.0.is_there().await.map_err(explain)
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
        self.0.connect().await.map_err(explain)?;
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
pub fn shown(node: &str) -> &str {
    if is_code(node) { "the other computer" } else { node }
}

pub fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, format!("{PROGRAM} has stopped"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn other_versions_are_noticed() {
        let code = |line: Value| read(line).map(|_| ()).map_err(|e| Message::of(&e).code);
        let same = serde_json::to_value(Reply::new()).unwrap();
        assert_eq!(code(same), Ok(()));
        // What is only new does not matter.
        let mut newer = serde_json::to_value(Reply::new()).unwrap();
        (newer["version"], newer["something"]) = ("99.0.0".into(), 1.into());
        assert_eq!(code(newer), Ok(()));
        assert_eq!(code(json!({"version": "99.0.0"})), Err(Code::OtherVersion));
        // One that did not tell its version, or does not know the command.
        assert_eq!(code(json!({"id": 0, "error": "x"})), Err(Code::OtherVersion));
        assert_eq!(code(json!({"version": VERSION})), Err(Code::Other));
    }

    #[test]
    fn it_is_clear_when_nothing_runs() {
        let dir = std::env::temp_dir().join("plymesh-is-not-here");
        let error = Own::load(&dir).err().unwrap();
        assert_eq!(Message::of(&error).code, Code::NotRunning);
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(error.to_string(), "plymesh-client is not running");
    }
}

//! Asks the client that runs on this computer.

use std::io;
use std::time::Duration;

use plymesh_client_commands::status::NetworkStatus;
use plymesh_client_commands::{Code, Command, Message, Own, PROGRAM, Progress, Reply, VERSION};
use plymesh_local::{Entry, service_directory};
use serde::Serialize;
use tokio::time::timeout;

/// For everything but joining, which may take as long as a person needs.
const PATIENCE: Duration = Duration::from_secs(20);

/// What is known about the client now.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub networks: Vec<NetworkStatus>,
    /// Why nothing is known.
    pub problem: Option<Message>,
    /// The client has been replaced, or it still has to be.
    pub other_version: Option<String>,
}

fn own() -> Result<Own, Message> {
    let load = || Own::load(&plymesh_local::directory()?);
    load().map_err(|e| {
        // It looks as if there was no service if this user may not even see where it is.
        let entry = service_directory().map(|dir| Entry::load(&dir));
        let is_hidden = |e: &io::Error| e.kind() == io::ErrorKind::PermissionDenied;
        if entry.is_some_and(|e| e.is_err_and(|e| is_hidden(&e))) {
            let text = format!("{PROGRAM} does not take commands from this user");
            return Message::new(Code::NotPermitted, &[], text);
        }
        Message::of(&e)
    })
}

pub async fn ask(command: Command) -> Result<Reply, Message> {
    let own = own()?;
    match timeout(PATIENCE, own.ask(command)).await {
        Ok(reply) => reply.map_err(|e| Message::of(&e)),
        Err(_) => Err(Message::new(Code::NoAnswer, &[], format!("{PROGRAM} does not answer"))),
    }
}

/// Takes until this computer is a member. Returns its name with that of the network.
pub async fn join(command: Command, show: impl Fn(&Progress)) -> Result<String, Message> {
    let reply = own()?.ask_with(command, show).await.map_err(|e| Message::of(&e))?;
    Ok(reply.text.unwrap_or_default())
}

impl Status {
    pub async fn now() -> Self {
        match ask(Command::Networks).await {
            Ok(reply) => Self {
                networks: reply.networks,
                problem: None,
                other_version: Some(reply.version).filter(|v| v != VERSION),
            },
            Err(problem) => {
                let is_other = problem.code == Code::OtherVersion;
                let version = problem.args.get("version").cloned().unwrap_or_default();
                Self {
                    networks: Vec::new(),
                    problem: Some(problem),
                    other_version: is_other.then_some(version),
                }
            }
        }
    }
}

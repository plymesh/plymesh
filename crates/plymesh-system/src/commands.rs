//! How the commands of a program reach the one that runs.
//!
//! The running one listens where only the right users can connect, and writes to a file where that
//! is. Commands also have to know a secret, and ask for it in return.

use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use aws_lc_rs::hmac;
use plymesh_local::{ENTRY_FILE, Entry, Stream, write_line};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tracing::debug;

use crate::files::{hex, is_same, new_secret, write};

/// Another secret next to the one in [`Entry`], only for commands.
const OWN_FILE: &str = "own";
#[cfg(unix)]
const SOCKET_FILE: &str = "local.sock";
const MAX_LINE: u64 = 8 << 20;

/// Where commands and applications connect to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Local {
    /// A socket in the directory if the system has such, otherwise as below.
    #[default]
    Usual,
    /// A port that only this computer can reach.
    Tcp,
    /// The program is a service, and the files for others are in another directory, which exists
    /// already. If the system has sockets there, only the administrator and these users can use
    /// it. Otherwise it depends on who can read the directory.
    Service { directory: PathBuf, users: Vec<u32> },
}

enum Socket {
    Tcp(TcpListener),
    /// With the only users who may connect, if there is a choice.
    #[cfg(unix)]
    Unix(UnixListener, Option<Vec<u32>>),
}

impl Socket {
    /// Returns its address for [`Entry`], too.
    async fn new(directory: &Path, local: &Local) -> io::Result<(Self, String)> {
        #[cfg(unix)]
        if *local != Local::Tcp {
            use std::os::unix::fs::PermissionsExt;
            let path = directory.join(SOCKET_FILE);
            // This is the only program with this directory, so the socket is an old one.
            let _ = std::fs::remove_file(&path);
            match (UnixListener::bind(&path), path.to_str()) {
                (Ok(listener), Some(text)) => {
                    let users = match local {
                        Local::Service { users, .. } => Some(users.clone()),
                        _ => None,
                    };
                    let mode = if users.is_some() { 0o666 } else { 0o600 };
                    std::fs::set_permissions(&path, PermissionsExt::from_mode(mode))?;
                    return Ok((Self::Unix(listener, users), format!("unix:{text}")));
                }
                (Err(e), _) if e.kind() != io::ErrorKind::InvalidInput => return Err(e),
                _ if *local != Local::Usual => return Err(io::ErrorKind::InvalidFilename.into()),
                // The path is too long for a socket, or cannot be written to a file.
                _ => {}
            }
        }
        #[cfg(not(unix))]
        let _ = (directory, local);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = format!("tcp:{}", listener.local_addr()?);
        Ok((Self::Tcp(listener), address))
    }
}

/// Takes connections of commands and applications.
pub struct Listener {
    socket: Socket,
    address: String,
    /// Where the files for others are.
    directory: PathBuf,
    /// These can be read by anybody who can use the program.
    #[cfg(unix)]
    is_service: bool,
    /// What everybody has to know, see [`Entry`].
    pub secret: String,
    /// What commands have to know.
    pub own: String,
}

impl Listener {
    /// The files are in `directory`, unless `local` says something else.
    pub async fn new(directory: &Path, local: &Local) -> io::Result<Self> {
        let directory = match local {
            Local::Service { directory, .. } => directory,
            _ => directory,
        };
        let (socket, address) = Socket::new(directory, local).await?;
        debug!(address, "applications can connect");
        let (secret, own) = (new_secret()?, new_secret()?);
        Ok(Self {
            socket,
            address,
            directory: directory.to_owned(),
            #[cfg(unix)]
            is_service: matches!(local, Local::Service { .. }),
            secret,
            own,
        })
    }

    /// From now on, others find this.
    pub fn publish(&self) -> io::Result<Published> {
        let write = |name: &str, data: &[u8]| {
            let path = self.directory.join(name);
            write(&path, data)?;
            // Who reads it still has to be one of the users.
            #[cfg(unix)]
            if self.is_service {
                let mode = std::os::unix::fs::PermissionsExt::from_mode(0o644);
                std::fs::set_permissions(&path, mode)?;
            }
            io::Result::Ok(())
        };
        write(OWN_FILE, self.own.as_bytes())?;
        let entry = Entry { address: self.address.clone(), secret: self.secret.clone() };
        // The last, because applications wait for it.
        write(ENTRY_FILE, &serde_json::to_vec(&entry)?)?;
        Ok(Published(self.directory.clone()))
    }

    pub async fn accept(&self) -> io::Result<Stream> {
        match &self.socket {
            Socket::Tcp(l) => l.accept().await.map(|(s, _)| s.into()),
            #[cfg(unix)]
            Socket::Unix(l, users) => loop {
                let (stream, _) = l.accept().await?;
                let Some(users) = users else { return Ok(stream.into()) };
                // It may be gone already, which is no reason to let others wait.
                let Ok(user) = stream.peer_cred().map(|c| c.uid()) else { continue };
                if user == 0 || users.contains(&user) {
                    return Ok(stream.into());
                }
                debug!(user, "a user is not allowed to use this program");
            },
        }
    }
}

/// The files that tell others where the program is.
pub struct Published(PathBuf);

impl Published {
    /// Without this, they stay as after a crash.
    pub fn remove(&self) {
        let _ = std::fs::remove_file(self.0.join(ENTRY_FILE));
        let _ = std::fs::remove_file(self.0.join(OWN_FILE));
        #[cfg(unix)]
        let _ = std::fs::remove_file(self.0.join(SOCKET_FILE));
    }
}

/// Asks the running program to show that it knows the secret. After a crash, any user could wait
/// at the port that it had, for example for a code.
#[derive(Serialize, Deserialize)]
#[serde(tag = "do", rename = "prove")]
pub struct Challenge {
    random: String,
}

#[derive(Serialize, Deserialize)]
pub struct Proof {
    proof: String,
}

impl Challenge {
    /// `program` is the name of the running one.
    pub fn answer(&self, program: &str, secret: &str) -> Proof {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let text = format!("{program} {}", self.random);
        Proof { proof: hex(hmac::sign(&key, text.as_bytes()).as_ref()) }
    }
}

/// The way to the running program.
#[derive(Clone)]
pub struct Running {
    program: &'static str,
    pub entry: Entry,
    pub secret: String,
}

impl Running {
    /// `directory` is where it keeps its files, or those for others.
    pub fn load(directory: &Path, program: &'static str) -> io::Result<Self> {
        let entry = Entry::load(directory).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Self::absent(program, e.kind()),
            _ => e,
        })?;
        let path = directory.join(OWN_FILE);
        let secret = std::fs::read_to_string(&path).map_err(|e| crate::files::error(&path, &e))?;
        Ok(Self { program, entry, secret })
    }

    fn absent(program: &str, kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, format!("{program} is not running"))
    }

    /// A connection to the program, and not to somebody else.
    pub async fn connect(&self) -> io::Result<BufReader<Stream>> {
        let stream = self.entry.connect().await.map_err(|e| match e.kind() {
            kind @ (io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {
                Self::absent(self.program, kind)
            }
            _ => e,
        })?;
        let mut stream = BufReader::new(stream);
        let challenge = Challenge { random: new_secret()? };
        let line = async {
            write_line(&mut stream, &challenge).await?;
            read_long_line(&mut stream).await?.ok_or(io::ErrorKind::ConnectionReset.into())
        };
        let line = line.await.map_err(|e: io::Error| match e.kind() {
            // It hangs up at once.
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => {
                let text = format!("{} does not take commands from this user", self.program);
                io::Error::new(io::ErrorKind::PermissionDenied, text)
            }
            _ => e,
        })?;
        let answer = serde_json::from_slice(&line).ok().map(|p: Proof| p.proof);
        let expected = challenge.answer(self.program, &self.secret).proof;
        if !answer.is_some_and(|a| is_same(&a, &expected)) {
            let text = format!(
                "{} is not running, and another program answers instead of it",
                self.program
            );
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, text));
        }
        Ok(stream)
    }

    /// Whether it runs. After a crash, its files are still there.
    pub async fn is_there(&self) -> io::Result<bool> {
        match self.connect().await {
            Ok(_) => Ok(true),
            Err(e) => match e.kind() {
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound => Ok(false),
                _ => Err(e),
            },
        }
    }

    /// Sends one request. The answers are lines, until `is_last` says so.
    pub async fn ask<T: DeserializeOwned>(
        &self,
        request: &impl Serialize,
        mut is_last: impl FnMut(&T) -> bool,
    ) -> io::Result<T> {
        let mut stream = self.connect().await?;
        write_line(&mut stream, request).await?;
        loop {
            let line = read_long_line(&mut stream).await?;
            let answer = serde_json::from_slice(&line.ok_or(io::ErrorKind::ConnectionReset)?)?;
            if is_last(&answer) {
                return Ok(answer);
            }
        }
    }
}

/// For answers to commands.
async fn read_long_line(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    read_line_with(reader, async {}).await
}

/// For somebody who may be anybody: more than a usual line is only read with a `permit`.
pub async fn read_line_with<T>(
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

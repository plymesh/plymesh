//! What was done, by whom and when, for the user. No key, token or password is ever in it.
//!
//! Whoever can change the files of the program can change this list, too.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use plymesh_system::files::error;
use plymesh_system::lock;
use serde::{Deserialize, Serialize};
use tracing::warn;

const FILE: &str = "events.jsonl";
/// Then a new file is started, and only the last one is kept.
const MAX_SIZE: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// In seconds since 1970.
    pub time: u64,
    #[serde(flatten)]
    pub by: By,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(flatten)]
    pub deed: Deed,
}

/// Who has done something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct By {
    pub source: Source,
    /// The address of a browser, the ID of a key, or the name of a service.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub who: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Command,
    Web,
    Key,
    Service,
    /// The member itself.
    Member,
    #[serde(other)]
    Other,
}

impl By {
    pub const COMMAND: Self = Self { source: Source::Command, who: None };
    pub const MEMBER: Self = Self { source: Source::Member, who: None };

    pub fn new(source: Source, who: impl ToString) -> Self {
        Self { source, who: Some(who.to_string()) }
    }
}

/// What somebody has done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deed {
    pub action: Action,
    /// The name of a member, the address of a relay, the ID of a key or a subnet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// The new name, the user of a member, how often, and so on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The ID of the computer, if it is about one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    NetworkCreated,
    NetworkRemoved,
    RelayAdded,
    RelayRemoved,
    KeyCreated,
    KeyRemoved,
    ComputerApproved,
    ComputerRefused,
    MemberJoined,
    MemberLeft,
    MemberRemoved,
    /// The detail is the new name.
    MemberRenamed,
    /// The detail is the name of the member.
    SubnetApproved,
    SubnetStopped,
    LoggedIn,
    /// The detail is how often.
    LoginFailed,
    LoggedOut,
    LoginsEnded,
    PasswordSet,
    PasswordRemoved,
    #[serde(other)]
    Other,
}

impl Action {
    /// For checking that there is a text for each.
    pub const ALL: &[Self] = &[
        Self::NetworkCreated,
        Self::NetworkRemoved,
        Self::RelayAdded,
        Self::RelayRemoved,
        Self::KeyCreated,
        Self::KeyRemoved,
        Self::ComputerApproved,
        Self::ComputerRefused,
        Self::MemberJoined,
        Self::MemberLeft,
        Self::MemberRemoved,
        Self::MemberRenamed,
        Self::SubnetApproved,
        Self::SubnetStopped,
        Self::LoggedIn,
        Self::LoginFailed,
        Self::LoggedOut,
        Self::LoginsEnded,
        Self::PasswordSet,
        Self::PasswordRemoved,
        Self::Other,
    ];
}

impl Deed {
    pub fn new(action: Action) -> Self {
        Self { action, object: None, detail: None, node: None }
    }

    pub fn object(self, object: impl ToString) -> Self {
        Self { object: Some(object.to_string()), ..self }
    }

    pub fn detail(self, detail: Option<impl ToString>) -> Self {
        Self { detail: detail.map(|d| d.to_string()), ..self }
    }

    pub fn node(self, node: impl ToString) -> Self {
        Self { node: Some(node.to_string()), ..self }
    }
}

/// The list, which is a file with one event in each line.
pub struct Events {
    path: PathBuf,
    /// Nobody else writes at the same time.
    writing: Mutex<()>,
}

impl Events {
    pub fn new(directory: &Path) -> Self {
        Self { path: directory.join(FILE), writing: Mutex::default() }
    }

    fn old(&self) -> PathBuf {
        self.path.with_extension("old.jsonl")
    }

    /// It has happened, so it does not matter for the caller whether it can be written.
    pub fn add(&self, time: u64, by: By, network: Option<String>, deed: Deed) {
        let _writing = lock(&self.writing);
        if let Err(e) = self.write(&Event { time, by, network, deed }) {
            warn!(error = %error(&self.path, &e), "cannot write what was done");
        }
    }

    fn write(&self, event: &Event) -> io::Result<()> {
        let mut file = self.open()?;
        if file.metadata()?.len() >= MAX_SIZE {
            drop(file);
            fs::rename(&self.path, self.old())?;
            file = self.open()?;
        }
        let mut line = Vec::new();
        // The end of the last line is missing after a crash.
        if file.metadata()?.len() > 0 {
            let mut last = [0];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                line.push(b'\n');
            }
        }
        serde_json::to_writer(&mut line, event)?;
        line.push(b'\n');
        file.write_all(&line)
    }

    fn open(&self) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.create(true).append(true).read(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(&self.path)
    }

    /// The newest ones, the last one first.
    pub fn last(&self, count: usize) -> io::Result<Vec<Event>> {
        let _writing = lock(&self.writing);
        let mut all = Vec::new();
        for path in [self.path.clone(), self.old()] {
            let text = match fs::read(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                other => other.map_err(|e| error(&path, &e))?,
            };
            let lines = text.rsplit(|b| *b == b'\n');
            // Without those that were not written completely.
            let events = lines.filter_map(|l| serde_json::from_slice(l).ok());
            all.extend(events.take(count - all.len()));
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_kept_for_a_while() {
        let secret = plymesh_system::files::new_secret().unwrap();
        let dir = std::env::temp_dir().join(format!("plymesh-events-{}", &secret[..12]));
        fs::create_dir(&dir).unwrap();
        let events = Events::new(&dir);
        assert!(events.last(5).unwrap().is_empty());
        let add = |time| {
            let deed = Deed::new(Action::MemberJoined).object("nas\n\"x\"").detail(Some("ann"));
            events.add(time, By::new(Source::Key, "abcd"), Some("home".into()), deed);
        };
        (1..=3).for_each(add);
        // The program was killed while it wrote.
        let mut file = OpenOptions::new().append(true).open(&events.path).unwrap();
        file.write_all(b"{\"time\":4,\"sour").unwrap();
        add(5);
        let times = |n| events.last(n).unwrap().iter().map(|e| e.time).collect::<Vec<_>>();
        assert_eq!((times(3), times(9)), (vec![5, 3, 2], vec![5, 3, 2, 1]));
        let last = events.last(1).unwrap().remove(0);
        assert_eq!(last.deed.object.as_deref(), Some("nas\n\"x\""));
        assert_eq!(last.by, By::new(Source::Key, "abcd"));

        // Of a later version.
        file.write_all(b"{\"time\":6,\"source\":\"moon\",\"action\":\"flown\"}\n").unwrap();
        let last = events.last(1).unwrap().remove(0);
        assert_eq!((last.by.source, last.deed.action), (Source::Other, Action::Other));

        // Windows does not allow it for a file that is open for appending.
        OpenOptions::new().write(true).open(&events.path).unwrap().set_len(MAX_SIZE).unwrap();
        (7..9).for_each(add);
        assert_eq!(times(9), [8, 7, 6, 5, 3, 2, 1]);
        assert!(fs::metadata(&events.path).unwrap().len() < 1000);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&events.path), mode(&events.old())), (0o600, 0o600));
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

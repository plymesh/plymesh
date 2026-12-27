//! A program as a service of the system, which runs before anybody logs in.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::thread::sleep;
use std::time::{Duration, Instant};

use plymesh_local::ENTRY_FILE;

#[cfg(target_os = "linux")]
#[path = "service/linux.rs"]
mod system;
#[cfg(target_os = "macos")]
#[path = "service/macos.rs"]
mod system;
#[cfg(windows)]
#[path = "service/windows.rs"]
mod system;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod system {
    use super::*;

    pub fn install(_: &Service, _: &Users) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn uninstall(_: &Service) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn directory(_: &Service) -> io::Result<PathBuf> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn run(_: &'static Service, _: Vec<u32>) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn log(_: &Service) -> String {
        String::new()
    }
}

/// How long it may take to start, stop, or answer.
const PATIENCE: Duration = Duration::from_secs(20);

/// Completes when the service has to stop.
pub type Stopped = Pin<Box<dyn Future<Output = ()> + Send>>;
/// What the service does until then. The numbers are the users who can control it, if the system
/// has such.
pub type Serve = fn(Vec<u32>, Stopped) -> Pin<Box<dyn Future<Output = io::Result<()>>>>;

/// Who can control a service, as well as administrators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Users {
    /// As before, and for a new service the one who asks for this.
    Same,
    /// Only these.
    Only(Vec<String>),
    /// This one, too.
    With(String),
}

impl From<Vec<String>> for Users {
    fn from(users: Vec<String>) -> Self {
        if users.is_empty() { Self::Same } else { Self::Only(users) }
    }
}

impl Users {
    /// `old` are those until now, as far as there are some.
    fn after(&self, old: Vec<String>, this: impl FnOnce() -> Option<String>) -> Vec<String> {
        match self {
            Self::Only(users) => users.clone(),
            Self::With(user) if old.contains(user) => old,
            Self::With(user) => old.into_iter().chain([user.clone()]).collect(),
            Self::Same if old.is_empty() => this().into_iter().collect(),
            Self::Same => old,
        }
    }
}

/// A program that can be a service.
pub struct Service {
    /// Of the program, the service, and its user if it gets one.
    pub name: &'static str,
    /// For people, and for directories.
    pub title: &'static str,
    pub description: &'static str,
    pub serve: Serve,
    /// Where commands find the service. The files of the program are somewhere else.
    pub entry: fn() -> Option<PathBuf>,
    /// The name of its directories in `/var/lib` and `/run`, which are also in `unit`.
    pub directory: &'static str,
    /// For systemd, with `{program}` and `{users}`.
    pub unit: &'static str,
    /// For polkit, if the service needs something from there.
    pub rules: Option<&'static str>,
    /// For launchd, as above.
    pub plist: &'static str,
    /// Which user of macOS runs it if it need not be root.
    pub macos_user: Option<&'static str>,
    /// Whether Windows runs it with all privileges.
    pub is_privileged: bool,
    /// What has to be next to the program on Windows.
    pub libraries: &'static [&'static str],
}

impl Service {
    /// Where it keeps its files.
    pub fn directory(&self) -> io::Result<PathBuf> {
        system::directory(self)
    }

    /// Installs this program as a service and starts it, or replaces the one that is there. Returns
    /// where the service keeps its files.
    pub fn install(&self, users: &Users) -> io::Result<PathBuf> {
        let directory = self.directory()?;
        system::install(self, users)?;
        let ready = (self.entry)().map(|dir| dir.join(ENTRY_FILE)).unwrap_or_default();
        if !wait_until(|| ready.exists()) {
            let text = format!("the service does not start, see {}", system::log(self));
            return Err(io::Error::other(text));
        }
        Ok(directory)
    }

    /// Its files stay. Returns where they are.
    pub fn uninstall(&self) -> io::Result<PathBuf> {
        system::uninstall(self)?;
        self.directory()
    }

    /// To be called by the system, with the IDs of the users who can control the service.
    pub fn run(&'static self, users: &[String]) -> io::Result<()> {
        let users = users.iter().map(|u| u.parse()).collect::<Result<_, _>>();
        system::run(self, users.map_err(io::Error::other)?)
    }

    /// Where the service writes its messages, unless the system takes care of them.
    pub fn log_file(&self) -> io::Result<Option<PathBuf>> {
        if cfg!(target_os = "linux") {
            return Ok(None);
        }
        // Such as `client.log`.
        let name = self.name.rsplit('-').next().unwrap_or(self.name);
        Ok(Some(self.directory()?.join(name).with_extension("log")))
    }
}

fn wait_until(is_done: impl Fn() -> bool) -> bool {
    let end = Instant::now() + PATIENCE;
    while !is_done() {
        if Instant::now() > end {
            return false;
        }
        sleep(Duration::from_millis(100));
    }
    true
}

/// Runs a program of the system, and returns what it prints.
pub fn call(program: &str, args: &[&str]) -> io::Result<String> {
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{program}: {e}"));
    let mut command = std::process::Command::new(program);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, crate::firewall::NO_WINDOW);
    let output = command.args(args).output().map_err(named)?;
    if !output.status.success() {
        let text = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!("{program} {}: {}", args.join(" "), text.trim())));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Copies a file in one step, also if it is a program that runs.
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    if fs::canonicalize(from)? == fs::canonicalize(to).unwrap_or_default() {
        return Ok(());
    }
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", to.display()));
    let temporary = to.with_extension("new");
    let _ = fs::remove_file(&temporary);
    // On macOS, `fs::copy` also copies the owner. This user could then replace what the service
    // runs with all privileges.
    let mut new = fs::File::create_new(&temporary).map_err(named)?;
    io::copy(&mut fs::File::open(from)?, &mut new).map_err(named)?;
    drop(new);
    #[cfg(unix)]
    fs::set_permissions(&temporary, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    // Windows does not replace programs that run, but they can get another name.
    let old = to.with_extension("old");
    if cfg!(windows) {
        let _ = fs::remove_file(&old);
        let _ = fs::rename(to, &old);
    }
    let result = fs::rename(&temporary, to).map_err(named);
    if cfg!(windows) {
        let _ = if result.is_ok() { fs::remove_file(&old) } else { fs::rename(&old, to) };
    }
    result
}

#[cfg(unix)]
mod unix {
    use super::*;

    pub fn check_root() -> io::Result<()> {
        // SAFETY: it only returns a number.
        if unsafe { libc::geteuid() } == 0 {
            return Ok(());
        }
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "this has to be run with sudo"))
    }

    /// The IDs of the users. Those until now are in this file.
    pub fn ids(users: &Users, installed: &Path) -> io::Result<Vec<String>> {
        // It must not take a name for an option.
        let id = |u: &String| -> io::Result<String> {
            Ok(call("id", &["-u", "--", u])?.trim().to_owned())
        };
        let users = match users {
            Users::Same => Users::Same,
            Users::Only(all) => Users::Only(all.iter().map(id).collect::<io::Result<_>>()?),
            Users::With(user) => Users::With(id(user)?),
        };
        let old = fs::read_to_string(installed).map(|text| ids_in(&text)).unwrap_or_default();
        Ok(users.after(old, || std::env::var("SUDO_UID").ok()))
    }

    /// Those in a unit or a property list that has started the service until now.
    fn ids_in(text: &str) -> Vec<String> {
        let words = text.split(|c: char| c.is_whitespace() || "<>".contains(c));
        let words: Vec<_> = words.filter(|w| !["", "string", "/string"].contains(w)).collect();
        let users = words.windows(2).filter(|w| w[0] == "--user" && w[1].parse::<u32>().is_ok());
        users.map(|w| w[1].to_owned()).collect()
    }

    pub fn run(service: &Service, users: Vec<u32>) -> io::Result<()> {
        tokio::runtime::Runtime::new()?.block_on(async {
            let stopped = crate::stopped()?;
            (service.serve)(users, Box::pin(stopped)).await
        })
    }

    /// Fills in the text of a unit or a property list.
    pub fn fill(text: &str, program: &str, users: &str) -> String {
        text.replace("{program}", program).replace("{users}", users)
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn users_stay_the_same() {
            let unit = "ExecStart=/usr/bin/x service run --user 1000 --user 5\nUser=x\n";
            let list = "<string>--user</string>\n    <string>501</string>\n  </array>";
            assert_eq!(super::ids_in(unit), ["1000", "5"]);
            assert_eq!(super::ids_in(list), ["501"]);
            assert!(super::ids_in("ExecStart=/x service run\nUser=--user x").is_empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_are_added_or_replaced() {
        let names = |all: &[&str]| all.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let after = |users: Users, old: &[&str]| users.after(names(old), || Some("me".into()));
        assert_eq!(after(Users::Same, &[]), ["me"]);
        assert_eq!(after(Users::Same, &["a"]), ["a"]);
        assert_eq!(after(Users::Only(names(&["b"])), &["a"]), ["b"]);
        assert_eq!(after(Users::With("b".into()), &["a"]), ["a", "b"]);
        assert_eq!(after(Users::With("a".into()), &["a"]), ["a"]);
        assert_eq!(after(Users::With("b".into()), &[]), ["b"]);
    }
}

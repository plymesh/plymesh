//! The client as a service of the system, which has virtual interfaces and runs before anybody
//! logs in.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use plymesh_local::{ENTRY_FILE, service_directory};

use crate::client::{Client, Local};
use crate::config::Config;
use crate::interface::Interfaces;
use crate::state::create_private;
use crate::{logging, names};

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

    pub fn install(_: &[String]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn uninstall() -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn directory() -> io::Result<PathBuf> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn run(_: Vec<u32>) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub const LOG: &str = "";
}

/// What the system calls the service.
const NAME: &str = "plymesh-client";
/// How long it may take to start, stop, or answer.
const PATIENCE: Duration = Duration::from_secs(20);

/// Installs this program as a service and starts it, or replaces the one that is there. These
/// users can control it, as well as administrators. If there are none, they stay the same, and
/// for a new service it is the one who asks for this. Returns where the service keeps its files.
pub fn install(users: &[String]) -> io::Result<PathBuf> {
    let directory = system::directory()?;
    system::install(users)?;
    let ready = service_directory().map(|dir| dir.join(ENTRY_FILE)).unwrap_or_default();
    if !wait_until(|| ready.exists()) {
        let text = format!("the service does not start, see {}", system::LOG);
        return Err(io::Error::other(text));
    }
    Ok(directory)
}

/// Its files stay, with the key and the networks. Returns where they are.
pub fn uninstall() -> io::Result<PathBuf> {
    system::uninstall()?;
    names::clean();
    system::directory()
}

/// What the service does, until `stopped`.
async fn serve(users: Vec<u32>, stopped: impl Future<Output = ()>) -> io::Result<()> {
    let directory = system::directory()?;
    create_private(&directory)?;
    Config::prepare(&directory);
    let config = Config::load(&directory);
    // Mistakes in it should be in the log.
    let level = config.as_ref().map_or("info", |c| &c.log);
    match cfg!(target_os = "linux") {
        true => logging::to_stderr(level)?,
        false => logging::to_file(level, &directory.join("client.log"))?,
    }
    names::clean();
    let run = async {
        let entry = service_directory().ok_or(io::ErrorKind::NotFound)?;
        let local = Local::Service { directory: entry, users };
        Client::start_with(&directory, &config?, local, Interfaces::System).await
    };
    let client = run.await.inspect_err(|error| tracing::error!(%error, "cannot start"))?;
    stopped.await;
    client.stop().await;
    Ok(())
}

/// To be called by the system, with the IDs of the users who can control the service.
pub fn run(users: &[String]) -> io::Result<()> {
    let users = users.iter().map(|u| u.parse()).collect::<Result<_, _>>();
    system::run(users.map_err(io::Error::other)?)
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
pub(crate) fn call(program: &str, args: &[&str]) -> io::Result<String> {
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

    /// The IDs of the users. If there are none, of those that are in this file already, or of the
    /// one who used sudo.
    pub fn ids(users: &[String], installed: &str) -> io::Result<Vec<String>> {
        if users.is_empty() {
            let old = fs::read_to_string(installed).map(|text| ids_in(&text)).unwrap_or_default();
            let new = || std::env::var("SUDO_UID").into_iter().collect();
            return Ok(if old.is_empty() { new() } else { old });
        }
        // It must not take a name for an option.
        let id = |u: &String| Ok(call("id", &["-u", "--", u])?.trim().to_owned());
        users.iter().map(id).collect()
    }

    /// Those in a unit or a property list that has started the service until now.
    fn ids_in(text: &str) -> Vec<String> {
        let words = text.split(|c: char| c.is_whitespace() || "<>".contains(c));
        let words: Vec<_> = words.filter(|w| !["", "string", "/string"].contains(w)).collect();
        let users = words.windows(2).filter(|w| w[0] == "--user" && w[1].parse::<u32>().is_ok());
        users.map(|w| w[1].to_owned()).collect()
    }

    pub fn run(users: Vec<u32>) -> io::Result<()> {
        tokio::runtime::Runtime::new()?.block_on(async {
            let stopped = crate::stopped()?;
            serve(users, stopped).await
        })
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

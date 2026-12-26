//! With launchd, as root, because nobody else can create interfaces.

use std::os::unix::fs::DirBuilderExt;

use super::unix::{check_root, ids};
use super::*;

/// Not in `/usr/local`, where others than root may be able to replace it.
const PROGRAM: &str = "/Library/Application Support/Plymesh/plymesh-client";
const DIRECTORY: &str = "/Library/Application Support/Plymesh/data";
/// So that a new terminal finds the program.
const PATHS: &str = "/etc/paths.d/plymesh";
const PLIST: &str = "/Library/LaunchDaemons/plymesh-client.plist";
pub const LOG: &str = "/Library/Application Support/Plymesh/data/client.log";

pub fn directory() -> io::Result<PathBuf> {
    Ok(DIRECTORY.into())
}

fn plist(users: &[String]) -> String {
    let users: String = users
        .iter()
        .map(|u| format!("\n    <string>--user</string>\n    <string>{u}</string>"))
        .collect();
    let text = include_str!("plymesh-client.plist");
    text.replace("{program}", PROGRAM).replace("{users}", &users)
}

fn target() -> String {
    format!("system/{NAME}")
}

fn is_loaded() -> bool {
    call("launchctl", &["print", &target()]).is_ok()
}

fn stop() -> io::Result<()> {
    if is_loaded() {
        call("launchctl", &["bootout", &target()])?;
        if !wait_until(|| !is_loaded()) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the service does not stop"));
        }
    }
    Ok(())
}

pub fn install(users: &[String]) -> io::Result<()> {
    check_root()?;
    let users = ids(users, PLIST)?;
    let parent = Path::new(DIRECTORY).parent().unwrap_or(Path::new("/"));
    fs::create_dir_all(parent)?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(DIRECTORY)?;
    copy(&std::env::current_exe()?, Path::new(PROGRAM))?;
    stop()?;
    // It stays after a crash, but the new service has to write its own.
    let _ = fs::remove_file(service_directory().unwrap_or_default().join(ENTRY_FILE));
    if Path::new(PATHS).parent().is_some_and(Path::exists) {
        fs::write(PATHS, "/Library/Application Support/Plymesh\n")?;
    }
    fs::write(PLIST, plist(&users))?;
    call("launchctl", &["bootstrap", "system", PLIST]).map(|_| ())
}

pub fn uninstall() -> io::Result<()> {
    check_root()?;
    if !Path::new(PLIST).exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "the service is not installed"));
    }
    stop()?;
    // The system does not have it from the start. It stays if somebody else has files there.
    let _ = fs::remove_dir("/etc/resolver");
    let _ = fs::remove_file(PATHS);
    fs::remove_file(PLIST)
}

pub fn run(users: Vec<u32>) -> io::Result<()> {
    // It is gone after every start of the system.
    fs::create_dir_all(service_directory().unwrap_or_default())?;
    super::unix::run(users)
}

#[cfg(test)]
mod tests {
    #[test]
    fn plists_have_the_users() {
        let text = super::plist(&["501".into()]);
        assert!(text.contains("<string>--user</string>\n    <string>501</string>\n  </array>"));
        assert!(!text.contains(['{', '}']));
    }
}

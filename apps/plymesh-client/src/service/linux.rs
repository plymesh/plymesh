//! With systemd, as a user of its own that may only create interfaces.

use super::unix::{check_root, ids};
use super::*;

pub use super::unix::run;

const PROGRAM: &str = "/usr/local/bin/plymesh-client";
const UNIT: &str = "/etc/systemd/system/plymesh-client.service";
pub const LOG: &str = "\"journalctl -u plymesh-client\"";

pub fn directory() -> io::Result<PathBuf> {
    Ok("/var/lib/plymesh".into())
}

fn unit(users: &[String]) -> String {
    let users: String = users.iter().map(|u| format!(" --user {u}")).collect();
    let text = include_str!("plymesh-client.service");
    text.replace("{program}", PROGRAM).replace("{users}", &users)
}

pub fn install(users: &[String]) -> io::Result<()> {
    check_root()?;
    if !Path::new("/run/systemd/system").exists() {
        let text = "this system has no systemd, use \"run --interfaces\" with what it has instead";
        return Err(io::Error::new(io::ErrorKind::Unsupported, text));
    }
    let users = ids(users)?;
    copy(&std::env::current_exe()?, Path::new(PROGRAM))?;
    fs::write(UNIT, unit(&users))?;
    call("systemctl", &["daemon-reload"])?;
    call("systemctl", &["enable", NAME])?;
    call("systemctl", &["restart", NAME]).map(|_| ())
}

pub fn uninstall() -> io::Result<()> {
    check_root()?;
    if !Path::new(UNIT).exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "the service is not installed"));
    }
    call("systemctl", &["disable", "--now", NAME])?;
    fs::remove_file(UNIT)?;
    call("systemctl", &["daemon-reload"]).map(|_| ())
}

#[cfg(test)]
mod tests {
    #[test]
    fn units_have_the_users() {
        let line = "ExecStart=/usr/local/bin/plymesh-client service run --user 1000 --user 5\n";
        let text = super::unit(&["1000".into(), "5".into()]);
        assert!(text.contains(line) && !text.contains(['{', '}']));
    }
}

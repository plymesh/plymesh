//! With systemd, as a user of its own that may only create interfaces.

use super::unix::{check_root, ids};
use super::*;

pub use super::unix::run;

const PROGRAM: &str = "/usr/local/bin/plymesh-client";
/// Where a package of the system has it, which also replaces it.
const PACKAGED: &str = "/usr/bin/plymesh-client";
const UNIT: &str = "/etc/systemd/system/plymesh-client.service";
/// Only if there is polkit, which decides who can change the settings for names.
const RULES: &str = "/etc/polkit-1/rules.d/50-plymesh-client.rules";
/// As in sysusers.d(5).
const USER: &str = "u plymesh-client - \"Plymesh client\"";
pub const LOG: &str = "\"journalctl -u plymesh-client\"";

pub fn directory() -> io::Result<PathBuf> {
    Ok("/var/lib/plymesh".into())
}

fn unit(program: &str, users: &[String]) -> String {
    let users: String = users.iter().map(|u| format!(" --user {u}")).collect();
    let text = include_str!("plymesh-client.service");
    text.replace("{program}", program).replace("{users}", &users)
}

pub fn install(users: &[String]) -> io::Result<()> {
    check_root()?;
    if !Path::new("/run/systemd/system").exists() {
        let text = "this system has no systemd, use \"run --interfaces\" with what it has instead";
        return Err(io::Error::new(io::ErrorKind::Unsupported, text));
    }
    let users = ids(users, UNIT)?;
    let this = std::env::current_exe()?;
    let program = if this == Path::new(PACKAGED) { PACKAGED } else { PROGRAM };
    if program == PROGRAM {
        copy(&this, Path::new(PROGRAM))?;
    }
    // If it is not there. It stays, because the files belong to it.
    call("systemd-sysusers", &["--inline", USER])?;
    fs::write(UNIT, unit(program, &users))?;
    let rules = Path::new(RULES);
    if rules.parent().is_some_and(Path::exists) {
        fs::write(rules, include_str!("polkit.rules"))?;
    }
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
    let _ = fs::remove_file(RULES);
    call("systemctl", &["daemon-reload"]).map(|_| ())
}

#[cfg(test)]
mod tests {
    #[test]
    fn units_have_the_users() {
        let line = "ExecStart=/usr/local/bin/plymesh-client service run --user 1000 --user 5\n";
        let text = super::unit(super::PROGRAM, &["1000".into(), "5".into()]);
        assert!(text.contains(line) && !text.contains(['{', '}']));
    }
}

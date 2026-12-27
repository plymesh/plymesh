//! With systemd, as a user of its own that may only do what the unit permits.

use super::unix::{check_root, fill, ids};
use super::*;

pub fn run(service: &'static Service, users: Vec<u32>) -> io::Result<()> {
    super::unix::run(service, users)
}

pub fn log(service: &Service) -> String {
    format!("\"journalctl -u {}\"", service.name)
}

pub fn directory(service: &Service) -> io::Result<PathBuf> {
    Ok(Path::new("/var/lib").join(service.directory))
}

fn unit_file(service: &Service) -> PathBuf {
    format!("/etc/systemd/system/{}.service", service.name).into()
}

fn rules_file(service: &Service) -> PathBuf {
    format!("/etc/polkit-1/rules.d/50-{}.rules", service.name).into()
}

fn unit(service: &Service, program: &str, users: &[String]) -> String {
    let users: String = users.iter().map(|u| format!(" --user {u}")).collect();
    fill(service.unit, program, &users)
}

pub fn install(service: &Service, users: &[String]) -> io::Result<()> {
    check_root()?;
    let name = service.name;
    if !Path::new("/run/systemd/system").exists() {
        let text = "this system has no systemd, use \"run\" with what it has instead";
        return Err(io::Error::new(io::ErrorKind::Unsupported, text));
    }
    let file = unit_file(service);
    let users = ids(users, &file)?;
    let this = std::env::current_exe()?;
    // Where a package of the system has it, which also replaces it.
    let packaged = format!("/usr/bin/{name}");
    let program = if this == Path::new(&packaged) {
        packaged
    } else {
        let program = format!("/usr/local/bin/{name}");
        copy(&this, Path::new(&program))?;
        program
    };
    // If it is not there. It stays, because the files belong to it.
    let user = format!("u {name} - \"{}\"", service.title);
    call("systemd-sysusers", &["--inline", &user])?;
    fs::write(file, unit(service, &program, &users))?;
    let rules = rules_file(service);
    if let Some(text) = service.rules
        && rules.parent().is_some_and(Path::exists)
    {
        fs::write(rules, text)?;
    }
    call("systemctl", &["daemon-reload"])?;
    call("systemctl", &["enable", name])?;
    call("systemctl", &["restart", name]).map(|_| ())
}

pub fn uninstall(service: &Service) -> io::Result<()> {
    check_root()?;
    let file = unit_file(service);
    if !file.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "the service is not installed"));
    }
    call("systemctl", &["disable", "--now", service.name])?;
    fs::remove_file(file)?;
    let _ = fs::remove_file(rules_file(service));
    call("systemctl", &["daemon-reload"]).map(|_| ())
}

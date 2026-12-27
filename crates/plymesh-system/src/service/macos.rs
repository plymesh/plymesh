//! With launchd.

use std::os::unix::fs::{DirBuilderExt, PermissionsExt, chown};

use super::unix::{check_root, fill, ids};
use super::*;

/// Not in `/usr/local`, where others than root may be able to replace the program.
fn home(service: &Service) -> PathBuf {
    Path::new("/Library/Application Support").join(service.title)
}

pub fn directory(service: &Service) -> io::Result<PathBuf> {
    Ok(home(service).join("data"))
}

pub fn log(service: &Service) -> String {
    let file = service.log_file().ok().flatten().unwrap_or_default();
    file.display().to_string()
}

/// So that a new terminal finds the program.
fn paths_file(service: &Service) -> PathBuf {
    Path::new("/etc/paths.d").join(service.name)
}

fn plist_file(service: &Service) -> PathBuf {
    format!("/Library/LaunchDaemons/{}.plist", service.name).into()
}

fn plist(service: &Service, users: &[String]) -> String {
    let users: String = users
        .iter()
        .map(|u| format!("\n    <string>--user</string>\n    <string>{u}</string>"))
        .collect();
    let program = home(service).join(service.name);
    fill(service.plist, &program.to_string_lossy(), &users)
}

fn target(service: &Service) -> String {
    format!("system/{}", service.name)
}

fn is_loaded(service: &Service) -> bool {
    call("launchctl", &["print", &target(service)]).is_ok()
}

fn stop(service: &Service) -> io::Result<()> {
    if is_loaded(service) {
        call("launchctl", &["bootout", &target(service)])?;
        if !wait_until(|| !is_loaded(service)) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the service does not stop"));
        }
    }
    Ok(())
}

/// Creates a directory for the service, or gives it the one that is there.
fn give(service: &Service, directory: &Path, mode: u32) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(mode).create(directory)?;
    if let Some(user) = service.macos_user {
        let id = call("id", &["-u", "--", user])?.trim().parse().map_err(io::Error::other)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(mode))?;
        chown(directory, Some(id), None)?;
    }
    Ok(())
}

pub fn install(service: &Service, users: &[String]) -> io::Result<()> {
    check_root()?;
    let file = plist_file(service);
    let users = ids(users, &file)?;
    let home = home(service);
    fs::create_dir_all(&home)?;
    give(service, &directory(service)?, 0o700)?;
    copy(&std::env::current_exe()?, &home.join(service.name))?;
    stop(service)?;
    let entry = (service.entry)().unwrap_or_default();
    if service.macos_user.is_some() {
        // It could not create this itself.
        give(service, &entry, 0o755)?;
    }
    // It stays after a crash, but the new service has to write its own.
    let _ = fs::remove_file(entry.join(ENTRY_FILE));
    let paths = paths_file(service);
    if paths.parent().is_some_and(Path::exists) {
        fs::write(paths, format!("{}\n", home.display()))?;
    }
    fs::write(&file, plist(service, &users))?;
    call("launchctl", &["bootstrap", "system", &file.to_string_lossy()]).map(|_| ())
}

pub fn uninstall(service: &Service) -> io::Result<()> {
    check_root()?;
    let file = plist_file(service);
    if !file.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "the service is not installed"));
    }
    stop(service)?;
    let _ = fs::remove_file(paths_file(service));
    fs::remove_file(file)
}

pub fn run(service: &'static Service, users: Vec<u32>) -> io::Result<()> {
    // It may be gone after every start of the system.
    fs::create_dir_all((service.entry)().unwrap_or_default())?;
    super::unix::run(service, users)
}

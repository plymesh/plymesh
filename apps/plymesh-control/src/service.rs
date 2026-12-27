//! The program as a service of the system.

use std::path::{Path, PathBuf};
use std::{env, io};

use plymesh_local::DIRECTORY_VARIABLE;
use plymesh_system::commands::{Local, Running as Commands};
use plymesh_system::files::create_private;
use plymesh_system::logging;
use plymesh_system::service::{Service, Stopped};

use crate::config::Config;
use crate::control::{PROGRAM, Running};

/// For people, and for directories.
const TITLE: &str = "Plymesh Control";

pub static SERVICE: Service = Service {
    name: PROGRAM,
    title: TITLE,
    description: "Manages networks of computers",
    serve: |users, stopped| Box::pin(serve(users, stopped)),
    entry,
    directory: PROGRAM,
    unit: include_str!("service/plymesh-control.service"),
    rules: None,
    plist: include_str!("service/plymesh-control.plist"),
    // It needs nothing that others may not have.
    macos_user: Some("daemon"),
    is_privileged: false,
    libraries: &[],
};

/// Where commands find the service. Only administrators can create this directory, so nobody else
/// can pretend to be the service.
fn entry() -> Option<PathBuf> {
    if cfg!(windows) {
        return Some(PathBuf::from(env::var_os("ProgramFiles")?).join(TITLE).join("run"));
    }
    Some(match cfg!(target_os = "macos") {
        true => Path::new("/Library/Application Support").join(TITLE).join("run"),
        false => Path::new("/run").join(PROGRAM),
    })
}

/// Where the program keeps its files if this user runs it.
pub fn user_directory() -> io::Result<PathBuf> {
    if env::var_os(DIRECTORY_VARIABLE).is_some_and(|v| !v.is_empty()) {
        return plymesh_local::user_directory();
    }
    // Next to those of the client.
    let mut directory = plymesh_local::user_directory()?;
    let name = directory.file_name().unwrap_or_default().to_string_lossy().into_owned();
    directory.set_file_name(if name == "plymesh" { PROGRAM.into() } else { TITLE.to_owned() });
    Ok(directory)
}

/// Where the program is that commands of this user should use: the one that the user runs, or
/// otherwise the service.
pub async fn directory() -> io::Result<PathBuf> {
    let user = user_directory()?;
    let is_there = match Commands::load(&user, PROGRAM) {
        Ok(running) => running.is_there().await.unwrap_or(false),
        Err(_) => false,
    };
    let is_chosen = env::var_os(DIRECTORY_VARIABLE).is_some_and(|v| !v.is_empty());
    match entry() {
        Some(dir) if !is_there && !is_chosen && dir.join(plymesh_local::ENTRY_FILE).exists() => {
            Ok(dir)
        }
        _ => Ok(user),
    }
}

async fn serve(users: Vec<u32>, stopped: Stopped) -> io::Result<()> {
    let directory = SERVICE.directory()?;
    create_private(&directory)?;
    Config::prepare(&directory);
    let config = Config::load(&directory);
    // Mistakes in it should be in the log.
    let level = config.as_ref().map_or("info", |c| &c.log);
    match SERVICE.log_file()? {
        Some(file) => logging::to_file(level, &file)?,
        None => logging::to_stderr(level)?,
    }
    let run = async {
        let local = Local::Service { directory: entry().ok_or(io::ErrorKind::NotFound)?, users };
        Running::start(&directory, &config?, local).await
    };
    let running = run.await.inspect_err(|error| tracing::error!(%error, "cannot start"))?;
    stopped.await;
    running.stop().await;
    Ok(())
}

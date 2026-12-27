//! The client as a service of the system, which has virtual interfaces and runs before anybody
//! logs in.

use std::io;
use std::path::PathBuf;

use plymesh_local::service_directory;
use plymesh_system::files::create_private;
use plymesh_system::logging;
use plymesh_system::service::{Service, Stopped};

use crate::client::{Client, Local};
use crate::config::Config;
use crate::interface::Interfaces;
use crate::names;
use plymesh_client_commands::PROGRAM;

pub static SERVICE: Service = Service {
    name: PROGRAM,
    title: "Plymesh",
    description: "Lets applications reach other computers, and has the interfaces of networks",
    serve: |users, stopped| Box::pin(serve(users, stopped)),
    entry: service_directory,
    directory: "plymesh",
    unit: include_str!("service/plymesh-client.service"),
    rules: Some(include_str!("service/polkit.rules")),
    plist: include_str!("service/plymesh-client.plist"),
    macos_user: None,
    // For the interfaces.
    is_privileged: true,
    libraries: &["wintun.dll"],
};

/// Its files stay, with the key and the networks. Returns where they are.
pub fn uninstall() -> io::Result<PathBuf> {
    let directory = SERVICE.uninstall()?;
    names::clean();
    if cfg!(target_os = "macos") {
        // The system does not have it from the start. It stays if somebody else has files there.
        let _ = std::fs::remove_dir("/etc/resolver");
    }
    Ok(directory)
}

/// What the service does, until `stopped`.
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

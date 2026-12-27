//! A client that only runs as long as a command that uses a code.

use std::path::{Path, PathBuf};
use std::{env, fs, io};

use plymesh_system::files::{create_private, new_secret};

use crate::client::{Client, Local};
use crate::config::{Config, POLICY_FILE};
use plymesh_client_commands::own::Own;

/// Is deleted at the end.
struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// It has a new key, so nobody can recognise it later.
pub struct Temporary {
    // In this order, because the client has files open.
    client: Client,
    directory: Directory,
}

impl Temporary {
    /// With the relays and rules of the configuration in `directory`, if there is one.
    pub async fn start(directory: &Path) -> io::Result<Self> {
        let config = Config::load(directory)?.for_new_key();
        let name = format!("plymesh-{}", &new_secret()?[..16]);
        let own = Directory(env::temp_dir().join(name));
        create_private(&own.0)?;
        match fs::copy(directory.join(POLICY_FILE), own.0.join(POLICY_FILE)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let client = Client::start(&own.0, &config, Local::Usual).await?;
        Ok(Self { client, directory: own })
    }

    pub fn own(&self) -> io::Result<Own> {
        Own::load(&self.directory.0)
    }

    pub async fn stop(self) {
        self.client.stop().await;
    }
}

//! Files the relay keeps: its key, the newest revocation lists, the plan of its mesh, and which
//! nodes a service has approved.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use plymesh_proto::Time;
use plymesh_proto::identity::SecretKey;
use tracing::warn;

use crate::core::{Core, NewRevocationList};

const KEY_FILE: &str = "relay.key";
const LISTS_DIR: &str = "revocations";
const PLAN_FILE: &str = "mesh";
const APPROVALS_FILE: &str = "approvals";

#[derive(Clone)]
pub struct StateDir(PathBuf);

fn invalid(path: &Path, e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))
}

/// Replaces the file in one step, so that a crash leaves the old or the new one.
/// Only the owner can read it, except on Windows, where the directory decides.
fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    write_new(&temporary, data)?;
    fs::rename(&temporary, path)?;
    sync_directory(path)
}

/// Fails if the file exists already, even if another program creates it at the same time.
fn create(path: &Path, data: &[u8]) -> io::Result<()> {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_extension(format!("{}-{n}.tmp", std::process::id()));
    write_new(&temporary, data)?;
    let result = match fs::hard_link(&temporary, path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            // Not all file systems have links.
            return fs::rename(&temporary, path).and_then(|()| sync_directory(path));
        }
        result => result,
    };
    fs::remove_file(&temporary)?;
    result.and_then(|()| sync_directory(path))
}

fn write_new(temporary: &Path, data: &[u8]) -> io::Result<()> {
    match fs::remove_file(temporary) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(temporary)?;
    file.write_all(data)?;
    file.sync_all()
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

impl StateDir {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(path.join(LISTS_DIR))
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        Ok(Self(path.to_owned()))
    }

    /// The key of the relay, which is generated the first time.
    pub fn key(&self) -> io::Result<SecretKey> {
        let path = self.0.join(KEY_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => SecretKey::from_secret_str(text.trim()).map_err(|e| invalid(&path, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = SecretKey::generate().map_err(io::Error::other)?;
                match create(&path, key.to_secret_string().as_bytes()) {
                    Ok(()) => Ok(key),
                    // Somebody else was faster.
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => self.key(),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        }
    }

    pub fn save(&self, list: &NewRevocationList) -> io::Result<()> {
        write(&self.0.join(LISTS_DIR).join(list.network.to_string()), &list.signed)
    }

    pub fn save_plan(&self, plan: &[u8]) -> io::Result<()> {
        write(&self.0.join(PLAN_FILE), plan)
    }

    pub fn save_approvals(&self, approvals: &str) -> io::Result<()> {
        write(&self.0.join(APPROVALS_FILE), approvals.as_bytes())
    }

    /// Loads the saved revocation lists. A damaged one is an error, because ignoring
    /// it would admit revoked nodes.
    pub fn restore(&self, core: &mut Core) -> io::Result<()> {
        for entry in fs::read_dir(self.0.join(LISTS_DIR))? {
            let path = entry?.path();
            if path.extension().is_none() {
                core.restore(&fs::read(&path)?).map_err(|e| invalid(&path, e))?;
            }
        }
        // The controller will send another one if this is missing.
        match fs::read(self.0.join(PLAN_FILE)) {
            Ok(plan) => {
                if let Err(error) = core.restore_plan(&plan, Time::ZERO) {
                    warn!(%error, "ignored the saved plan of the mesh");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if core.settings().callback.is_some() {
            match fs::read(self.0.join(APPROVALS_FILE)) {
                Ok(saved) => {
                    let ignored = core.restore_approvals(&String::from_utf8_lossy(&saved));
                    if ignored > 0 {
                        warn!(ignored, "some of the saved approvals are damaged");
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    #[test]
    fn programs_that_start_at_once_get_the_same_key() {
        let name = format!("plymesh-relay-state-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let path = &path;
        for _ in 0..20 {
            let key = || StateDir::open(path).unwrap().key().unwrap().node_id();
            let ids = thread::scope(|s| {
                let threads: Vec<_> = (0..4).map(|_| s.spawn(key)).collect();
                threads.into_iter().map(|t| t.join().unwrap()).collect::<Vec<_>>()
            });
            assert!(ids.iter().all(|id| *id == ids[0]));
            fs::remove_dir_all(path).unwrap();
        }
    }
}

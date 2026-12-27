//! Lets the system ask the virtual interface of a network for the names of its members, and only
//! for them.

use std::io;
use std::net::Ipv4Addr;

use crate::interface::About;

/// This end is reserved for private networks.
const TOP: &str = "internal";

/// What the names of all members end with.
pub fn zone(network: &str) -> String {
    format!("{network}.{TOP}")
}

/// The system knows whom to ask as long as this exists.
pub struct Names(#[allow(dead_code)] system::Entry);

impl Names {
    /// `interface` is its name for the system.
    pub fn new(about: &About, interface: &str) -> io::Result<Self> {
        system::add(&zone(&about.network), about.server, interface).map(Self)
    }
}

/// Removes what is left after a crash. There must be no other client with interfaces.
pub fn clean() {
    if let Err(error) = system::clean() {
        tracing::warn!(%error, "cannot remove old settings for names");
    }
}

/// With `systemd-resolved`. It forgets everything together with the interface.
#[cfg(target_os = "linux")]
mod system {
    use super::*;
    use plymesh_system::service::call;

    pub type Entry = ();

    pub fn add(zone: &str, server: Ipv4Addr, interface: &str) -> io::Result<Entry> {
        let failed = |e: io::Error| match e.kind() {
            io::ErrorKind::NotFound => {
                io::Error::new(e.kind(), "this system does not use systemd-resolved")
            }
            _ => e,
        };
        call("resolvectl", &["dns", interface, &server.to_string()]).map_err(failed)?;
        call("resolvectl", &["domain", interface, &format!("~{zone}")]).map(|_| ())
    }

    pub fn clean() -> io::Result<()> {
        Ok(())
    }
}

/// With a file for each end of names, see resolver(5).
#[cfg(target_os = "macos")]
mod system {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::*;

    const DIRECTORY: &str = "/etc/resolver";
    /// The first line of our files.
    const MARK: &str = "# Plymesh";

    pub struct Entry(PathBuf);

    impl Drop for Entry {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn is_ours(path: &Path) -> bool {
        fs::read_to_string(path).is_ok_and(|text| text.lines().next() == Some(MARK))
    }

    pub fn add(zone: &str, server: Ipv4Addr, _: &str) -> io::Result<Entry> {
        add_in(Path::new(DIRECTORY), zone, server)
    }

    pub fn add_in(directory: &Path, zone: &str, server: Ipv4Addr) -> io::Result<Entry> {
        let path = directory.join(zone);
        if path.exists() && !is_ours(&path) {
            let text = format!("{} belongs to something else", path.display());
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, text));
        }
        fs::create_dir_all(directory)?;
        fs::write(&path, format!("{MARK}\nnameserver {server}\n"))?;
        Ok(Entry(path))
    }

    pub fn clean() -> io::Result<()> {
        clean_in(Path::new(DIRECTORY))
    }

    pub fn clean_in(directory: &Path) -> io::Result<()> {
        let all = match fs::read_dir(directory) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            all => all?,
        };
        for path in all.map(|f| f.map(|f| f.path())) {
            let path = path?;
            if is_ours(&path) {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
}

/// With the table of Windows that tells whom to ask for which names (NRPT).
#[cfg(windows)]
mod system {
    use std::hash::{DefaultHasher, Hash, Hasher};

    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_WRITE};
    use winreg::transaction::Transaction;

    use super::*;
    use plymesh_system::firewall::tool;
    use plymesh_system::service::call;

    const TABLE: &str =
        r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    /// If an organisation has a table there, Windows ignores the other one.
    const POLICY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
    /// How our entries begin. This is "plymesh" in ASCII.
    const MARK: &str = "{706c796d-6573-6800-";

    fn reg(args: &[&str]) -> io::Result<String> {
        call(&tool("reg.exe"), args)
    }

    /// The key in the registry.
    pub struct Entry(String);

    impl Drop for Entry {
        fn drop(&mut self) {
            let _ = reg(&["delete", &self.0, "/f"]);
        }
    }

    pub fn add(zone: &str, server: Ipv4Addr, _: &str) -> io::Result<Entry> {
        if reg(&["query", POLICY]).is_ok_and(|all| all.contains('{')) {
            let text = "a group policy of this computer decides about names";
            return Err(io::Error::new(io::ErrorKind::Unsupported, text));
        }
        let mut hasher = DefaultHasher::new();
        zone.hash(&mut hasher);
        let hash = format!("{:016x}", hasher.finish());
        let path = format!(r"{TABLE}\{MARK}{}-{}}}", &hash[..4], &hash[4..]);
        let (_, inner) = path.split_once('\\').ok_or(io::ErrorKind::InvalidInput)?;
        // Windows reads the table whenever something changes, and does not know any names at
        // all while an entry is incomplete.
        let all = Transaction::new()?;
        let root = RegKey::predef(HKEY_LOCAL_MACHINE);
        let (key, _) = root.create_subkey_transacted_with_flags(inner, &all, KEY_WRITE)?;
        key.set_value("Comment", &"Plymesh")?;
        key.set_value("Version", &2_u32)?;
        key.set_value("Name", &vec![format!(".{zone}")])?;
        key.set_value("GenericDNSServers", &server.to_string())?;
        // Only the servers matter.
        key.set_value("ConfigOptions", &8_u32)?;
        drop(key);
        all.commit()?;
        Ok(Entry(path))
    }

    pub fn clean() -> io::Result<()> {
        // There may be no table at all.
        let Ok(all) = reg(&["query", TABLE]) else { return Ok(()) };
        for key in all.lines().map(str::trim).filter(|k| k.contains(MARK)) {
            reg(&["delete", key, "/f"])?;
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::fs;

    use super::system::{add_in, clean_in};
    use super::*;

    #[test]
    fn only_own_files_are_changed() {
        let dir = std::env::temp_dir().join(format!("plymesh-names-{}", std::process::id()));
        clean_in(&dir).unwrap();
        let server = Ipv4Addr::new(10, 1, 2, 1);
        let entry = add_in(&dir, "home.internal", server).unwrap();
        let path = dir.join("home.internal");
        assert_eq!(fs::read_to_string(&path).unwrap(), "# Plymesh\nnameserver 10.1.2.1\n");
        drop(entry);
        assert!(!path.exists());

        // After a crash.
        std::mem::forget(add_in(&dir, "home.internal", server).unwrap());
        std::mem::forget(add_in(&dir, "home.internal", server).unwrap());
        let other = dir.join("work.internal");
        fs::write(&other, "nameserver 192.0.2.1\n").unwrap();
        assert!(add_in(&dir, "work.internal", server).is_err());
        clean_in(&dir).unwrap();
        assert!(!path.exists() && other.exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}

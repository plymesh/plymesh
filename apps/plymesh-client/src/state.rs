//! What the client remembers: its key, the nodes that the user has added, and which
//! applications the user has approved.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use plymesh::{NodeAddr, NodeId, SecretKey};
use plymesh_system::files::{Lock, create_private, error, hash, new_secret, read, write, wrong};
use serde::{Deserialize, Serialize};

use crate::lock;
use plymesh_client_commands::PROGRAM;

const KEY_FILE: &str = "key";
const STATE_FILE: &str = "state.json";
/// Most nodes that can be added.
const MAX_PEERS: usize = 256;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Data {
    /// The local addresses of the last time. Others know them.
    #[serde(default)]
    local: Vec<SocketAddr>,
    #[serde(default)]
    peers: Vec<SavedPeer>,
    #[serde(default)]
    apps: Vec<SavedApp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedPeer {
    pub name: String,
    address: String,
}

/// An application that the user has approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedApp {
    pub app: String,
    /// A hash of the token.
    token: String,
    /// Who can reach it.
    pub nodes: Vec<String>,
}

impl SavedPeer {
    /// Damaged ones are not loaded.
    pub fn address(&self) -> NodeAddr {
        self.address.parse().expect("the address was checked")
    }
}

pub struct State {
    directory: PathBuf,
    data: Mutex<Data>,
    /// No other client can use the directory.
    lock: Lock,
}

fn is_peer_name(name: &str) -> bool {
    let is_visible = |c: char| !c.is_control() && !c.is_whitespace();
    // Otherwise it could be taken for an ID, or for something else in a command.
    let starts_well = !name.starts_with('-') && name.parse::<NodeId>().is_err();
    (1..=64).contains(&name.len()) && name.chars().all(is_visible) && starts_well
}

impl State {
    pub fn open(directory: &Path) -> io::Result<Self> {
        create_private(directory)?;
        let lock = Lock::new(directory, PROGRAM)?;
        let path = directory.join(STATE_FILE);
        let data = match read(&path)? {
            Some(text) => {
                let data: Data =
                    serde_json::from_str(&text).map_err(|e| error(&path, &e.into()))?;
                let is_good = |p: &SavedPeer| p.address.parse::<NodeAddr>().is_ok();
                if !data.peers.iter().all(is_good) {
                    return Err(error(&path, &wrong("a node has no valid address")));
                }
                data
            }
            None => Data::default(),
        };
        Ok(Self { directory: directory.to_owned(), data: Mutex::new(data), lock })
    }

    /// From now on, another client can use the directory.
    pub fn unlock(&self) {
        self.lock.release();
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// The key of this node, which is generated the first time.
    pub fn key(&self) -> io::Result<SecretKey> {
        let path = self.directory.join(KEY_FILE);
        if let Some(text) = read(&path)? {
            let key = SecretKey::from_secret_str(text.trim());
            return key.map_err(|e| error(&path, &wrong(e.to_string())));
        }
        let key = SecretKey::generate().map_err(io::Error::other)?;
        write(&path, key.to_secret_string().as_bytes())?;
        Ok(key)
    }

    fn read<T>(&self, f: impl FnOnce(&Data) -> T) -> T {
        f(&lock(&self.data))
    }

    /// Nothing changes if it cannot be saved.
    fn change<T>(&self, f: impl FnOnce(&mut Data) -> io::Result<T>) -> io::Result<T> {
        let mut data = lock(&self.data);
        let mut new = data.clone();
        let out = f(&mut new)?;
        write(&self.directory.join(STATE_FILE), &serde_json::to_vec_pretty(&new)?)?;
        *data = new;
        Ok(out)
    }

    /// Where the client could be reached the last time.
    pub fn local(&self) -> Vec<SocketAddr> {
        self.read(|d| d.local.clone())
    }

    pub fn set_local(&self, local: &[SocketAddr]) -> io::Result<()> {
        if self.local() == local {
            return Ok(());
        }
        self.change(|d| {
            d.local = local.to_vec();
            Ok(())
        })
    }

    pub fn peers(&self) -> Vec<SavedPeer> {
        self.read(|d| d.peers.clone())
    }

    /// Finds a node by its name or ID.
    pub fn find(&self, text: &str) -> Option<NodeId> {
        self.read(|d| {
            let mut all = d.peers.iter().map(|p| (p, p.address().node));
            let id = text.parse::<NodeId>().ok();
            all.find(|(p, node)| p.name == text || Some(*node) == id).map(|(_, node)| node)
        })
    }

    /// Adds a node, or changes the address of one that has this name already.
    pub fn add_peer(&self, name: &str, address: NodeAddr, own: NodeId) -> io::Result<()> {
        if !is_peer_name(name) {
            return Err(wrong("a name has 1 to 64 bytes, and no spaces"));
        }
        if address.node == own {
            return Err(wrong("this is the address of this computer"));
        }
        self.change(|d| {
            if let Some(p) =
                d.peers.iter().find(|p| p.name != name && p.address().node == address.node)
            {
                return Err(wrong(format!("this node has been added as {}", p.name)));
            }
            if d.peers.iter().any(|p| p.name == name && p.address().node != address.node) {
                return Err(wrong(format!("there is another node with the name {name}")));
            }
            d.peers.retain(|p| p.name != name);
            if d.peers.len() >= MAX_PEERS {
                return Err(wrong("there are too many nodes"));
            }
            d.peers.push(SavedPeer { name: name.into(), address: address.to_string() });
            d.peers.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(())
        })
    }

    /// Removes a node, which can then reach nothing any more.
    pub fn remove_peer(&self, node: &NodeId) -> io::Result<()> {
        self.change(|d| {
            d.peers.retain(|p| p.address().node != *node);
            let id = node.to_string();
            d.apps.iter_mut().for_each(|a| a.nodes.retain(|n| *n != id));
            Ok(())
        })
    }

    /// Nothing is permitted to this node any more.
    pub fn forget(&self, node: &NodeId) -> io::Result<()> {
        let id = node.to_string();
        if !self.read(|d| d.apps.iter().any(|a| a.nodes.contains(&id))) {
            return Ok(());
        }
        self.change(|d| {
            d.apps.iter_mut().for_each(|a| a.nodes.retain(|n| *n != id));
            Ok(())
        })
    }

    pub fn apps(&self) -> Vec<SavedApp> {
        self.read(|d| d.apps.clone())
    }

    /// Whether this is the token that the application got when it was approved.
    pub fn is_approved(&self, app: &str, token: &str) -> bool {
        let token = hash(token.as_bytes());
        self.read(|d| d.apps.iter().any(|a| a.app == app && a.token == token))
    }

    /// Returns a token for the application. It may be another program than before, so nobody can
    /// reach it.
    pub fn approve(&self, app: &str) -> io::Result<String> {
        let token = new_secret()?;
        self.change(|d| {
            d.apps.retain(|a| a.app != app);
            let (app, nodes) = (app.to_owned(), Vec::new());
            d.apps.push(SavedApp { app, token: hash(token.as_bytes()), nodes });
            d.apps.sort_by(|a, b| a.app.cmp(&b.app));
            Ok(())
        })?;
        Ok(token)
    }

    /// Returns whether it was approved before.
    pub fn remove_app(&self, app: &str) -> io::Result<bool> {
        self.change(|d| {
            let before = d.apps.len();
            d.apps.retain(|a| a.app != app);
            Ok(d.apps.len() < before)
        })
    }

    pub fn is_allowed(&self, app: &str, node: &NodeId) -> bool {
        let id = node.to_string();
        self.read(|d| d.apps.iter().any(|a| a.app == app && a.nodes.contains(&id)))
    }

    /// Whether a node can reach an application.
    pub fn allow(&self, app: &str, node: &NodeId, is_allowed: bool) -> io::Result<()> {
        let id = node.to_string();
        self.change(|d| {
            let unknown = || wrong(format!("{app} has not been approved"));
            let a = d.apps.iter_mut().find(|a| a.app == app).ok_or_else(unknown)?;
            a.nodes.retain(|n| *n != id);
            a.nodes.extend(is_allowed.then_some(id));
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let name = format!("plymesh-client-{}", &new_secret().unwrap()[..12]);
            Self(std::env::temp_dir().join(name))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn node() -> NodeId {
        SecretKey::generate().unwrap().node_id()
    }

    #[test]
    fn everything_is_there_after_a_restart() {
        let dir = TempDir::new();
        let (own, a) = (node(), node());
        let state = State::open(&dir.0).unwrap();
        let key = state.key().unwrap().node_id();
        state.add_peer("laptop", a.into(), own).unwrap();
        let token = state.approve("a/b").unwrap();
        state.allow("a/b", &a, true).unwrap();
        assert!(State::open(&dir.0).err().unwrap().to_string().contains("already running"));
        drop(state);

        let state = State::open(&dir.0).unwrap();
        assert_eq!(state.key().unwrap().node_id(), key);
        assert_eq!((state.find("laptop"), state.find(&a.to_string())), (Some(a), Some(a)));
        assert!(state.is_approved("a/b", &token) && state.is_allowed("a/b", &a));
        assert!(
            !state.is_approved("a/b", &format!("{token}0")) && !state.is_approved("a/c", &token)
        );
        #[cfg(unix)]
        for file in [STATE_FILE, KEY_FILE] {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.0.join(file)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{file}");
        }
    }

    #[test]
    fn permissions_end_with_the_node_and_with_a_new_approval() {
        let dir = TempDir::new();
        let state = State::open(&dir.0).unwrap();
        let (own, a) = (node(), node());
        state.add_peer("laptop", a.into(), own).unwrap();
        let first = state.approve("a/b").unwrap();
        assert!(!state.is_allowed("a/b", &a));
        state.allow("a/b", &a, true).unwrap();
        // Another program with the same name.
        let second = state.approve("a/b").unwrap();
        assert!(!state.is_allowed("a/b", &a) && !state.is_approved("a/b", &first));
        assert!(state.is_approved("a/b", &second));
        state.allow("a/b", &a, true).unwrap();
        state.remove_peer(&a).unwrap();
        state.add_peer("laptop", a.into(), own).unwrap();
        assert!(!state.is_allowed("a/b", &a));
        assert!(state.allow("a/c", &a, true).is_err());
        assert!(state.remove_app("a/b").unwrap() && !state.remove_app("a/b").unwrap());
    }

    #[test]
    fn names_belong_to_one_node() {
        let dir = TempDir::new();
        let state = State::open(&dir.0).unwrap();
        let (own, a, b) = (node(), node(), node());
        state.add_peer("a", a.into(), own).unwrap();
        // The same again is another address.
        let addr = NodeAddr::new(a).with_direct("192.0.2.1:5".parse().unwrap());
        state.add_peer("a", addr.clone(), own).unwrap();
        assert_eq!(state.peers()[0].address(), addr);
        assert!(state.add_peer("a", b.into(), own).is_err());
        assert!(state.add_peer("other", a.into(), own).is_err());
        assert!(state.add_peer("me", own.into(), own).is_err());
        for bad in ["", "a b", "a\nb", "--dir", &b.to_string(), &"x".repeat(65)] {
            assert!(state.add_peer(bad, b.into(), own).is_err(), "{bad:?}");
        }
        assert_eq!(state.peers().len(), 1);
    }
}

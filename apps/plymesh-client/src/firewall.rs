//! Rules of the firewall of Windows for the virtual interfaces.

use plymesh_system::firewall::{allow, forbid};

use crate::interface::About;

/// Lets members of a network connect to this computer, as long as this is there.
pub struct Rule(String);

impl Rule {
    pub fn new(about: &About) -> Self {
        let name = format!("Plymesh {}", about.network);
        let ((v4, v4_len), (v6, v6_len)) = (about.ipv4, about.ipv6);
        let remote = format!("remoteip={v4}/{v4_len},{v6}/{v6_len}");
        allow(&name, &[format!("localip={v4},{v6}"), remote]);
        Self(name)
    }
}

impl Drop for Rule {
    fn drop(&mut self) {
        forbid(&self.0);
    }
}

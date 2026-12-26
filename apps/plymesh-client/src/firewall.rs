//! Rules of the firewall of Windows, which refuses everything that nobody has asked for.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use tracing::warn;

use crate::interface::About;

const PROGRAM_RULE: &str = "Plymesh";
/// Shows no window.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// A program that comes with the system. Others with this name could be anywhere.
pub fn tool(name: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    format!(r"{root}\System32\{name}")
}

fn netsh(command: &str, name: &str, rest: &[String]) -> bool {
    let mut call = Command::new(tool("netsh.exe"));
    call.args(["advfirewall", "firewall", command, "rule"]).arg(format!("name={name}"));
    call.args(rest).creation_flags(CREATE_NO_WINDOW);
    call.output().is_ok_and(|o| o.status.success())
}

/// Replaces rules with this name.
fn allow(name: &str, rest: &[String]) {
    netsh("delete", name, &[]);
    let rest = [&["dir=in".into(), "action=allow".into(), "profile=any".into()], rest].concat();
    if !netsh("add", name, &rest) {
        // There may be another firewall.
        warn!(name, "cannot add a rule to the firewall");
    }
}

pub fn allow_program(path: &Path) {
    allow(PROGRAM_RULE, &[format!("program={}", path.display())]);
}

pub fn forbid_program() {
    netsh("delete", PROGRAM_RULE, &[]);
}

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
        netsh("delete", &self.0, &[]);
    }
}

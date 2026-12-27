//! Rules of the firewall of Windows, which refuses everything that nobody has asked for.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use tracing::warn;

/// Shows no window.
pub const NO_WINDOW: u32 = 0x0800_0000;

/// A program that comes with the system. Others with this name could be anywhere.
pub fn tool(name: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    format!(r"{root}\System32\{name}")
}

fn netsh(command: &str, name: &str, rest: &[String]) -> bool {
    let mut call = Command::new(tool("netsh.exe"));
    call.args(["advfirewall", "firewall", command, "rule"]).arg(format!("name={name}"));
    call.args(rest).creation_flags(NO_WINDOW);
    call.output().is_ok_and(|o| o.status.success())
}

/// Lets others connect to this computer. Replaces rules with this name.
pub fn allow(name: &str, rest: &[String]) {
    forbid(name);
    let rest = [&["dir=in".into(), "action=allow".into(), "profile=any".into()], rest].concat();
    if !netsh("add", name, &rest) {
        // There may be another firewall.
        warn!(name, "cannot add a rule to the firewall");
    }
}

pub fn allow_program(name: &str, path: &Path) {
    allow(name, &[format!("program={}", path.display())]);
}

/// Removes the rules with this name.
pub fn forbid(name: &str) {
    netsh("delete", name, &[]);
}

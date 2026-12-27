//! Starts this program when the user logs in. That needs no privileges.

use std::io;
use std::path::PathBuf;

/// Then there is only the icon.
pub const HIDDEN: &str = "--hidden";

/// Whether it is where the packages put it. A copy in another place may be gone tomorrow.
pub fn is_installed() -> bool {
    let Ok(program) = std::env::current_exe() else { return false };
    if cfg!(windows) {
        return program.parent() == crate::system::client().parent();
    }
    let place = if cfg!(target_os = "macos") { "/Applications/" } else { "/usr/bin/" };
    program.starts_with(place)
}

#[cfg(unix)]
mod imp {
    use std::fs;

    use super::*;

    fn home() -> io::Result<PathBuf> {
        std::env::home_dir().ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    #[cfg(target_os = "macos")]
    fn file() -> io::Result<PathBuf> {
        Ok(home()?.join("Library/LaunchAgents/com.github.plymesh.desktop.plist"))
    }

    #[cfg(not(target_os = "macos"))]
    fn file() -> io::Result<PathBuf> {
        let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
        let config =
            config.filter(|p| p.is_absolute()).map_or_else(|| Ok(home()?.join(".config")), Ok);
        config.map(|dir: PathBuf| dir.join("autostart/plymesh-desktop.desktop"))
    }

    #[cfg(target_os = "macos")]
    pub fn text(program: &str) -> String {
        let program = program.replace('&', "&amp;").replace('<', "&lt;");
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.github.plymesh.desktop</string>
  <key>ProgramArguments</key>
  <array>
    <string>{program}</string>
    <string>{HIDDEN}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
</dict>
</plist>
"#
        )
    }

    #[cfg(not(target_os = "macos"))]
    pub fn text(program: &str) -> String {
        // The file has two kinds of escaping, one within the other.
        let mut quoted = String::new();
        for c in program.chars() {
            match c {
                '"' | '`' | '$' => quoted.extend(['\\', '\\', c]),
                '\\' => quoted += r"\\\\",
                '%' => quoted += "%%",
                c => quoted.push(c),
            }
        }
        format!(
            "[Desktop Entry]\nType=Application\nName=Plymesh\nIcon=plymesh-desktop\n\
             TryExec={}\nExec=\"{quoted}\" {HIDDEN}\nTerminal=false\n",
            program.replace('\\', r"\\")
        )
    }

    pub fn is_there() -> bool {
        file().is_ok_and(|f| f.exists())
    }

    pub fn is_on() -> bool {
        is_there()
    }

    pub fn set(is_on: bool) -> io::Result<()> {
        if is_on {
            return add();
        }
        match fs::remove_file(file()?) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    pub fn add() -> io::Result<()> {
        let path = file()?;
        let program = std::env::current_exe()?;
        let program = program.to_str().ok_or(io::ErrorKind::InvalidFilename)?;
        fs::create_dir_all(path.parent().unwrap_or(&path))?;
        fs::write(path, text(program))
    }
}

#[cfg(windows)]
mod imp {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};

    use super::*;

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    /// Here, the task manager and the settings of Windows remember what the user has turned off.
    const APPROVED: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    const NAME: &str = "Plymesh";

    pub fn is_there() -> bool {
        let user = RegKey::predef(HKEY_CURRENT_USER);
        user.open_subkey(RUN).and_then(|k| k.get_value::<String, _>(NAME)).is_ok()
    }

    pub fn is_on() -> bool {
        let user = RegKey::predef(HKEY_CURRENT_USER);
        let approved = user.open_subkey(APPROVED).and_then(|k| k.get_raw_value(NAME));
        let is_off = approved.is_ok_and(|v| v.bytes.first().is_some_and(|b| b % 2 == 1));
        is_there() && !is_off
    }

    fn remove(key: &str) -> io::Result<()> {
        let user = RegKey::predef(HKEY_CURRENT_USER);
        let key = user.open_subkey_with_flags(key, KEY_SET_VALUE);
        match key.and_then(|k| k.delete_value(NAME)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    pub fn set(is_on: bool) -> io::Result<()> {
        remove(APPROVED)?;
        if is_on { add() } else { remove(RUN) }
    }

    /// If the user has turned it off elsewhere, it stays off.
    pub fn add() -> io::Result<()> {
        let program: PathBuf = std::env::current_exe()?;
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN)?;
        key.set_value(NAME, &format!("\"{}\" {HIDDEN}", program.display()))
    }
}

pub use imp::{add, is_on, is_there, set};

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn unusual_places_are_possible() {
        let text = super::imp::text("/a b/<&%$");
        let expected = if cfg!(target_os = "macos") {
            "<string>/a b/&lt;&amp;%$</string>"
        } else {
            r#"Exec="/a b/<&%%\\$" --hidden"#
        };
        assert!(text.contains(expected), "{text}");
    }
}

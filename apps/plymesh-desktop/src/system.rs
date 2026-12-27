//! What is different on every system.

use std::io;
use std::path::PathBuf;

/// Asks a part of the desktop for a value.
#[cfg(target_os = "linux")]
fn ask_desktop<T: gtk::glib::variant::FromVariant>(
    name: &str,
    path: &str,
    interface: &str,
    method: &str,
    args: (&str, &str),
) -> Option<T> {
    use gtk::gio::{self, prelude::*};

    let bus = gio::bus_get_sync(gio::BusType::Session, None::<&gio::Cancellable>).ok()?;
    let answer = bus.call_sync(
        Some(name),
        path,
        interface,
        method,
        Some(&args.to_variant()),
        None,
        gio::DBusCallFlags::NO_AUTO_START,
        1000,
        None::<&gio::Cancellable>,
    );
    let mut value = answer.ok()?.child_value(0);
    // Without looking at the type first, GLib complains.
    while value.is::<gtk::glib::Variant>() {
        value = value.as_variant()?;
    }
    value.get()
}

/// Whether this desktop shows icons of programs. If not, the user could not open the window again.
#[cfg(target_os = "linux")]
pub fn has_tray() -> bool {
    const WATCHER: &str = "org.kde.StatusNotifierWatcher";
    let what = (WATCHER, "IsStatusNotifierHostRegistered");
    let properties = "org.freedesktop.DBus.Properties";
    ask_desktop(WATCHER, "/StatusNotifierWatcher", properties, "Get", what).unwrap_or(false)
}

/// Whether the user prefers dark windows. GTK only looks at its own setting.
#[cfg(target_os = "linux")]
pub fn is_dark() -> bool {
    let is_dark: Option<u32> = ask_desktop(
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Settings",
        "Read",
        ("org.freedesktop.appearance", "color-scheme"),
    );
    is_dark == Some(1)
}

#[cfg(not(target_os = "linux"))]
pub fn has_tray() -> bool {
    true
}

/// Where the packages and `service install` put the client. Only administrators can change it.
pub fn client() -> PathBuf {
    if cfg!(windows) {
        let programs = std::env::var_os("ProgramFiles").unwrap_or_default();
        return PathBuf::from(programs).join(r"Plymesh\plymesh-client.exe");
    }
    let path = match cfg!(target_os = "macos") {
        true => "/Library/Application Support/Plymesh/plymesh-client",
        false => "/usr/bin/plymesh-client",
    };
    path.into()
}

/// Where the service writes what happens.
pub fn log() -> String {
    if cfg!(target_os = "linux") {
        return "journalctl -u plymesh-client".into();
    }
    client().with_file_name("data").join("client.log").display().to_string()
}

fn failed(text: &str) -> io::Error {
    io::Error::other(text.trim().to_owned())
}

/// Starts the client as a service that this user can control. The system asks for the password of
/// an administrator. Returns false if the user does not want to.
#[cfg(unix)]
pub fn start_service(prompt: &str) -> io::Result<bool> {
    use std::process::Command;

    let user = Command::new("/usr/bin/id").arg("-un").output()?;
    let user = String::from_utf8_lossy(&user.stdout).trim().to_owned();
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    if user.is_empty() || user.starts_with('-') || !user.chars().all(is_plain) {
        return Err(failed(&format!("the name of the user is unusual: {user:?}")));
    }
    let program = client();
    let mut command;
    if cfg!(target_os = "macos") {
        // The arguments are not a part of the script, but quoted by it.
        const SCRIPT: [&str; 5] = [
            "on run {program, user, reason}",
            "set what to quoted form of program & \" service install --add \" & quoted form of user",
            "do shell script what with prompt reason with administrator privileges",
            "end run",
            "",
        ];
        command = Command::new("/usr/bin/osascript");
        for line in SCRIPT.iter().filter(|l| !l.is_empty()) {
            command.args(["-e", line]);
        }
        command.arg(program).args([&*user, prompt]);
    } else {
        command = Command::new("pkexec");
        command.arg(program).args(["service", "install", "--add", &user]);
    }
    let output = command.output().map_err(|e| failed(&format!("pkexec: {e}")))?;
    let error = String::from_utf8_lossy(&output.stderr);
    match output.status.code() {
        Some(0) => Ok(true),
        Some(126) if cfg!(target_os = "linux") => Ok(false),
        _ if cfg!(target_os = "macos") && error.contains("(-128)") => Ok(false),
        _ => Err(failed(&error)),
    }
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().filter(|c| *c != 0).chain([0]).collect()
}

/// The same as on other systems. Windows has its own question.
#[cfg(windows)]
pub fn start_service(_: &str) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, INFINITE, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };

    let get = |name| std::env::var(name).unwrap_or_default();
    let user = format!(r"{}\{}", get("USERDOMAIN"), get("USERNAME"));
    if user.contains('"') || user.starts_with('\\') || user.ends_with('\\') {
        return Err(failed(&format!("the name of the user is unusual: {user:?}")));
    }
    let (verb, program) = (wide("runas"), wide(&client().display().to_string()));
    let arguments = wide(&format!("service install --add \"{user}\""));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: program.as_ptr(),
        lpParameters: arguments.as_ptr(),
        nShow: 0,
        ..Default::default()
    };
    // SAFETY: all texts end with zero and live until this returns.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let error = io::Error::last_os_error();
        let is_no = error.raw_os_error() == Some(ERROR_CANCELLED as i32);
        return if is_no { Ok(false) } else { Err(error) };
    }
    let mut code = 1;
    // SAFETY: this is the only one who has the handle, and it is closed once.
    unsafe {
        WaitForSingleObject(info.hProcess, INFINITE);
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
    }
    if code == 0 { Ok(true) } else { Err(failed(&format!("plymesh-client ended with {code}"))) }
}

/// For the time without a window, or if there cannot be one.
pub fn complain(text: &str) {
    eprintln!("error: {text}");
    #[cfg(windows)]
    message(text, windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR);
}

#[cfg(windows)]
fn message(text: &str, style: u32) -> i32 {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_SETFOREGROUND, MessageBoxW};
    let (text, title) = (wide(text), wide("Plymesh"));
    let style = style | MB_SETFOREGROUND;
    // SAFETY: both texts end with zero and live until this returns.
    unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), style) }
}

/// Without this part of Windows, there cannot be a window.
#[cfg(windows)]
pub fn explain_webview(texts: &crate::texts::Texts) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{IDYES, MB_ICONINFORMATION, MB_YESNO};
    if message(texts.get("webview.missing"), MB_YESNO | MB_ICONINFORMATION) == IDYES {
        const PAGE: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";
        let _ = tauri_plugin_opener::open_url(PAGE, None::<&str>);
    }
}

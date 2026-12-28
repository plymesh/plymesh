//! Passwords that the user types.

use std::io::{self, IsTerminal, Write, stderr, stdin};

/// Whether a person can answer.
pub fn is_there() -> bool {
    stdin().is_terminal()
}

/// Reads one line, which nobody can see. It may also come from another program.
pub fn read_password(question: &str) -> io::Result<String> {
    let mut line = String::new();
    if is_there() {
        eprint!("{question}");
        stderr().flush()?;
        let hidden = Hidden::new()?;
        let result = stdin().read_line(&mut line);
        drop(hidden);
        // The one that the user has typed was hidden, too.
        eprintln!();
        result?;
    } else {
        stdin().read_line(&mut line)?;
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// As long as this exists, the terminal does not show what the user types.
#[cfg(unix)]
struct Hidden(libc::termios);

#[cfg(unix)]
impl Hidden {
    fn new() -> io::Result<Self> {
        let mut settings = std::mem::MaybeUninit::uninit();
        // SAFETY: it fills all of it if it succeeds.
        let before = unsafe {
            if libc::tcgetattr(libc::STDIN_FILENO, settings.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            settings.assume_init()
        };
        let mut new = before;
        new.c_lflag &= !libc::ECHO;
        // SAFETY: the settings are those of before, except for one bit.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &raw const new) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(before))
    }
}

#[cfg(unix)]
impl Drop for Hidden {
    fn drop(&mut self) {
        // SAFETY: these settings were there before.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &raw const self.0) };
    }
}

#[cfg(windows)]
struct Hidden(u32);

#[cfg(windows)]
fn console() -> windows_sys::Win32::Foundation::HANDLE {
    std::os::windows::io::AsRawHandle::as_raw_handle(&stdin())
}

#[cfg(windows)]
impl Hidden {
    fn new() -> io::Result<Self> {
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, SetConsoleMode,
        };
        let mut before = 0;
        // SAFETY: the handle is that of the standard input, which stays open.
        let is_ok = unsafe {
            GetConsoleMode(console(), &raw mut before) != 0
                && SetConsoleMode(console(), before & !ENABLE_ECHO_INPUT) != 0
        };
        if is_ok { Ok(Self(before)) } else { Err(io::Error::last_os_error()) }
    }
}

#[cfg(windows)]
impl Drop for Hidden {
    fn drop(&mut self) {
        // SAFETY: this was the mode before.
        unsafe { windows_sys::Win32::System::Console::SetConsoleMode(console(), self.0) };
    }
}

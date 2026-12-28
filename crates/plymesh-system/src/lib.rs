//! What the programs of Plymesh need from the system, and do in the same way: files that only
//! they can read, messages for whoever looks after them, services that start with the system, and
//! commands for the one that runs.

use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

pub mod commands;
pub mod files;
#[cfg(windows)]
pub mod firewall;
pub mod logging;
pub mod message;
pub mod service;
pub mod terminal;
pub mod way;

/// A panic elsewhere does not make the data useless.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the user calls this computer.
#[cfg(unix)]
pub fn hostname() -> String {
    let mut name = [0_u8; 256];
    // SAFETY: the buffer has this length, and its last byte stays 0.
    let result = unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
    let end = name.iter().position(|b| *b == 0).unwrap_or(0);
    if result == 0 { String::from_utf8_lossy(&name[..end]).into_owned() } else { String::new() }
}

#[cfg(not(unix))]
pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// Completes when the system or the user asks the program to stop.
#[cfg(unix)]
pub fn stopped() -> io::Result<impl Future<Output = ()> + Send> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// Completes when the system or the user asks the program to stop.
#[cfg(windows)]
pub fn stopped() -> io::Result<impl Future<Output = ()> + Send> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
    let (mut c, mut b) = (ctrl_c()?, ctrl_break()?);
    let (mut close, mut shutdown) = (ctrl_close()?, ctrl_shutdown()?);
    Ok(async move {
        tokio::select! {
            _ = c.recv() => {}
            _ = b.recv() => {}
            _ = close.recv() => {}
            _ = shutdown.recv() => {}
        }
    })
}

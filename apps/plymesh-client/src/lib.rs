//! A node that all applications of a user share, see `docs/app/client.md`.

use std::sync::{Mutex, MutexGuard, PoisonError};

pub mod admin;
pub mod client;
pub mod config;
pub mod files;
pub mod forward;
pub mod interface;
mod networks;
pub mod own;
mod peers;
mod sessions;
pub mod state;
mod tunnel;
mod wire;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the user calls this computer.
#[cfg(unix)]
pub(crate) fn hostname() -> String {
    let mut name = [0_u8; 256];
    // SAFETY: the buffer has this length, and its last byte stays 0.
    let result = unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
    let end = name.iter().position(|b| *b == 0).unwrap_or(0);
    if result == 0 { String::from_utf8_lossy(&name[..end]).into_owned() } else { String::new() }
}

#[cfg(not(unix))]
pub(crate) fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

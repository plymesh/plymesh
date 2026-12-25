//! A node that all applications of a user share, see `docs/app/client.md`.

use std::sync::{Mutex, MutexGuard, PoisonError};

pub mod admin;
pub mod client;
pub mod config;
pub mod files;
pub mod forward;
pub mod own;
mod peers;
mod sessions;
pub mod state;
mod wire;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

//! A node that all applications of a user share, see `docs/app/client.md`.

mod acceleration;
pub mod admin;
pub mod client;
pub mod codes;
pub mod config;
pub mod doctor;
pub mod files;
#[cfg(windows)]
mod firewall;
pub mod forward;
pub mod interface;
mod names;
mod networks;
pub mod own;
mod peers;
mod ping;
mod routes;
pub mod service;
mod sessions;
pub mod state;
mod subnets;
pub mod temporary;
mod tunnel;
mod wire;

use plymesh_system::lock;

pub(crate) const PROGRAM: &str = "plymesh-client";

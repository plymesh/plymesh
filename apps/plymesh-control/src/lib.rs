//! Manages virtual networks, see `docs/app/control.md`.
//!
//! It decides who can join, and tells the members about each other. What they send to each other
//! does not come here, and they stay connected while this program is off.

pub mod auth;
pub mod commands;
pub mod config;
pub mod control;
pub mod network;
pub mod service;

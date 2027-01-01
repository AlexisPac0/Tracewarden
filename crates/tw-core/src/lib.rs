//! Library part of `tw-core`, the unprivileged Tracewarden daemon.
//!
//! The daemon's internals live here rather than in `main.rs` so they can be tested with
//! `cargo test` as an ordinary user, without the daemon running and without any privilege.
//! The binary only wires these pieces together. See `docs/ARCHITECTURE.md`.

pub mod actor;
pub mod api;
pub mod auth;
pub mod bans;
pub mod bus;
pub mod cli;
pub mod config;
pub mod daemon;
pub mod detour;
pub mod devices;
pub mod engine;
pub mod extensions;
pub mod firewall;
mod gather;
pub mod history;
pub mod journal;
mod keep;
pub mod listener;
pub mod logging;
pub mod named;
pub mod network;
pub mod packages;
pub mod pasted;
pub mod pauses;
pub mod rules;
pub mod skills;
pub mod socket;
mod status;
pub mod storage;
pub mod story;
pub mod web;
pub mod winlog;

/// The bus carrying normalised events from the sensor connection to the engine and storage.
pub type EventBus = bus::Bus<tw_schema::Event>;

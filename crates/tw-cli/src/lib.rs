//! The parts of the `tracewarden` command line that are worth testing on their own.
//!
//! The binary in `main.rs` only parses arguments and calls into here.

pub mod approve;
pub mod audit;
pub mod bans;
pub mod capture;
pub mod clean;
pub mod decoys;
pub mod devices;
#[cfg(windows)]
pub mod dialog;
pub mod hunt;
pub mod internet;
pub mod language;
pub mod learn;
pub mod notify;
pub mod packages;
pub mod pauses;
pub mod ports;
pub mod profile;
pub mod projects;
pub mod report;
pub mod screen;
pub mod session;
pub mod status;
pub mod stop;
pub mod stopping;
pub mod story;
#[cfg(unix)]
pub mod verify;
pub mod watch;
pub mod words;

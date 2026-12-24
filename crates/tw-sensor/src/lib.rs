//! `tw-sensor`: the privileged Tracewarden collector.
//!
//! Loads the eBPF programs, reads journald, fanotify, udev and network sources, normalises
//! events and forwards them to `tw-core` over a Unix socket. It keeps as little logic as
//! possible: parsing and analysis belong to the unprivileged `tw-core`.
//!
//! Status: the connection to `tw-core` ([`client`]) and the journald, files, secrets, webcam,
//! ports, privileges and web sources ([`journald`], [`files`], [`secrets`], [`capture`], [`ports`], [`privileged`],
//! [`web`]) are in place, and so is what tells which programs start ([`exec`]).
//!
//! Those sources are for Linux. On Windows, only the connection exists so far (ADR 0031).

#[cfg(unix)]
pub mod capture;
#[cfg(unix)]
pub mod cli;
pub mod client;
#[cfg(unix)]
pub mod exec;
#[cfg(unix)]
pub mod files;
pub mod heartbeat;
mod host;
#[cfg(unix)]
pub mod journald;
#[cfg(unix)]
pub mod ports;
#[cfg(unix)]
pub mod privileged;
#[cfg(unix)]
pub mod rights;
#[cfg(unix)]
pub mod secrets;
#[cfg(unix)]
pub mod store;
#[cfg(unix)]
mod thread;
#[cfg(unix)]
pub mod watchdog;
#[cfg(unix)]
pub mod web;
#[cfg(unix)]
pub mod writes;

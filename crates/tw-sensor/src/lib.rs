//! `tw-sensor`: the privileged Tracewarden collector.
//!
//! Loads the eBPF programs, reads journald, fanotify, udev and network sources, normalises
//! events and forwards them to `tw-core` over a Unix socket. It keeps as little logic as
//! possible: parsing and analysis belong to the unprivileged `tw-core`.
//!
//! Status: the connection to `tw-core` ([`client`]) and the journald, files, secrets, webcam,
//! ports, privileges and web sources ([`journald`], [`files`], [`secrets`], [`capture`], [`ports`], [`privileged`],
//! [`web`]) are in place, and so is what tells which programs start ([`exec`]).

pub mod capture;
pub mod cli;
pub mod client;
pub mod exec;
pub mod files;
pub mod heartbeat;
mod host;
pub mod journald;
pub mod ports;
pub mod privileged;
pub mod rights;
pub mod secrets;
pub mod store;
mod thread;
pub mod watchdog;
pub mod web;
pub mod writes;

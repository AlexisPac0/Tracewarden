//! `tw-sensor`: the privileged Tracewarden collector.
//!
//! Loads the eBPF programs, reads journald, fanotify, udev and network sources, normalises
//! events and forwards them to `tw-core` over a Unix socket. It keeps as little logic as
//! possible: parsing and analysis belong to the unprivileged `tw-core`.
//!
//! Status: the connection to `tw-core` ([`client`]) and the journald, files, secrets, webcam,
//! ports, privileges and web sources ([`journald`], [`files`], [`secrets`], [`capture`], [`ports`], [`privileged`],
//! [`web`]) are in place, and so is what tells which programs start ([`exec`]), and which of them let someone else control this machine (`control`).
//!
//! What the browsers write about their extensions ([`extensions`]) is sent on both systems, and so is a firewall that goes off ([`firewall`]).
//!
//! The skills that coding assistants follow ([`skills`]) are sent when they arrive and when they run.
//!
//! The other sources are for Linux. On Windows, the event log tells a lot (`eventlog`, ADR 0032), and its script also
//! looks at the ports (ADR 0037) and at who goes to other machines (ADR 0040).

pub mod arrivals;
#[cfg(unix)]
mod assistants;
#[cfg(unix)]
pub mod capture;
pub mod cli;
pub mod client;
pub mod connect;
mod control;
pub mod detour;
pub mod downloads;
#[cfg(windows)]
pub mod eventlog;
#[cfg(unix)]
pub mod exec;
pub mod extensions;
#[cfg(unix)]
pub mod files;
pub mod firewall;
mod forward;
pub mod heartbeat;
#[cfg(any(windows, test))]
pub mod homes;
mod host;
#[cfg(unix)]
pub mod journald;
mod lasting;
mod lines;
mod noise;
pub mod packages;
mod pieces;
pub mod ports;
#[cfg(unix)]
pub mod privileged;
mod reserve;
#[cfg(unix)]
pub mod rights;
#[cfg(target_os = "linux")]
mod scripts;
mod sealing;
#[cfg(unix)]
pub mod secrets;
pub mod skills;
pub mod store;
mod teller;
#[cfg(unix)]
mod thread;
#[cfg(any(windows, test))]
pub mod typed;
#[cfg(unix)]
pub mod watchdog;
#[cfg(unix)]
pub mod web;
pub mod work;
#[cfg(unix)]
pub mod writes;

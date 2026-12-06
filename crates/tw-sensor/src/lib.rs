//! `tw-sensor`: the privileged Tracewarden collector.
//!
//! Loads the eBPF programs, reads journald, fanotify, udev and network sources, normalises
//! events and forwards them to `tw-core` over a Unix socket. It keeps as little logic as
//! possible: parsing and analysis belong to the unprivileged `tw-core`.
//!
//! Status: the connection to `tw-core` ([`client`]) is in place. The journald sensor lands in
//! phase P1, eBPF probes in phase P2.

pub mod cli;
pub mod client;
pub mod heartbeat;

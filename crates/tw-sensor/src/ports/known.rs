//! What makes a port the same one: the program, and where it waits.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use tw_schema::Protocol;

use crate::lasting::lasting;

/// The ports the system picks for a program that asks for any.
const PICKED: std::ops::RangeInclusive<u16> = if cfg!(windows) {
    49152..=65535
} else {
    32768..=60999
};

/// The first of them: those of Windows go to the last port.
#[cfg(windows)]
pub(crate) const FIRST_PICKED: u16 = *PICKED.start();

/// Whether the system picks such a port.
pub(super) fn is_picked(port: u16) -> bool {
    PICKED.contains(&port)
}

/// A program, and where it waits.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Place {
    program: String,
    protocol: Protocol,
    /// `None` for a port the system picked: it is another one each time.
    port: Option<u16>,
    /// Whether others than this machine can come.
    open: bool,
}

impl Place {
    pub(super) fn of(program: &str, protocol: Protocol, on: SocketAddr) -> Self {
        let port = on.port();
        Self {
            program: lasting(program),
            protocol,
            port: (!is_picked(port)).then_some(port),
            open: !on.ip().is_loopback(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(program: &str, on: &str) -> Place {
        Place::of(program, Protocol::Tcp, on.parse().unwrap())
    }

    #[cfg(windows)]
    #[test]
    fn the_ports_that_windows_picks_count_as_any_other() {
        let at = |on| place("/x", on);
        assert_eq!(at("0.0.0.0:49152"), at("[::]:65535"));
        assert_ne!(at("0.0.0.0:49151"), at("0.0.0.0:49152"));
    }

    #[cfg(unix)]
    #[test]
    fn a_port_the_system_picks_counts_as_any_other_and_being_open_counts() {
        let at = |on| place("/x", on);
        assert_eq!(at("0.0.0.0:32768"), at("[::]:60999"));
        assert_ne!(at("0.0.0.0:32767"), at("0.0.0.0:32768"));
        assert_ne!(at("0.0.0.0:60999"), at("0.0.0.0:61000"));
        assert_ne!(at("127.0.0.1:80"), at("0.0.0.0:80"));
        assert_eq!(at("127.0.0.1:80"), at("[::1]:80"));
        assert_eq!(at("192.0.2.1:80"), at("0.0.0.0:80"));
    }
}

//! Ports (`tw.event/2`): a program waits for others to come to it (ADR 0024).

use std::net::IpAddr;

/// Target of a `port` event: where the program, which is the actor, waits.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PortTarget {
    /// The protocol.
    pub protocol: Protocol,
    /// The address it waits on: `0.0.0.0` or `::` for all of them, `127.0.0.1` for this machine only. Never an
    /// IPv4 address written as IPv6.
    pub address: IpAddr,
    /// The number of the port.
    pub number: u16,
    /// Whether this program was never seen waiting there on this machine.
    pub is_new: bool,
}

/// A protocol with ports.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Connections.
    Tcp,
    /// Single messages.
    Udp,
}

impl Protocol {
    /// Its name, as written in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

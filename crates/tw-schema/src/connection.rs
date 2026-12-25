//! Connections (`tw.event/2`): a program goes to another machine (ADR 0039).

use std::net::IpAddr;

use crate::{FilePath, Protocol};

/// Target of a `connection` event: where the program, which is the actor, goes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionTarget {
    /// The protocol.
    pub protocol: Protocol,
    /// What really runs: the script, when the actor is an interpreter such as Python, and otherwise the actor's program.
    pub program: FilePath,
    /// The address of the other machine. Never an IPv4 address written as IPv6.
    pub ip: IpAddr,
    /// The port there.
    pub port: u16,
    /// Whether this program was never seen going there: to the Internet, or to a machine of the local network.
    pub is_new: bool,
}

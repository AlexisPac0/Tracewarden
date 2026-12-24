//! An open port, as both systems show it.

use std::net::IpAddr;

use serde::Serialize;
use tw_schema::Protocol;

/// An open port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenPort {
    /// The port.
    pub port: u16,
    /// Its protocol.
    pub protocol: Protocol,
    /// The address it is open on; `0.0.0.0` or `::` for all of them.
    pub address: IpAddr,
    /// Whether only this machine can reach it.
    pub local: bool,
    /// The uid that opened it. Windows does not say it.
    pub uid: Option<u32>,
    /// The program that holds it, if it could be seen.
    pub program: Option<Program>,
}

/// A running program. Its name is the program's own choice: escape it before printing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Program {
    /// Its process.
    pub pid: u32,
    /// Its file, or the name it gives itself when the file cannot be seen.
    pub name: String,
}

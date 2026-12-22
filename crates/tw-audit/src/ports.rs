//! TW-NET-001: the open ports of this machine, and the programs behind them.
//!
//! The kernel lists its sockets in `/proc/net`, each with a number, and each process shows the
//! numbers of the sockets it holds in `/proc/PID/fd`: the same source as `ss -p`, without running
//! it. Only root sees the sockets of other users' processes.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::Serialize;

use crate::Machine;
use crate::machine::Unreadable;

/// A protocol with ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Protocol {
    /// Connections.
    Tcp,
    /// Single messages.
    Udp,
}

impl Protocol {
    /// Its name in lowercase.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    /// The state of a socket that waits for others to come, as the kernel writes it: `TCP_LISTEN`,
    /// and for UDP `TCP_CLOSE`, not connected to anyone.
    fn waiting(self) -> &'static str {
        match self {
            Self::Tcp => "0A",
            Self::Udp => "07",
        }
    }
}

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
    /// The uid that opened it.
    pub uid: u32,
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

/// The open ports, by port then protocol.
///
/// # Errors
///
/// A sentence that says what could not be read.
pub fn open_ports(machine: &Machine) -> Result<Vec<OpenPort>, String> {
    list(machine).map_err(|error| error.to_string())
}

fn list(machine: &Machine) -> Result<Vec<OpenPort>, Unreadable> {
    let programs = programs(machine)?;
    let mut ports = Vec::new();
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        for socket in sockets(machine, protocol)? {
            ports.push(OpenPort {
                port: socket.on.port(),
                protocol,
                address: socket.on.ip(),
                local: socket.on.ip().is_loopback(),
                uid: socket.uid,
                program: programs.get(&socket.inode).cloned(),
            });
        }
    }
    ports.sort_by(|a, b| {
        let key = |port: &OpenPort| (port.port, port.protocol, port.address);
        key(a).cmp(&key(b))
    });
    // A port may be shared by several sockets of one program, to spread the work.
    ports.dedup();
    Ok(ports)
}

/// The program that holds each socket, by the socket's number. Processes that cannot be seen are
/// left out.
fn programs(machine: &Machine) -> Result<HashMap<u64, Program>, Unreadable> {
    let names = machine.list("/proc")?.unwrap_or_default();
    let mut pids: Vec<u32> = names
        .iter()
        .filter_map(|n| n.to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    let mut programs = HashMap::new();
    for pid in pids {
        // It may be another user's, or gone by now.
        let Ok(Some(files)) = machine.list(&format!("/proc/{pid}/fd")) else {
            continue;
        };
        let mut program = None;
        for file in files {
            let path = format!("/proc/{pid}/fd/{}", file.to_string_lossy());
            let Some(inode) = machine.link(&path).as_deref().and_then(socket_number) else {
                continue;
            };
            let program = program.get_or_insert_with(|| Program {
                pid,
                name: name(machine, pid),
            });
            // Shared with a child: the first process is the one that opened it.
            programs.entry(inode).or_insert_with(|| program.clone());
        }
    }
    Ok(programs)
}

/// `123` from `socket:[123]`.
fn socket_number(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

fn name(machine: &Machine, pid: u32) -> String {
    machine
        .link(&format!("/proc/{pid}/exe"))
        .unwrap_or_else(|| {
            let comm = machine.read(&format!("/proc/{pid}/comm"));
            let comm = comm.ok().flatten().unwrap_or_default();
            comm.trim_end_matches('\n').to_owned()
        })
}

/// A socket that waits for others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Socket {
    pub(crate) on: SocketAddr,
    uid: u32,
    /// Its number, shown by the processes that hold it.
    inode: u64,
}

/// The sockets of `protocol` that wait for others, IPv4 first.
pub(crate) fn sockets(machine: &Machine, protocol: Protocol) -> Result<Vec<Socket>, Unreadable> {
    let path = format!("/proc/net/{}", protocol.as_str());
    let ipv4 = machine
        .read(&path)?
        .ok_or_else(|| Unreadable::because(format!("there is no {path}")))?;
    // Missing when IPv6 is off.
    let ipv6 = machine.read(&format!("{path}6"))?.unwrap_or_default();
    let lines = ipv4.lines().chain(ipv6.lines());
    Ok(lines.filter_map(|line| socket(line, protocol)).collect())
}

/// The socket of a line of `/proc/net`, if it waits for others:
///
/// ```text
///   sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode
///    0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 23456 …
/// ```
fn socket(line: &str, protocol: Protocol) -> Option<Socket> {
    let mut fields = line.split_whitespace().skip(1);
    let local = fields.next()?;
    let state = fields.nth(1)?;
    if state != protocol.waiting() {
        return None;
    }
    let uid = fields.nth(3)?.parse().ok()?;
    let inode = fields.nth(1)?.parse().ok()?;
    let (ip, port) = local.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    Some(Socket {
        on: SocketAddr::new(address(ip)?, port),
        uid,
        inode,
    })
}

/// An address as the kernel writes it: each group of 32 bits as a number of this processor.
fn address(hex: &str) -> Option<IpAddr> {
    let word = |at: usize| {
        let number = u32::from_str_radix(hex.get(at..at + 8)?, 16).ok()?;
        Some(number.to_ne_bytes())
    };
    match hex.len() {
        8 => Some(Ipv4Addr::from(word(0)?).into()),
        32 => {
            let mut bytes = [0_u8; 16];
            for (at, group) in bytes.chunks_exact_mut(4).enumerate() {
                group.copy_from_slice(&word(8 * at)?);
            }
            // `::ffff:127.0.0.1` is the loopback address too.
            Some(IpAddr::from(Ipv6Addr::from(bytes)).to_canonical())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_of_this_test_is_found_with_this_program() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ports = open_ports(&Machine::this()).unwrap();
        for (protocol, on) in [
            (Protocol::Tcp, tcp.local_addr().unwrap()),
            (Protocol::Udp, udp.local_addr().unwrap()),
        ] {
            let mut found = ports
                .iter()
                .filter(|p| (p.protocol, p.port) == (protocol, on.port()));
            let port = found.next().unwrap();
            assert_eq!((port.address, port.local), (on.ip(), true));
            assert_eq!(port.uid, nix::unistd::getuid().as_raw());
            let program = port.program.as_ref().unwrap();
            assert_eq!(program.pid, std::process::id());
            let this = std::env::current_exe().unwrap();
            assert_eq!(program.name, this.to_str().unwrap());
        }
    }

    #[test]
    fn a_line_that_is_not_a_waiting_socket_is_left_out() {
        let rest = "00000000:00000000 00:00000000 00000000 0 0 1";
        let read = |start: &str| socket(&format!("   0: {start} {rest}"), Protocol::Tcp);
        assert!(read("0100007F:0CEA 00000000:0000 0A").is_some());
        for start in [
            "0100007F:0CEA 0100007F:9C40 01",
            "0100007F 00000000:0000 0A",
            "0100007:0CEA 00000000:0000 0A",
            "\u{e9}100007F:0CEA 00000000:0000 0A",
            "0100007F:1FFFF 00000000:0000 0A",
        ] {
            assert_eq!(read(start), None, "{start}");
        }
        for line in [
            "",
            "  sl  local_address rem_address   st tx_queue rx_queue",
            "   0: 0100007F:0CEA 00000000:0000 0A",
        ] {
            assert_eq!(socket(line, Protocol::Tcp), None, "{line}");
        }
    }
}

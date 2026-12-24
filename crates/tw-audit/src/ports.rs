//! TW-NET-001: the open ports of this machine, and the programs behind them.
//!
//! It reads what `ss -p` does, without running it (`tw_program::sockets`).

use std::collections::HashMap;

use tw_program::sockets::{self, Socket};
use tw_schema::Protocol;

use crate::machine::Unreadable;
use crate::{Machine, OpenPort, Program};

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
                uid: Some(socket.user),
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
            let Some(inode) = machine.link(&path).as_deref().and_then(sockets::number) else {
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

fn name(machine: &Machine, pid: u32) -> String {
    machine
        .link(&format!("/proc/{pid}/exe"))
        .unwrap_or_else(|| {
            let comm = machine.read(&format!("/proc/{pid}/comm"));
            let comm = comm.ok().flatten().unwrap_or_default();
            comm.trim_end_matches('\n').to_owned()
        })
}

/// The sockets of `protocol` that wait for others, IPv4 first.
pub(crate) fn sockets(machine: &Machine, protocol: Protocol) -> Result<Vec<Socket>, Unreadable> {
    let path = format!("/proc/net/{}", protocol.as_str());
    let ipv4 = machine
        .read(&path)?
        .ok_or_else(|| Unreadable::because(format!("there is no {path}")))?;
    // Missing when IPv6 is off.
    let ipv6 = machine.read(&format!("{path}6"))?.unwrap_or_default();
    let found = [&ipv4, &ipv6].map(|text| sockets::waiting(text, protocol).collect::<Vec<_>>());
    Ok(found.concat())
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
            assert_eq!(port.uid, Some(nix::unistd::getuid().as_raw()));
            let program = port.program.as_ref().unwrap();
            assert_eq!(program.pid, std::process::id());
            let this = std::env::current_exe().unwrap();
            assert_eq!(program.name, this.to_str().unwrap());
        }
    }
}

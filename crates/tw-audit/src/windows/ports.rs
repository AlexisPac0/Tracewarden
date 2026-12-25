//! What `netstat -ano` and `tasklist` say. Their titles and words are translated, so only numbers and addresses are read.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};

use tw_schema::Protocol;

use crate::{OpenPort, Program};

/// A socket that waits for others, and the process that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Waiting {
    pub(super) on: SocketAddr,
    pub(super) protocol: Protocol,
    pid: u32,
}

/// The sockets that wait for others.
pub(super) fn waiting(netstat: &str) -> impl Iterator<Item = Waiting> + '_ {
    netstat.lines().filter_map(line)
}

/// `TCP    0.0.0.0:445    0.0.0.0:0    LISTENING    4`, or `UDP    [::]:5353    *:*    2100`.
fn line(line: &str) -> Option<Waiting> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let (&protocol, &on, &with, &pid) = match words.as_slice() {
        // The state can be two words in some languages.
        [protocol, on, with, .., pid] if words.len() >= 4 => (protocol, on, with, pid),
        _ => return None,
    };
    let protocol = match protocol {
        "TCP" if address(with)?.port() == 0 => Protocol::Tcp,
        "UDP" if with == "*:*" => Protocol::Udp,
        _ => return None,
    };
    Some(Waiting {
        on: address(on)?,
        protocol,
        pid: pid.parse().ok()?,
    })
}

/// The connections with another machine: the number of the process, and who is at the other end.
pub(crate) fn connected(netstat: &str) -> impl Iterator<Item = (u32, SocketAddr)> + '_ {
    let one = |line: &str| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let ["TCP", _, with, _, .., pid] = words.as_slice() else {
            return None;
        };
        let with = address(with)?;
        // One that is closing has no process any more.
        let pid = pid.parse().ok().filter(|&pid| pid != 0)?;
        (with.port() != 0 && !with.ip().is_loopback()).then_some((pid, with))
    };
    netstat.lines().filter_map(one)
}

/// An address, whose network card is written after a `%`.
fn address(text: &str) -> Option<SocketAddr> {
    let Some((ip, rest)) = text.split_once('%') else {
        return text.parse().ok();
    };
    let port = rest.rsplit_once("]:")?.1.parse().ok()?;
    let ip = ip.strip_prefix('[')?.parse().ok()?;
    Some(SocketAddrV6::new(ip, port, 0, 0).into())
}

/// The open ports, by port then protocol.
pub(super) fn list(netstat: &str, tasklist: &str) -> Vec<OpenPort> {
    let programs = programs(tasklist);
    let mut ports: Vec<OpenPort> = waiting(netstat)
        .map(|waiting| OpenPort {
            port: waiting.on.port(),
            protocol: waiting.protocol,
            address: waiting.on.ip(),
            local: is_local(waiting.on.ip()),
            uid: None,
            program: programs.get(&waiting.pid).map(|name| Program {
                pid: waiting.pid,
                name: name.clone(),
            }),
        })
        .collect();
    ports.sort_by_key(|port| (port.port, port.protocol, port.address));
    ports.dedup();
    ports
}

pub(super) fn is_local(address: IpAddr) -> bool {
    address.is_loopback()
}

/// `"mysqld.exe","4120","Services","0","45,120 K"`: the names by number.
fn programs(tasklist: &str) -> HashMap<u32, String> {
    let one = |line: &str| {
        let mut fields = line.trim().trim_matches('"').split("\",\"");
        let name = fields.next()?.to_owned();
        Some((fields.next()?.parse().ok()?, name))
    };
    tasklist.lines().filter_map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETSTAT: &str = "\r
Connexions actives\r
\r
  Proto  Adresse locale         Adresse distante       \u{fffd}tat\r
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\r
  TCP    127.0.0.1:3306         0.0.0.0:0              LISTENING       4120\r
  TCP    192.168.1.20:50312     140.82.121.4:443       ESTABLISHED     9001\r
  TCP    [::]:3306              [::]:0                 LISTENING       4120\r
  TCP    [fe80::1%12]:139       [::]:0                 ABH\u{fffd}REN BEREIT   4\r
  UDP    0.0.0.0:5353           *:*                                    2100\r
  UDP    [::1]:1900             *:*                                    3100\r
";

    #[test]
    fn ports_are_read_in_any_language() {
        let tasks = "\"System\",\"4\",\"Services\",\"0\",\"2,116 K\"\r\n\"mysqld.exe\",\"4120\",\"Services\",\"0\",\"9 K\"\r\n";
        let shown: Vec<String> = list(NETSTAT, tasks)
            .iter()
            .map(|port| {
                let program = port.program.as_ref().map_or("?", |p| p.name.as_str());
                let place = if port.local { "local" } else { "open" };
                format!(
                    "{}/{} {} {place} {program}",
                    port.port,
                    port.protocol.as_str(),
                    port.address
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                "139/tcp fe80::1 open System",
                "445/tcp 0.0.0.0 open System",
                "1900/udp ::1 local ?",
                "3306/tcp 127.0.0.1 local mysqld.exe",
                "3306/tcp :: open mysqld.exe",
                "5353/udp 0.0.0.0 open ?",
            ]
        );
    }

    #[test]
    fn who_is_connected_and_to_whom_is_read() {
        let more = format!(
            "{NETSTAT}  TCP    127.0.0.1:5000    127.0.0.1:6000    ESTABLISHED     1\r\n  TCP    10.0.0.2:1    203.0.113.7:443    TIME_WAIT       0\r\n"
        );
        let found: Vec<_> = connected(&more).collect();
        assert_eq!(found, [(9001, "140.82.121.4:443".parse().unwrap())]);
    }

    #[test]
    fn what_is_not_a_socket_is_left_out() {
        for text in [
            "",
            "TCP",
            "TCP a b c d",
            "UDP 0.0.0.0:99999 *:* 1",
            "ICMP 0.0.0.0:1 *:* 1",
        ] {
            assert_eq!(waiting(text).count(), 0, "{text}");
        }
    }
}

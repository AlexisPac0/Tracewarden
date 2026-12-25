//! The sockets that wait for others, as the kernel lists them in `/proc/net`.
//!
//! Each has a number, and each process shows the numbers of the sockets it holds in `/proc/PID/fd`: the same source as
//! `ss -p`. Anyone can read the list; only root sees the sockets of other users' processes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tw_schema::Protocol;

/// A socket that waits for others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Socket {
    /// Its protocol.
    pub protocol: Protocol,
    /// Where it waits. IPv4 is never written as IPv6.
    pub on: SocketAddr,
    /// The user who opened it.
    pub user: u32,
    /// Its number, shown by the processes that hold it.
    pub inode: u64,
}

/// The sockets that wait for others in `text`, what `/proc/net/tcp`, `tcp6`, `udp` or `udp6` holds.
pub fn waiting(text: &str, protocol: Protocol) -> impl Iterator<Item = Socket> + '_ {
    text.lines().filter_map(move |line| socket(line, protocol))
}

/// The sockets connected to someone in `text`, what `/proc/net/tcp` or `tcp6` holds: where the other end is, and their number.
pub fn connected(text: &str) -> impl Iterator<Item = (SocketAddr, u64)> + '_ {
    text.lines().filter_map(|line| {
        let mut fields = line.split_whitespace().skip(2);
        let (ip, port) = fields.next()?.split_once(':')?;
        // `TCP_ESTABLISHED`.
        fields.next().filter(|state| *state == "01")?;
        let to = SocketAddr::new(address(ip)?, u16::from_str_radix(port, 16).ok()?);
        Some((to, fields.nth(5)?.parse().ok()?))
    })
}

/// `123` from `socket:[123]`, what a file of `/proc/PID/fd` leads to.
#[must_use]
pub fn number(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The state of a socket that waits for others to come, as the kernel writes it: `TCP_LISTEN`, and for UDP
/// `TCP_CLOSE`, not connected to anyone.
fn state(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "0A",
        Protocol::Udp => "07",
    }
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
    if state != self::state(protocol) {
        return None;
    }
    let user = fields.nth(3)?.parse().ok()?;
    let inode = fields.nth(1)?.parse().ok()?;
    let (ip, port) = local.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    Some(Socket {
        protocol,
        on: SocketAddr::new(address(ip)?, port),
        user,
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
    fn the_other_end_of_a_connection_is_read() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listener.local_addr().unwrap();
        let _socket = std::net::TcpStream::connect(to).unwrap();
        let text = std::fs::read_to_string("/proc/self/net/tcp").unwrap();
        let ours: Vec<_> = connected(&text).filter(|(other, _)| *other == to).collect();
        assert_eq!(ours.len(), 1);
        let held = std::fs::read_dir("/proc/self/fd").unwrap().flatten();
        let mut held =
            held.filter_map(|file| number(std::fs::read_link(file.path()).ok()?.to_str()?));
        assert!(held.any(|inode| inode == ours[0].1));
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

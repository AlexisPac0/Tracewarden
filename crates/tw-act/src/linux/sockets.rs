//! The TCP connections of a process, and how to close them (ADR 0050).
//!
//! A paused program sends nothing more, but the kernel goes on with what it was given. Closing the connection throws that away. Only the kernel can do it
//! for a program that is not us: `SOCK_DESTROY`, which `ss -K` uses too.
//!
//! The lists are those of the network that the process is in, which it cannot change. In another one than ours, as in a container, nothing is closed.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd as _;

use nix::sys::socket::sockopt::ReceiveTimeout;
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto,
    setsockopt, socket,
};
use nix::sys::time::TimeVal;

use super::look::MAX_FILES;

/// Most connections closed for one process.
const MOST: usize = 256;

/// Longest wait for the answer of the kernel, which comes at once.
const PATIENCE: TimeVal = TimeVal::new(1, 0);

/// What the lists of the kernel say of one that only waits for others.
const LISTENS: &str = "0A";

/// A connection to another machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Connection {
    from: SocketAddr,
    to: SocketAddr,
}

/// The connections of the process `pid` to other machines.
pub(crate) fn of(pid: u32) -> Vec<Connection> {
    let network = |who: &str| fs::read_link(format!("/proc/{who}/ns/net")).ok();
    let theirs = network(&pid.to_string());
    if theirs.is_none() || theirs != network("self") {
        return Vec::new();
    }
    let Ok(files) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    let held: HashSet<String> = files
        .take(MAX_FILES)
        .flatten()
        .filter_map(|file| {
            let name = fs::read_link(file.path()).ok()?;
            let number = name.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?;
            Some(number.to_owned())
        })
        .collect();
    if held.is_empty() {
        return Vec::new();
    }
    ["tcp", "tcp6"]
        .iter()
        .filter_map(|list| fs::read_to_string(format!("/proc/{pid}/net/{list}")).ok())
        .flat_map(|list| read(&list, &held))
        .take(MOST)
        .collect()
}

/// Those of a list of the kernel that are `held`, by their number, and go to another machine.
fn read(list: &str, held: &HashSet<String>) -> Vec<Connection> {
    let one = |line: &str| {
        // number: from to state queues timer retries user timeout inode
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let is_held = held.contains(*fields.get(9)?);
        if !is_held || fields[3] == LISTENS {
            return None;
        }
        let (from, to) = (address(fields[1])?, address(fields[2])?);
        let ip = to.ip().to_canonical();
        (!ip.is_loopback() && !ip.is_unspecified()).then_some(Connection { from, to })
    };
    list.lines().skip(1).filter_map(one).collect()
}

/// `0100007F:1F90`: the address as the machine holds it, by groups of four bytes, then the port.
fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let group = |at: usize| {
        let group = ip.get(at * 8..at * 8 + 8)?;
        Some(u32::from_str_radix(group, 16).ok()?.to_ne_bytes())
    };
    let ip = match ip.len() {
        8 => IpAddr::V4(Ipv4Addr::from(group(0)?)),
        32 => {
            let mut bytes = [0; 16];
            for at in 0..4 {
                bytes[at * 4..at * 4 + 4].copy_from_slice(&group(at)?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Closes them; returns how many were.
pub(crate) fn close(connections: &[Connection]) -> u32 {
    if connections.is_empty() {
        return 0;
    }
    let mut closed = 0;
    let done = connections.iter().try_for_each(|connection| {
        // One line for each: a late answer cannot be taken for that of the next.
        match ask(&request(connection)) {
            Ok(()) => closed += 1,
            // It was closed meanwhile.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(())
    });
    if let Err(error) = done {
        tracing::error!(%error, "cannot close the connections of this process");
    }
    closed
}

/// The length of the head of each message, `nlmsghdr`, and of the whole request.
const HEAD: usize = 16;
const LENGTH: usize = HEAD + 56;

/// The request to close it: `nlmsghdr`, then `inet_diag_req_v2`.
fn request(connection: &Connection) -> Vec<u8> {
    const SOCK_DESTROY: u16 = 21;
    /// A request, and the kernel is to answer.
    const FLAGS: u16 = 0x1 | 0x4;
    const TCP: u8 = 6;
    /// Whatever its state is, and whatever the number that the kernel gave it.
    const ANY: u32 = u32::MAX;
    let (family, from, to) = match (connection.from.ip(), connection.to.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => (AddressFamily::Inet, wide(from), wide(to)),
        (from, to) => (AddressFamily::Inet6, wide6(from), wide6(to)),
    };
    let mut message = Vec::with_capacity(LENGTH);
    message.extend(u32::try_from(LENGTH).unwrap_or(0).to_ne_bytes());
    message.extend(SOCK_DESTROY.to_ne_bytes());
    message.extend(FLAGS.to_ne_bytes());
    message.extend([0; 8]);
    message.extend([u8::try_from(family as i32).unwrap_or(0), TCP, 0, 0]);
    message.extend(ANY.to_ne_bytes());
    message.extend(connection.from.port().to_be_bytes());
    message.extend(connection.to.port().to_be_bytes());
    message.extend(from);
    message.extend(to);
    message.extend(0_u32.to_ne_bytes());
    message.extend(ANY.to_ne_bytes());
    message.extend(ANY.to_ne_bytes());
    message
}

/// An address of IPv4 where one of IPv6 has room.
fn wide(ip: Ipv4Addr) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&ip.octets());
    bytes
}

fn wide6(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}

/// Sends `message` to the kernel, and reads what it answers.
fn ask(message: &[u8]) -> io::Result<()> {
    let line = socket(
        AddressFamily::Netlink,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkSockDiag,
    )?;
    setsockopt(&line, ReceiveTimeout, &PATIENCE)?;
    let kernel = NetlinkAddr::new(0, 0);
    sendto(line.as_raw_fd(), message, &kernel, MsgFlags::empty())?;
    let mut answer = [0; 512];
    let length = recv(line.as_raw_fd(), &mut answer, MsgFlags::empty())?;
    // `nlmsgerr`: 0, or the error with a sign.
    let code = answer[..length]
        .get(HEAD..HEAD + 4)
        .and_then(|code| code.try_into().ok())
        .map(i32::from_ne_bytes);
    match code {
        Some(0) => Ok(()),
        Some(code) => Err(io::Error::from_raw_os_error(-code)),
        None => Err(io::Error::other("the kernel did not say what it did")),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream, UdpSocket};

    use super::*;

    const TCP: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1 0
   1: 0201A8C0:C350 0700710CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 12 1 0
   2: 0201A8C0:C351 077100CB:01BB 01 00000400:00000000 00:00000000 00000000  1000        0 13 1 0
   3: 0100007F:C352 0100007F:0277 01 00000000:00000000 00:00000000 00000000  1000        0 14 1 0
   4: 0201A8C0:C353 077100CB:01BB 02 00000000:00000000 00:00000000 00000000  1000        0 15 1 0
   5: 0201A8C0:C354 077100CB:01BB 06 00000000:00000000 00:00000000 00000000     0        0 0 3 0
";

    fn held(numbers: &[&str]) -> HashSet<String> {
        numbers.iter().map(|&number| number.to_owned()).collect()
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn the_lists_of_the_kernel_are_read() {
        let all = held(&["11", "12", "13", "14", "15"]);
        let to = "203.0.113.7:443".parse().unwrap();
        let from = |port: u16| SocketAddr::new("192.168.1.2".parse().unwrap(), port);
        let found = [50001, 50003].map(|port| Connection {
            from: from(port),
            to,
        });
        assert_eq!(
            read(TCP, &all),
            found,
            "not one that waits, one to this machine, nor a line that is not right"
        );
        assert_eq!(read(TCP, &held(&["15"])), found[1..]);
        assert!(read(TCP, &held(&["16"])).is_empty() && read("", &all).is_empty());
        let six = address("B80D0120000000000000000001000000:0050").unwrap();
        assert_eq!(six, "[2001:db8::1]:80".parse().unwrap());
        for bad in ["", ":", "0100007F", "0100007F:", "0100007F:1FFFF", "é:1"] {
            assert_eq!(address(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_request_is_as_long_as_it_says() {
        for (from, to) in [
            ("192.0.2.1:1", "192.0.2.2:2"),
            ("[2001:db8::1]:1", "[2001:db8::2]:2"),
        ] {
            let message = request(&Connection {
                from: from.parse().unwrap(),
                to: to.parse().unwrap(),
            });
            assert_eq!(message.len(), LENGTH);
            assert_eq!(message[..4], u32::try_from(LENGTH).unwrap().to_ne_bytes());
        }
    }

    /// The address of this machine for the others; `None` if it has no network.
    fn my_address() -> Option<IpAddr> {
        let any = UdpSocket::bind("0.0.0.0:0").unwrap();
        // Sends nothing: only asks which way it would go.
        any.connect("192.0.2.1:9").ok()?;
        let ip = any.local_addr().unwrap().ip();
        (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
    }

    #[test]
    fn a_connection_is_found_and_closed_with_what_waits_in_it() {
        let Some(ip) = my_address() else {
            eprintln!("SKIPPED: no network");
            return;
        };
        let listener = TcpListener::bind((ip, 0)).unwrap();
        let mut ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut theirs, _) = listener.accept().unwrap();
        let connection = Connection {
            from: ours.local_addr().unwrap(),
            to: ours.peer_addr().unwrap(),
        };
        let found = of(std::process::id());
        assert!(found.contains(&connection), "{found:?}");
        if !nix::unistd::getuid().is_root() {
            eprintln!("SKIPPED: only root can close a connection of others");
            return;
        }
        // Nobody reads: what does not fit at the other end waits in the kernel.
        ours.set_nonblocking(true).unwrap();
        let mut sent = 0;
        while let Ok(more) = ours.write(&[7; 65536]) {
            sent += more;
        }
        assert_eq!(close(&[connection]), 1);
        assert_eq!(close(&[connection]), 0, "it is gone");
        ours.set_nonblocking(false).unwrap();
        assert!(ours.write(b"x").is_err());
        let mut received = Vec::new();
        let _ = theirs.read_to_end(&mut received);
        assert!(received.len() < sent, "{} of {sent}", received.len());
        assert!(!of(std::process::id()).contains(&connection));
    }
}

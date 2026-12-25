//! What `crates/tw-ebpf/exec.bpf.c` says of one connection: the same places as its `struct connection`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The size of a record.
const SIZE: usize = 40;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// A process that goes to another machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Record {
    /// Which file its program is, as in the records of starts.
    pub(super) inode: u64,
    pub(super) pid: u32,
    pub(super) ppid: u32,
    pub(super) uid: u32,
    /// Never an IPv4 address written as IPv6.
    pub(super) ip: IpAddr,
    pub(super) port: u16,
}

impl Record {
    /// Reads what the kernel wrote; `None` if it is not one.
    pub(super) fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SIZE {
            return None;
        }
        let u32_at = |at: usize| Some(u32::from_ne_bytes(*bytes.get(at..)?.first_chunk()?));
        let address: [u8; 16] = *bytes.get(24..)?.first_chunk()?;
        let ip = match u16::from_ne_bytes(*bytes.get(20..)?.first_chunk()?) {
            AF_INET => {
                let [a, b, c, d, ..] = address;
                IpAddr::V4(Ipv4Addr::new(a, b, c, d))
            }
            AF_INET6 => IpAddr::V6(Ipv6Addr::from(address)).to_canonical(),
            _ => return None,
        };
        Some(Self {
            inode: u64::from_ne_bytes(*bytes.first_chunk()?),
            pid: u32_at(8)?,
            ppid: u32_at(12)?,
            uid: u32_at(16)?,
            ip,
            port: u16::from_be_bytes(*bytes.get(22..)?.first_chunk()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(family: u16, address: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(0xffff_8881_0000_1234_u64.to_ne_bytes());
        for number in [4242_u32, 4120, 1000] {
            bytes.extend(number.to_ne_bytes());
        }
        bytes.extend(family.to_ne_bytes());
        bytes.extend(443_u16.to_be_bytes());
        bytes.extend(address);
        bytes.resize(SIZE, 0);
        bytes
    }

    #[test]
    fn a_connection_is_read_as_the_kernel_writes_it() {
        let v4 = Record::read(&record(AF_INET, &[203, 0, 113, 7])).unwrap();
        assert_eq!((v4.pid, v4.ppid, v4.uid), (4242, 4120, 1000));
        assert_eq!((v4.ip, v4.port), ("203.0.113.7".parse().unwrap(), 443));
        assert_eq!(v4.inode, 0xffff_8881_0000_1234);
        let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let read = Record::read(&record(AF_INET6, &v6.octets())).unwrap();
        assert_eq!(read.ip, v6);
        // A socket for both, that goes to an IPv4 address.
        let mapped: Ipv6Addr = "::ffff:203.0.113.7".parse().unwrap();
        assert_eq!(
            Record::read(&record(AF_INET6, &mapped.octets()))
                .unwrap()
                .ip,
            v4.ip
        );
        assert_eq!(Record::read(&record(1, &[])), None);
        assert_eq!(Record::read(&record(AF_INET, &[])[1..]), None);
    }
}

//! Blocks of addresses.

use std::fmt;
use std::net::IpAddr;

use crate::error::quote;

/// A block of addresses, such as `10.0.0.0/8`, written canonically (no host bits set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    len: u32,
}

impl Cidr {
    /// Reads a block, written with its prefix length.
    ///
    /// # Errors
    ///
    /// Fails, saying what to write, if `text` is not a block, has host bits set or is IPv4-mapped.
    pub fn parse(text: &str) -> Result<Self, String> {
        let not_cidr = || format!("{} is not a CIDR block such as 10.0.0.0/8", quote(text));
        let Some((address, len)) = text.split_once('/') else {
            return Err(format!(
                "{} has no prefix length: write a block such as 10.0.0.0/8, or use equals for \
                 one address",
                quote(text)
            ));
        };
        if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(not_cidr());
        }
        let network = address.parse::<IpAddr>().map_err(|_| not_cidr())?;
        let bits = if network.is_ipv4() { 32 } else { 128 };
        let len = len
            .parse::<u32>()
            .ok()
            .filter(|len| *len <= bits)
            .ok_or_else(|| format!("{}: the prefix length is 0 to {bits}", quote(text)))?;
        let block = Self { network, len };
        let canonical = Self {
            network: block.first(),
            len,
        };
        if canonical != block {
            return Err(format!(
                "{} has host bits set: write {}",
                quote(text),
                quote(&canonical.to_string())
            ));
        }
        if let IpAddr::V6(v6) = network {
            if len >= 96 && v6.to_ipv4_mapped().is_some() {
                return Err(format!(
                    "{} is IPv4-mapped: events hold IPv4 addresses instead, write an IPv4 block \
                     (ADR 0011)",
                    quote(text)
                ));
            }
        }
        Ok(block)
    }

    /// The block's first address: the network with every host bit cleared.
    fn first(self) -> IpAddr {
        match self.network {
            IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) & mask32(self.len)).into()),
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & mask128(self.len)).into()),
        }
    }

    /// Whether `ip` is in the block. An IPv4 block never holds an IPv6 address, and the reverse.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                (u32::from(network) ^ u32::from(ip)) & mask32(self.len) == 0
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                (u128::from(network) ^ u128::from(ip)) & mask128(self.len) == 0
            }
            _ => false,
        }
    }

    /// Whether the two blocks have an address in common: one then holds the other.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.len)
    }
}

/// The first `len` bits set, of 32.
fn mask32(len: u32) -> u32 {
    u32::MAX.checked_shl(32 - len).unwrap_or(0)
}

/// The first `len` bits set, of 128.
fn mask128(len: u32) -> u128 {
    u128::MAX.checked_shl(128 - len).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_overlap_when_one_holds_the_other() {
        let overlaps = |one: &str, other: &str| {
            let (one, other) = (Cidr::parse(one).unwrap(), Cidr::parse(other).unwrap());
            assert_eq!(one.overlaps(&other), other.overlaps(&one));
            one.overlaps(&other)
        };
        assert!(overlaps("10.0.0.0/8", "10.1.2.3/32"));
        assert!(overlaps("10.0.0.0/8", "10.0.0.0/8"));
        assert!(overlaps("2001:db8::/64", "2001:db8::7/128"));
        assert!(overlaps("0.0.0.0/0", "203.0.113.7/32"));
        assert!(!overlaps("10.0.0.0/8", "11.0.0.0/8"));
        assert!(!overlaps("2001:db8::/64", "2001:db8:0:1::/64"));
        assert!(!overlaps("0.0.0.0/0", "::/0"));
    }
}

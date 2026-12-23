//! What is banned: an IPv4 address, or the /64 of an IPv6 one.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use tw_engine::Cidr;
use tw_schema::alert::Value;

/// An address, or for IPv6 the whole /64: whoever has one address of it has them all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub(super) enum Address {
    V4(Ipv4Addr),
    /// Its 64 host bits are zero.
    V6Network(Ipv6Addr),
}

impl Address {
    pub(super) fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(ip) => Self::V4(ip),
            IpAddr::V6(ip) => Self::V6Network((ip.to_bits() >> 64 << 64).into()),
        }
    }

    /// As an alert writes it.
    pub(super) fn value(self) -> Value {
        match self {
            Self::V4(ip) => Value::Ip(ip.into()),
            Self::V6Network(network) => Value::Ipv6Network(network),
        }
    }

    /// The block it stands for.
    pub(super) fn block(self) -> Option<Cidr> {
        let text = match self {
            Self::V4(ip) => format!("{ip}/32"),
            Self::V6Network(network) => format!("{network}/64"),
        };
        Cidr::parse(&text).ok()
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(ip) => ip.fmt(f),
            Self::V6Network(network) => write!(f, "{network}/64"),
        }
    }
}

impl From<Address> for String {
    fn from(address: Address) -> Self {
        address.to_string()
    }
}

impl TryFrom<String> for Address {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let ip = text.strip_suffix("/64").unwrap_or(&text);
        let address = IpAddr::from_str(ip).map(Self::of);
        // One spelling: what is read is what would be written.
        address
            .ok()
            .filter(|address| address.to_string() == text)
            .ok_or("not an IPv4 address or an IPv6 /64 network")
    }
}

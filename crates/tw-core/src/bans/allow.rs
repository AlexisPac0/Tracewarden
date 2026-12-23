//! Addresses that are never banned (TW-RSP-002, ADR 0019).

use tw_engine::Cidr;

use super::address::Address;

/// This machine, its link, or nobody. No setting changes these.
const NEVER: [&str; 9] = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    // `::` and `::1` are in it.
    "::/64",
    "fe80::/10",
    "ff00::/8",
    // IPv4 addresses reached through NAT64: one block for all of them.
    "64:ff9b::/96",
];

/// Networks of a home, of a company, of containers and of VPNs such as Tailscale.
const PRIVATE: [&str; 5] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
];

#[derive(Debug)]
pub(super) struct Allow {
    never: Vec<Cidr>,
    /// Empty if private addresses may be banned.
    private: Vec<Cidr>,
    chosen: Vec<Cidr>,
}

impl Allow {
    pub(super) fn new(chosen: Vec<Cidr>, ban_private: bool) -> Self {
        let blocks = |list: &[&str]| list.iter().filter_map(|b| Cidr::parse(b).ok()).collect();
        Self {
            never: blocks(&NEVER),
            private: if ban_private {
                Vec::new()
            } else {
                blocks(&PRIVATE)
            },
            chosen,
        }
    }

    /// Why `address` is not banned; `None` if it may be. `by_key` tells whether a key opened a session from
    /// it lately. An IPv6 network is spared for a single address of it.
    pub(super) fn spares(&self, address: Address, by_key: bool) -> Option<&'static str> {
        let Some(block) = address.block() else {
            return Some("not an address that can be banned");
        };
        let is_in = |list: &[Cidr]| list.iter().any(|allowed| allowed.overlaps(&block));
        if is_in(&self.never) {
            Some("this machine or its link")
        } else if is_in(&self.private) {
            Some("a private address")
        } else if is_in(&self.chosen) {
            Some("allowed in the configuration")
        } else if by_key {
            Some("a key opened a session from it")
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(ip: &str) -> Address {
        Address::of(ip.parse().unwrap())
    }

    #[test]
    fn every_block_of_the_lists_is_read() {
        let allow = Allow::new(Vec::new(), false);
        assert_eq!(allow.never.len(), NEVER.len());
        assert_eq!(allow.private.len(), PRIVATE.len());
    }

    #[test]
    fn some_addresses_are_never_banned() {
        let allow = Allow::new(Vec::new(), false);
        let all = Allow::new(Vec::new(), true);
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "127.9.9.9",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "ff02::1",
            "64:ff9b::203.0.113.7",
        ] {
            for allow in [&allow, &all] {
                let reason = allow.spares(address(ip), false);
                assert_eq!(reason, Some("this machine or its link"), "{ip}");
            }
        }
        for ip in [
            "10.0.0.1",
            "172.17.0.2",
            "172.31.255.255",
            "192.168.1.20",
            "100.101.102.103",
            "fd7a:115c:a1e0::1",
        ] {
            assert_eq!(allow.spares(address(ip), false), Some("a private address"));
            assert_eq!(all.spares(address(ip), false), None, "{ip}");
        }
        for ip in ["203.0.113.7", "172.32.0.1", "100.128.0.1", "2001:db8::1"] {
            assert_eq!(allow.spares(address(ip), false), None, "{ip}");
        }
    }

    #[test]
    fn what_the_owner_allows_and_who_has_a_key_are_spared() {
        let blocks = ["203.0.113.0/24", "2001:db8:0:1::7/128"];
        let chosen = blocks.iter().map(|b| Cidr::parse(b).unwrap()).collect();
        let allow = Allow::new(chosen, false);
        let allowed = Some("allowed in the configuration");
        assert_eq!(allow.spares(address("203.0.113.7"), false), allowed);
        assert_eq!(allow.spares(address("203.0.114.7"), false), None);
        // A ban of the network would take the one that is allowed.
        assert_eq!(allow.spares(address("2001:db8:0:1::9"), false), allowed);
        assert_eq!(allow.spares(address("2001:db8:0:2::7"), false), None);
        let by_key = Some("a key opened a session from it");
        assert_eq!(allow.spares(address("198.51.100.9"), true), by_key);
    }
}

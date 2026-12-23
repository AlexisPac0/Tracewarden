//! How many requests of one minute become events.
//!
//! A rule counts to 100 at most, so past the budget of an address a request would change nothing for
//! it. Each sign has a budget of its own, and what was served one apart from what was refused: a flood
//! of one thing hides no other.

use std::collections::HashMap;
use std::net::IpAddr;

use tw_schema::{Sign, Timestamp, WebRequest};

/// Events of one minute, for one address and one kind.
pub(super) const PER_ADDRESS: u32 = 120;

/// Events of one minute, for one kind.
pub(super) const PER_KIND: u32 = 1200;

/// Most addresses followed, each with one kind. Past that, only the budget of the kind holds.
const MAX_FOLLOWED: usize = 4096;

const NANOS_PER_MINUTE: i128 = 60 * 1_000_000_000;

/// What shares a budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Kind {
    sign: Option<Sign>,
    served: bool,
}

/// The minute, by the clock of the web server, and what it holds so far.
#[derive(Debug, Clone, Copy, Default)]
struct Spent {
    minute: i128,
    events: u32,
}

impl Spent {
    /// Spends one of `most`; `false` if there is none left in this minute.
    fn takes(&mut self, minute: i128, most: u32) -> bool {
        if self.minute != minute {
            *self = Self { minute, events: 0 };
        }
        let left = self.events < most;
        self.events += u32::from(left);
        left
    }
}

#[derive(Debug, Default)]
pub(super) struct Budget {
    by_address: HashMap<(IpAddr, Kind), Spent>,
    by_kind: HashMap<Kind, Spent>,
}

impl Budget {
    /// Whether there is room for `request`, made at `time`, in its minute.
    pub(super) fn takes(&mut self, request: &WebRequest, time: Timestamp) -> bool {
        let minute = time.as_unix_nanos().div_euclid(NANOS_PER_MINUTE);
        let kind = Kind {
            sign: request.sign,
            served: request.status < 400,
        };
        let key = (network(request.source.ip()), kind);
        if self.by_address.len() >= MAX_FOLLOWED && !self.by_address.contains_key(&key) {
            self.by_address.retain(|_, spent| spent.minute == minute);
        }
        if self.by_address.len() < MAX_FOLLOWED || self.by_address.contains_key(&key) {
            let spent = self.by_address.entry(key).or_default();
            if !spent.takes(minute, PER_ADDRESS) {
                return false;
            }
        }
        self.by_kind
            .entry(kind)
            .or_default()
            .takes(minute, PER_KIND)
    }
}

/// An IPv6 address stands for its /64, which one customer has whole (ADR 0012).
fn network(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => IpAddr::V6((v6.to_bits() >> 64 << 64).into()),
    }
}

#[cfg(test)]
mod tests {
    use tw_schema::{FilePath, Remote, RequestUri};

    use super::*;

    fn request(ip: &str, status: u16, sign: Option<Sign>) -> WebRequest {
        WebRequest {
            log: FilePath::new("/x").unwrap(),
            source: Remote::new(ip.parse().unwrap(), None),
            verb: None,
            uri: RequestUri::truncating(""),
            status,
            size: None,
            user_agent: None,
            sign,
            is_fallback: false,
        }
    }

    fn at(seconds: i128) -> Timestamp {
        Timestamp::from_unix_nanos(seconds * 1_000_000_000).unwrap()
    }

    /// How many of `tries` are taken.
    fn taken(budget: &mut Budget, tries: u32, request: &WebRequest, time: Timestamp) -> u32 {
        (0..tries)
            .map(|_| u32::from(budget.takes(request, time)))
            .sum()
    }

    #[test]
    fn an_address_has_a_budget_for_each_kind_and_minute() {
        let mut budget = Budget::default();
        let refused = request("203.0.113.7", 404, None);
        assert_eq!(taken(&mut budget, 500, &refused, at(60)), PER_ADDRESS);
        assert_eq!(taken(&mut budget, 500, &refused, at(119)), 0);
        assert_eq!(taken(&mut budget, 500, &refused, at(120)), PER_ADDRESS);
        for other in [
            request("203.0.113.8", 404, None),
            request("203.0.113.7", 200, Some(Sign::SecretFile)),
            request("203.0.113.7", 404, Some(Sign::SecretFile)),
            request("203.0.113.7", 404, Some(Sign::SqlInjection)),
        ] {
            assert_eq!(taken(&mut budget, 500, &other, at(121)), PER_ADDRESS);
        }
    }

    #[test]
    fn an_ipv6_network_is_one_address() {
        let mut budget = Budget::default();
        let one = request("2001:db8:0:1::1", 404, None);
        assert_eq!(taken(&mut budget, 500, &one, at(0)), PER_ADDRESS);
        let same = request("2001:db8:0:1:ffff::2", 404, None);
        assert_eq!(taken(&mut budget, 500, &same, at(0)), 0);
        let other = request("2001:db8:0:2::1", 404, None);
        assert_eq!(taken(&mut budget, 500, &other, at(0)), PER_ADDRESS);
    }

    #[test]
    fn many_addresses_share_the_budget_of_a_kind() {
        let mut budget = Budget::default();
        let mut spend = |sign, time| -> u32 {
            (0..20_000)
                .map(|n| {
                    let ip = format!("10.{}.{}.{}", n >> 16, (n >> 8) & 255, n & 255);
                    u32::from(budget.takes(&request(&ip, 404, sign), at(time)))
                })
                .sum()
        };
        assert_eq!(spend(None, 0), PER_KIND);
        // More addresses than are followed, and still room for something else.
        assert_eq!(spend(Some(Sign::SqlInjection), 0), PER_KIND);
        assert_eq!(spend(None, 60), PER_KIND);
        assert!(budget.by_address.len() <= MAX_FOLLOWED);
    }
}

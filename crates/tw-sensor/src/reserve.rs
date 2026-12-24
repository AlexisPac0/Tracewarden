//! How many files turned to noise are told for each user: the rule needs five, and there may be a hundred thousand (ADR 0029).

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Files that can be told at once for one user. There may be a hundred thousand.
const RESERVE: u32 = 256;

/// How long the reserve takes to grow by one. It always does: were it empty until some moment, a second program would encrypt
/// unseen until then.
const REFILL: Duration = Duration::from_millis(250);

/// Most users counted. Past it, those whose reserve is full are forgotten.
const MAX_USERS: usize = 1024;

/// How many files can still be told for a user.
#[derive(Debug, Clone, Copy)]
struct Reserve {
    left: u32,
    /// When it last grew.
    since: Instant,
}

impl Reserve {
    fn full(now: Instant) -> Self {
        Self {
            left: RESERVE,
            since: now,
        }
    }

    /// Takes one, if there is any at `now`.
    fn take(&mut self, now: Instant) -> bool {
        self.grow(now);
        let is_there = self.left > 0;
        self.left = self.left.saturating_sub(1);
        is_there
    }

    fn grow(&mut self, now: Instant) {
        let passed = now.saturating_duration_since(self.since).as_nanos() / REFILL.as_nanos();
        let grown = u32::try_from(passed).unwrap_or(u32::MAX);
        if self.left.saturating_add(grown) >= RESERVE {
            *self = Self::full(now);
        } else {
            self.left += grown;
            self.since += REFILL * grown;
        }
    }
}

/// What is left to each user.
#[derive(Debug, Default)]
pub(crate) struct Reserves(HashMap<u32, Reserve>);

impl Reserves {
    /// Whether one more file can be told for this user.
    pub(crate) fn take(&mut self, user: u32) -> bool {
        let now = Instant::now();
        if self.0.len() >= MAX_USERS && !self.0.contains_key(&user) {
            self.0.retain(|_, reserve| {
                reserve.grow(now);
                reserve.left < RESERVE
            });
        }
        let reserve = self.0.entry(user).or_insert(Reserve::full(now));
        reserve.take(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reserve_is_large_at_first_and_never_dry_for_long() {
        let start = Instant::now();
        let mut reserve = Reserve::full(start);
        let taken = |reserve: &mut Reserve, at: Duration, tries: u32| {
            (0..tries).filter(|_| reserve.take(start + at)).count()
        };
        assert_eq!(taken(&mut reserve, Duration::ZERO, 1000), 256);
        assert_eq!(taken(&mut reserve, Duration::from_millis(249), 10), 0);
        // A second program, a second later: the rule and the pause need no more.
        assert_eq!(taken(&mut reserve, Duration::from_secs(1), 1000), 4);
        assert_eq!(taken(&mut reserve, Duration::from_millis(1100), 10), 0);
        assert_eq!(taken(&mut reserve, Duration::from_millis(1250), 10), 1);
        assert_eq!(taken(&mut reserve, Duration::from_secs(3600), 1000), 256);
    }
}

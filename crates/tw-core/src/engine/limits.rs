//! Rate limits on the alerts of rules (ADR 0013): whoever can make a rule fire would otherwise
//! choose how many alerts `tw-core` raises.
//!
//! - A rule raises at most [`PER_RULE`] alerts a minute, all rules together [`OVERALL`], each a
//!   token bucket that holds a minute's worth.
//! - An alert more severe than the last one its rule let through always passes, and so does a
//!   rule's first alert after a minute with none let through. A critical alert is exempt from
//!   the overall limit, never from its rule's.
//! - An alert held back is counted against its own rule. The rule's next alert carries the
//!   count, unless one held back was more severe than it; a count nothing carried is reported a
//!   minute after its first alert, or when the engine stops.
//!
//! Limits run on monotonic time, so a wall clock that steps never opens or closes one.

use std::time::{Duration, Instant};

use tw_schema::Timestamp;
use tw_schema::alert::{Severity, Suppressed, Suppression};

/// Alerts one rule may raise in a minute, and in one burst.
const PER_RULE: u32 = 20;

/// Alerts all rules together may raise in a minute, and in one burst.
const OVERALL: u32 = 200;

const MINUTE: Duration = Duration::from_secs(60);

/// What the limits decided for an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Raise it, carrying the count of the rule's alerts held back before it, if any.
    Pass(Option<Suppressed>),
    /// Hold it back; it is counted.
    HeldBack,
}

/// The alerts of one rule held back and not yet reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Held {
    /// The rule, by its position.
    pub(crate) rule: usize,
    /// The severity of the most severe of them.
    pub(crate) severity: Severity,
    /// How many, and when.
    pub(crate) body: Suppression,
}

/// The rate limits of every rule.
#[derive(Debug)]
pub(crate) struct Limits {
    overall: Bucket,
    rules: Vec<RuleLimit>,
}

#[derive(Debug)]
struct RuleLimit {
    bucket: Bucket,
    /// When the rule's last alert passed, and its severity.
    last: Option<(Instant, Severity)>,
    /// Alerts held back since they were last reported, and when the first was.
    held: Option<(Instant, Held)>,
}

impl Limits {
    /// The limits of `rules` rules, every bucket full.
    pub(crate) fn new(rules: usize, now: Instant) -> Self {
        let rule = || RuleLimit {
            bucket: Bucket::full(PER_RULE, now),
            last: None,
            held: None,
        };
        Self {
            overall: Bucket::full(OVERALL, now),
            rules: (0..rules).map(|_| rule()).collect(),
        }
    }

    /// Decides on an alert of `severity` from the rule at position `rule`; `wall` dates it if
    /// it is held back.
    pub(crate) fn admit(
        &mut self,
        rule: usize,
        severity: Severity,
        now: Instant,
        wall: Timestamp,
    ) -> Verdict {
        let Some(limit) = self.rules.get_mut(rule) else {
            // No such rule: nothing to count it against, so it is never held back.
            return Verdict::Pass(None);
        };
        limit.bucket.refill(now);
        self.overall.refill(now);
        // Only a recent alert can hold back the next: after a minute, the rule starts afresh.
        let stands_out = limit
            .last
            .is_none_or(|(at, last)| now >= at + MINUTE || severity > last);
        let overall = severity == Severity::Critical || self.overall.has_token();
        if !stands_out && !(limit.bucket.has_token() && overall) {
            limit.hold(rule, severity, now, wall);
            return Verdict::HeldBack;
        }
        limit.bucket.take();
        self.overall.take();
        limit.last = Some((now, severity));
        // A count more severe than this alert waits for its own report, at its own severity.
        let carried = limit.held.take_if(|(_, held)| held.severity <= severity);
        Verdict::Pass(carried.map(|(_, held)| Suppressed {
            count: held.body.count,
            since: held.body.first,
        }))
    }

    /// Takes the counts that waited a minute without an alert to carry them.
    pub(crate) fn due(&mut self, now: Instant) -> Vec<Held> {
        self.take_held(|since| now >= since + MINUTE)
    }

    /// Takes every count left, when the engine stops.
    pub(crate) fn rest(&mut self) -> Vec<Held> {
        self.take_held(|_| true)
    }

    fn take_held(&mut self, ready: impl Fn(Instant) -> bool) -> Vec<Held> {
        self.rules
            .iter_mut()
            .filter_map(|limit| limit.held.take_if(|(since, _)| ready(*since)))
            .map(|(_, held)| held)
            .collect()
    }
}

impl RuleLimit {
    fn hold(&mut self, rule: usize, severity: Severity, now: Instant, wall: Timestamp) {
        let (_, held) = self.held.get_or_insert((
            now,
            Held {
                rule,
                severity,
                body: Suppression {
                    count: 0,
                    first: wall,
                    last: wall,
                },
            },
        ));
        held.body.count += 1;
        held.body.last = wall;
        held.severity = held.severity.max(severity);
    }
}

/// A token bucket that holds a minute's worth of alerts. Its credit is a duration, and an alert
/// costs its share of a minute, so refilling loses nothing to rounding.
#[derive(Debug)]
struct Bucket {
    cost: Duration,
    credit: Duration,
    at: Instant,
}

impl Bucket {
    fn full(per_minute: u32, now: Instant) -> Self {
        Self {
            cost: MINUTE / per_minute,
            credit: MINUTE,
            at: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let earned = now.saturating_duration_since(self.at);
        self.credit = (self.credit + earned).min(MINUTE);
        self.at = now;
    }

    fn has_token(&self) -> bool {
        self.credit >= self.cost
    }

    /// Takes a token, or what is left of one for an alert that passes without.
    fn take(&mut self) {
        self.credit = self.credit.saturating_sub(self.cost);
    }
}

#[cfg(test)]
mod tests;

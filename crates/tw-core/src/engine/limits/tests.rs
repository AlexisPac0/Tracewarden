use tw_schema::alert::Value;

use super::*;

const SECOND: Duration = Duration::from_secs(1);

/// One field of a key.
type Part = (&'static str, KeyValue);

/// Limits on `rules` rules, with a clock moved by hand: `at` seconds since the start.
struct Bench {
    limits: Limits,
    start: Instant,
    now: Duration,
}

impl Bench {
    fn new(rules: usize) -> Self {
        let start = Instant::now();
        Self {
            limits: Limits::new(rules, start),
            start,
            now: Duration::ZERO,
        }
    }

    fn wall(&self) -> Timestamp {
        wall(self.now)
    }

    fn admit(&mut self, rule: usize, severity: Severity) -> Verdict {
        self.admit_key(rule, severity, &[])
    }

    fn admit_key(&mut self, rule: usize, severity: Severity, key: &[Part]) -> Verdict {
        let wall = self.wall();
        self.limits
            .admit(rule, severity, key, self.start + self.now, wall)
    }

    fn passes(&mut self, rule: usize, severity: Severity) -> bool {
        self.admit(rule, severity) != Verdict::HeldBack
    }

    /// How many of `count` alerts pass.
    fn passing(&mut self, count: usize, rule: usize, severity: Severity) -> usize {
        (0..count).filter(|_| self.passes(rule, severity)).count()
    }

    fn due(&mut self) -> Vec<Held> {
        self.limits.due(self.start + self.now)
    }
}

fn wall(at: Duration) -> Timestamp {
    let nanos = i128::try_from(at.as_nanos()).unwrap();
    Timestamp::from_unix_nanos(1_800_000_000_000_000_000 + nanos).unwrap()
}

fn suppressed(count: u64, since: Duration) -> Verdict {
    Verdict::Pass(Some(Suppressed {
        count,
        since: wall(since),
    }))
}

/// Empties the overall bucket with rules `from..from + 10`, 20 low alerts each.
fn flood(bench: &mut Bench, from: usize) {
    for rule in from..from + 10 {
        assert_eq!(bench.passing(20, rule, Severity::Low), 20);
    }
}

#[test]
fn a_rule_raises_a_burst_of_20_then_one_every_3_seconds() {
    let mut bench = Bench::new(1);
    assert_eq!(bench.passing(100, 0, Severity::Low), 20);
    bench.now += 3 * SECOND - Duration::from_nanos(1);
    assert!(!bench.passes(0, Severity::Low));
    bench.now += Duration::from_nanos(1);
    assert_eq!(bench.passing(10, 0, Severity::Low), 1);
    bench.now += 30 * SECOND;
    assert_eq!(bench.passing(100, 0, Severity::Low), 10);
}

#[test]
fn a_full_bucket_holds_a_minute_whatever_the_wait() {
    let mut bench = Bench::new(1);
    bench.now += 3600 * SECOND;
    assert_eq!(bench.passing(100, 0, Severity::Low), 20);
}

#[test]
fn rules_do_not_share_their_limit() {
    let mut bench = Bench::new(2);
    assert_eq!(bench.passing(50, 0, Severity::Low), 20);
    assert_eq!(bench.passing(50, 1, Severity::Low), 20);
}

#[test]
fn all_rules_together_raise_200_then_one_every_300_ms() {
    let mut bench = Bench::new(11);
    // Rule 10 has raised one alert, and has 19 tokens left of its own.
    assert!(bench.passes(10, Severity::Low));
    for rule in 0..9 {
        assert_eq!(bench.passing(20, rule, Severity::Low), 20);
    }
    assert_eq!(bench.passing(20, 9, Severity::Low), 19);
    assert!(!bench.passes(10, Severity::Low));
    bench.now += Duration::from_millis(299);
    assert!(!bench.passes(10, Severity::Low));
    bench.now += Duration::from_millis(1);
    assert_eq!(bench.passing(5, 10, Severity::Low), 1);
}

#[test]
fn an_alert_held_back_takes_no_token() {
    let mut bench = Bench::new(11);
    // 1000 alerts of one rule take 20 tokens of the 200, not 200.
    assert_eq!(bench.passing(1000, 0, Severity::Low), 20);
    for rule in 1..10 {
        assert_eq!(bench.passing(20, rule, Severity::Low), 20);
    }
    // An alert the overall limit holds back does not take its rule's token either.
    bench.passes(10, Severity::Low);
    assert_eq!(bench.passing(50, 10, Severity::Low), 0);
    bench.now += 59 * SECOND;
    assert_eq!(bench.passing(50, 10, Severity::Low), 20);
}

#[test]
fn a_more_severe_alert_is_never_held_back() {
    let mut bench = Bench::new(11);
    assert_eq!(bench.passing(50, 0, Severity::Low), 20);
    // Past the rule's limit: more severe than the last passes once, the same severity does not.
    assert!(bench.passes(0, Severity::Medium));
    assert!(!bench.passes(0, Severity::Medium));
    assert!(!bench.passes(0, Severity::Low));
    assert!(bench.passes(0, Severity::High));
    // Past the overall limit too.
    let mut bench = Bench::new(11);
    assert!(bench.passes(10, Severity::Low));
    for rule in 0..10 {
        bench.passing(20, rule, Severity::Low);
    }
    assert!(!bench.passes(10, Severity::Low));
    assert!(bench.passes(10, Severity::Medium));
}

#[test]
fn a_flood_on_other_rules_never_holds_back_a_first_alert() {
    let mut bench = Bench::new(11);
    flood(&mut bench, 0);
    assert!(bench.passes(10, Severity::Info));
    assert!(!bench.passes(10, Severity::Info));
}

#[test]
fn a_rule_starts_afresh_a_minute_after_its_last_alert() {
    let mut bench = Bench::new(21);
    assert!(bench.passes(20, Severity::High));
    // The overall bucket is empty just before the minute ends.
    bench.now = 59 * SECOND;
    flood(&mut bench, 0);
    bench.now = 60 * SECOND - Duration::from_nanos(1);
    // Three tokens came back since: another rule takes them.
    assert_eq!(bench.passing(20, 10, Severity::Low), 3);
    assert!(!bench.passes(20, Severity::High));
    bench.now = 60 * SECOND;
    assert!(bench.passes(20, Severity::High));
    // Once: the next one is limited again.
    assert!(!bench.passes(20, Severity::High));
}

#[test]
fn alerts_held_back_do_not_delay_the_fresh_start() {
    // Otherwise an attacker keeps a rule quiet by making it fire all the time.
    let mut bench = Bench::new(31);
    assert!(bench.passes(30, Severity::High));
    for second in 0..60 {
        bench.now = second * SECOND;
        // 30 rules hold more tokens than the overall bucket earns: it stays empty.
        for rule in 0..30 {
            bench.passing(20, rule, Severity::Low);
        }
        assert!(!bench.passes(30, Severity::High), "{second}");
    }
    bench.now = 60 * SECOND;
    assert!(bench.passes(30, Severity::High));
}

#[test]
fn only_critical_alerts_are_exempt_from_the_overall_limit() {
    let mut bench = Bench::new(12);
    assert!(bench.passes(10, Severity::Critical));
    assert!(bench.passes(11, Severity::High));
    for rule in 0..10 {
        bench.passing(20, rule, Severity::Low);
    }
    assert_eq!(bench.passing(50, 11, Severity::High), 0);
    // Critical ones still have their rule's limit.
    assert_eq!(bench.passing(50, 10, Severity::Critical), 19);
}

#[test]
fn the_next_alert_carries_the_count_of_those_held_back() {
    let mut bench = Bench::new(2);
    assert_eq!(bench.admit(0, Severity::Low), Verdict::Pass(None));
    assert_eq!(bench.passing(19, 0, Severity::Low), 19);
    bench.now += SECOND;
    assert_eq!(bench.passing(7, 0, Severity::Low), 0);
    bench.now += SECOND;
    assert_eq!(bench.passing(2, 0, Severity::Low), 0);
    // Another rule's alert does not carry it.
    assert_eq!(bench.admit(1, Severity::Low), Verdict::Pass(None));
    bench.now += SECOND;
    assert_eq!(bench.admit(0, Severity::Low), suppressed(9, SECOND));
    // Reported once.
    bench.now += 3 * SECOND;
    assert_eq!(bench.admit(0, Severity::Low), Verdict::Pass(None));
    bench.now += 3600 * SECOND;
    assert_eq!(bench.due(), []);
}

#[test]
fn a_less_severe_alert_does_not_carry_away_a_more_severe_count() {
    let mut bench = Bench::new(1);
    assert_eq!(bench.passing(20, 0, Severity::High), 20);
    assert!(!bench.passes(0, Severity::Low));
    assert!(!bench.passes(0, Severity::High));
    assert!(!bench.passes(0, Severity::Low));
    bench.now += 3 * SECOND;
    assert_eq!(bench.admit(0, Severity::Low), Verdict::Pass(None));
    bench.now = 60 * SECOND;
    let expected = Held {
        rule: 0,
        severity: Severity::High,
        body: Suppression {
            count: 3,
            first: wall(Duration::ZERO),
            last: wall(Duration::ZERO),
            keys: Vec::new(),
        },
    };
    assert_eq!(bench.due(), [expected]);
}

#[test]
fn a_count_nothing_carried_is_due_a_minute_after_its_first_alert() {
    let mut bench = Bench::new(3);
    bench.passing(20, 1, Severity::Medium);
    bench.now += SECOND;
    assert!(!bench.passes(1, Severity::Low));
    bench.now += SECOND;
    assert!(!bench.passes(1, Severity::Medium));
    bench.now = 61 * SECOND - Duration::from_nanos(1);
    assert_eq!(bench.due(), []);
    bench.now = 61 * SECOND;
    let expected = Held {
        rule: 1,
        severity: Severity::Medium,
        body: Suppression {
            count: 2,
            first: wall(SECOND),
            last: wall(2 * SECOND),
            keys: Vec::new(),
        },
    };
    assert_eq!(bench.due(), [expected]);
    assert_eq!(bench.due(), []);
}

#[test]
fn every_count_left_is_taken_at_the_end() {
    let mut bench = Bench::new(3);
    bench.passing(21, 0, Severity::Low);
    bench.passing(23, 2, Severity::Low);
    let left: Vec<(usize, u64)> = bench
        .limits
        .rest()
        .iter()
        .map(|held| (held.rule, held.body.count))
        .collect();
    assert_eq!(left, [(0, 1), (2, 3)]);
    assert_eq!(bench.limits.rest(), []);
}

#[test]
fn a_count_with_keys_to_name_is_never_carried_away() {
    // Otherwise each decoy that takes a token would hide the names behind a number.
    let mut bench = Bench::new(1);
    let key = |n: u64| [("actor.uid", KeyValue::Integer(n))];
    for n in 0..20 {
        assert_eq!(
            bench.admit_key(0, Severity::High, &key(n)),
            Verdict::Pass(None)
        );
    }
    for n in [100, 101, 100] {
        assert_eq!(
            bench.admit_key(0, Severity::High, &key(n)),
            Verdict::HeldBack
        );
    }
    bench.now = 3 * SECOND;
    assert_eq!(
        bench.admit_key(0, Severity::High, &key(20)),
        Verdict::Pass(None)
    );
    bench.now = 60 * SECOND;
    let due = bench.due();
    assert_eq!((due.len(), due[0].body.count), (1, 3));
    let mut named: Vec<(Value, u64)> = due[0]
        .body
        .keys
        .iter()
        .map(|held| (held.key[0].value.clone(), held.count))
        .collect();
    named.sort_by_key(|(_, count)| *count);
    assert_eq!(named, [(Value::Integer(101), 1), (Value::Integer(100), 2)]);
}

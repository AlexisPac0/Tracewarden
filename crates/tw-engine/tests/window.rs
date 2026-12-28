//! Count rules over event time: the window, keys, late and out-of-bounds events, firing once
//! per burst, bounded state, and a full state reported (ADR 0012).

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use proptest::prelude::*;
use tw_engine::{
    CollectedValue, Firing, KeyValue, MAX_KEYS, Rule, RuleState, Severity, Signal, StateFull,
};
use tw_schema::{
    Action, AuthenticationTarget, Body, Event, EventId, FilePath, Hostname, Keyword, Outcome,
    Process, Remote, Source, Target, Timestamp, UserName,
};

/// 2026-12-05 15:51:02 UTC, in nanoseconds.
const BASE: i128 = 1_796_485_862_000_000_000;
const SECOND: i128 = 1_000_000_000;
const MINUTE: i128 = 60 * SECOND;
const HOUR: i128 = 60 * MINUTE;

fn at(nanos: i128) -> Timestamp {
    Timestamp::from_unix_nanos(BASE + nanos).unwrap()
}

/// A count rule on failed logins: `count` is the body of its `[count]` table.
fn rule(count: &str) -> Rule {
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"TW-IDN-901\"\ntitle = \"t\"\nseverity = \"high\"\n\
         attack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\ncategory = \"authentication\"\n\
         \n[[match]]\nfield = \"target.outcome\"\nequals = \"failure\"\n\n{count}\n"
    );
    Rule::from_toml(Path::new("TW-IDN-901.toml"), text.as_bytes()).unwrap()
}

/// 5 failures from one source in 2 minutes, listing the usernames tried.
fn brute_force() -> RuleState {
    RuleState::new(rule(
        "[count]\nby = [\"target.source_ip\"]\nat_least = 5\nwithin = \"2m\"\n\
         collect = [\"target.user\"]",
    ))
}

fn login(outcome: Outcome, user: &[u8], ip: Option<&str>, time: i128) -> Event {
    Event {
        id: EventId::generate(),
        time: at(time),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new("tw-core.auth").unwrap(),
        action: Action::new("login").unwrap(),
        body: Body::Act {
            actor: Process {
                pid: 812,
                ppid: None,
                uid: 0,
                exe: FilePath::new("/usr/sbin/sshd").unwrap(),
            },
            target: Target::Authentication(AuthenticationTarget {
                service: Keyword::new("sshd").unwrap(),
                outcome,
                user: UserName::new(user).unwrap(),
                method: None,
                source: ip.map(|ip| Remote::new(ip.parse().unwrap(), Some(51234))),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn failure(ip: Option<&str>, time: i128) -> Event {
    login(Outcome::Failure, b"root", ip, time)
}

/// Feeds `event` with `now` equal to its own time; returns its firings.
fn feed(state: &mut RuleState, event: &Event) -> Vec<Firing> {
    firings(state.observe(event, event.time))
}

fn firings(signals: Vec<Signal>) -> Vec<Firing> {
    signals
        .into_iter()
        .filter_map(|signal| match signal {
            Signal::Fired(firing) => Some(firing),
            Signal::StateFull(_) | Signal::Again(_) => None,
        })
        .collect()
}

fn reports(signals: &[Signal]) -> Vec<&StateFull> {
    signals
        .iter()
        .filter_map(|signal| match signal {
            Signal::StateFull(report) => Some(report),
            Signal::Fired(_) | Signal::Again(_) => None,
        })
        .collect()
}

/// Feeds failures from `ip` at `times` (seconds), returning how many firings each produced.
fn fires(state: &mut RuleState, ip: Option<&str>, times: &[i128]) -> Vec<usize> {
    times
        .iter()
        .map(|&time| feed(state, &failure(ip, time * SECOND)).len())
        .collect()
}

const IP: Option<&str> = Some("203.0.113.7");

#[test]
fn a_rule_without_count_fires_on_every_match() {
    let mut state = RuleState::new(rule(""));
    let event = failure(IP, 0);
    let fired = feed(&mut state, &event);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].count, 1);
    assert_eq!(fired[0].events, [event.id]);
    assert_eq!(fired[0].trigger, event.id);
    assert!(fired[0].key.is_empty());
    let success = login(Outcome::Success, b"root", IP, 0);
    assert!(feed(&mut state, &success).is_empty());
    assert_eq!(feed(&mut state, &failure(IP, SECOND)).len(), 1);
}

#[test]
fn fires_when_at_least_events_of_one_key_fall_within_the_window() {
    let mut state = brute_force();
    assert_eq!(fires(&mut state, IP, &[0, 10, 20, 30]), [0, 0, 0, 0]);
    let fifth = failure(IP, 40 * SECOND);
    let fired = feed(&mut state, &fifth);
    assert_eq!(fired.len(), 1);
    let firing = &fired[0];
    assert_eq!(firing.rule.as_str(), "TW-IDN-901");
    assert_eq!(firing.severity, Severity::High);
    assert_eq!(firing.count, 5);
    assert!(!firing.repeat);
    assert_eq!(firing.first, at(0));
    assert_eq!(firing.last, at(40 * SECOND));
    assert_eq!(firing.events.len(), 5);
    assert_eq!(firing.events.last(), Some(&fifth.id));
    assert_eq!(firing.trigger, fifth.id);
    assert_eq!(
        firing.key,
        [(
            "target.source_ip",
            KeyValue::Ip("203.0.113.7".parse().unwrap())
        )]
    );
}

#[test]
fn the_window_includes_both_ends() {
    let mut state = brute_force();
    assert_eq!(fires(&mut state, IP, &[0, 1, 2, 3, 120]), [0, 0, 0, 0, 1]);
    let mut state = brute_force();
    for time in [0, 1, 2, 3] {
        feed(&mut state, &failure(IP, time * SECOND));
    }
    assert!(feed(&mut state, &failure(IP, 2 * MINUTE + 1)).is_empty());
}

#[test]
fn the_window_slides_past_old_events() {
    // The first five span more than 2 minutes; the sixth makes the latest five fit.
    let mut state = brute_force();
    assert_eq!(
        fires(&mut state, IP, &[0, 100, 110, 115, 125, 126]),
        [0, 0, 0, 0, 0, 1]
    );
}

#[test]
fn keys_are_counted_apart() {
    let mut state = brute_force();
    for time in 0..4 {
        assert!(feed(&mut state, &failure(Some("203.0.113.7"), time * SECOND)).is_empty());
        assert!(feed(&mut state, &failure(Some("203.0.113.8"), time * SECOND)).is_empty());
    }
    assert_eq!(fires(&mut state, Some("203.0.113.8"), &[5]), [1]);
}

#[test]
fn ipv6_sources_are_grouped_by_64() {
    let mut state = brute_force();
    let same_64 = ["2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::9"];
    for (time, ip) in [same_64[0], same_64[1], same_64[2], same_64[0]]
        .iter()
        .enumerate()
    {
        assert!(feed(&mut state, &failure(Some(ip), time as i128 * SECOND)).is_empty());
    }
    assert!(feed(&mut state, &failure(Some("2001:db8:1:3::1"), 4 * SECOND)).is_empty());
    let fired = feed(&mut state, &failure(Some("2001:db8:1:2::77"), 5 * SECOND));
    assert_eq!(fired.len(), 1);
    let network: Ipv6Addr = "2001:db8:1:2::".parse().unwrap();
    assert_eq!(
        fired[0].key,
        [("target.source_ip", KeyValue::Ipv6Network(network))]
    );
}

#[test]
fn a_missing_by_field_is_a_key_of_its_own() {
    let mut state = brute_force();
    assert_eq!(fires(&mut state, None, &[0, 1, 2, 3]), [0, 0, 0, 0]);
    let fired = feed(&mut state, &failure(None, 4 * SECOND));
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].key, [("target.source_ip", KeyValue::Absent)]);
}

#[test]
fn a_key_fires_once_per_burst_then_once_an_hour() {
    let mut state = brute_force();
    let mut fired = Vec::new();
    // Five failures in 4 seconds, then one every 30 seconds for 3 hours: the burst never stops.
    let mut times: Vec<i128> = (0..5).map(|s| s * SECOND).collect();
    times.extend((1..=360).map(|n| 4 * SECOND + n * 30 * SECOND));
    for &time in &times {
        for firing in feed(&mut state, &failure(IP, time)) {
            fired.push((time, firing));
        }
    }
    let when: Vec<i128> = fired.iter().map(|(time, _)| *time).collect();
    assert_eq!(
        when,
        [
            4 * SECOND,
            4 * SECOND + HOUR,
            4 * SECOND + 2 * HOUR,
            4 * SECOND + 3 * HOUR
        ]
    );
    assert!(!fired[0].1.repeat);
    assert_eq!(fired[0].1.count, 5);
    for (_, repeat) in &fired[1..] {
        assert!(repeat.repeat);
        assert_eq!(repeat.count, 120, "events since the last firing");
    }
    assert_eq!(fired[1].1.first, at(4 * SECOND + 30 * SECOND));
    assert_eq!(fired[1].1.last, at(4 * SECOND + HOUR));
}

#[test]
fn a_quiet_key_starts_again_from_zero() {
    let mut state = brute_force();
    assert_eq!(fires(&mut state, IP, &[0, 1, 2, 3, 4]), [0, 0, 0, 0, 1]);
    // Quiet for just over 2 minutes: the burst is over, and four more do not fire.
    assert_eq!(fires(&mut state, IP, &[125, 126, 127, 128]), [0, 0, 0, 0]);
    let fired = feed(&mut state, &failure(IP, 129 * SECOND));
    assert_eq!(fired.len(), 1);
    assert!(!fired[0].repeat);
    // The usernames of the old burst are forgotten with it.
    let mut state = brute_force();
    for (n, user) in ["a", "b", "c", "d", "e"].iter().enumerate() {
        feed(
            &mut state,
            &login(Outcome::Failure, user.as_bytes(), IP, n as i128 * SECOND),
        );
    }
    let mut fired = Vec::new();
    for (n, user) in ["v", "w", "x", "y", "z"].iter().enumerate() {
        let time = 200 * SECOND + n as i128 * SECOND;
        fired.extend(feed(
            &mut state,
            &login(Outcome::Failure, user.as_bytes(), IP, time),
        ));
    }
    let users: Vec<KeyValue> = fired[0].collected[0]
        .values
        .iter()
        .map(|kept| kept.value.clone())
        .collect();
    let expected: Vec<KeyValue> = ["v", "w", "x", "y", "z"]
        .iter()
        .map(|user| KeyValue::Bytes(user.as_bytes().to_vec()))
        .collect();
    assert_eq!(users, expected);
    // A gap of exactly 2 minutes is not quiet enough: the burst goes on, nothing fires anew.
    let mut state = brute_force();
    assert_eq!(fires(&mut state, IP, &[0, 1, 2, 3, 4]), [0, 0, 0, 0, 1]);
    assert_eq!(fires(&mut state, IP, &[124, 125, 126, 127, 128]), [0; 5]);
    // Old failures are forgotten too: 3 before the gap and 2 after never fire.
    let mut state = brute_force();
    assert_eq!(fires(&mut state, IP, &[0, 1, 2, 200, 201]), [0; 5]);
}

#[test]
fn late_events_count_if_they_fall_in_the_window() {
    let mut state = brute_force();
    assert_eq!(fires(&mut state, IP, &[100, 40, 70, 10]), [0, 0, 0, 0]);
    assert_eq!(state.counters().late, 0);
    assert_eq!(fires(&mut state, IP, &[90]), [1]);

    let mut state = brute_force();
    assert_eq!(fires(&mut state, IP, &[200, 201, 202, 203]), [0, 0, 0, 0]);
    // 79 is more than 2 minutes before the newest (203): too late for this key.
    assert_eq!(fires(&mut state, IP, &[79]), [0]);
    assert_eq!(state.counters().late, 1);
    assert_eq!(
        fires(&mut state, IP, &[83]),
        [1],
        "83 is exactly 2 minutes before 203"
    );
}

#[test]
fn events_too_far_ahead_or_too_old_are_left_out_and_counted() {
    let now = at(0);
    for (edge, past_edge) in [(5 * MINUTE, 5 * MINUTE + 1), (-HOUR, -HOUR - 1)] {
        let mut state = brute_force();
        // At the bound itself an event counts; one nanosecond past it, it is left out.
        for _ in 0..4 {
            assert!(firings(state.observe(&failure(IP, edge), now)).is_empty());
        }
        assert!(firings(state.observe(&failure(IP, past_edge), now)).is_empty());
        assert_eq!(firings(state.observe(&failure(IP, edge), now)).len(), 1);
        let counters = state.counters();
        let expected = if edge > 0 { (1, 0) } else { (0, 1) };
        assert_eq!((counters.ahead, counters.too_old), expected);
    }
}

#[test]
fn collect_keeps_32_distinct_values_cut_at_128_bytes() {
    let mut state = RuleState::new(rule(
        "[count]\nby = [\"target.source_ip\"]\nat_least = 50\nwithin = \"2m\"\n\
         collect = [\"target.user\"]",
    ));
    let mut fired = Vec::new();
    let long = |c: u8| {
        let mut name = vec![b'a'; 128];
        name.extend([c; 72]);
        name
    };
    let mut users: Vec<Vec<u8>> = (0..38).map(|n| format!("user{n}").into_bytes()).collect();
    users.extend([long(b'x'), long(b'y')]);
    // Each name twice: duplicates are not new values.
    for (n, user) in users.iter().chain(users.iter().take(10)).enumerate() {
        let event = login(Outcome::Failure, user, IP, n as i128 * SECOND);
        fired.extend(feed(&mut state, &event));
    }
    assert_eq!(fired.len(), 1, "50 failures");
    assert_eq!(fired[0].events.len(), 32, "the latest 32 of 50");
    assert_eq!(fired[0].events.last(), Some(&fired[0].trigger));
    let collected = &fired[0].collected;
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].field, "target.user");
    assert_eq!(collected[0].values.len(), 32);
    assert_eq!(collected[0].others, 8, "40 distinct names");
    assert_eq!(
        collected[0].values[0].value,
        KeyValue::Bytes(b"user0".to_vec())
    );
    assert!(!collected[0].values[0].cut);

    // A name of exactly 128 bytes is kept whole.
    let mut state = RuleState::new(rule(
        "[count]\nby = [\"target.source_ip\"]\nat_least = 2\nwithin = \"2m\"\n\
         collect = [\"target.user\"]",
    ));
    feed(&mut state, &login(Outcome::Failure, &[b'a'; 128], IP, 0));
    let fired = feed(
        &mut state,
        &login(Outcome::Failure, &[b'a'; 129], IP, SECOND),
    );
    let values = &fired[0].collected[0].values;
    assert_eq!(
        values[0],
        CollectedValue {
            value: KeyValue::Bytes(vec![b'a'; 128]),
            cut: false
        }
    );
    assert!(values[1].cut);

    // Two long names that differ only after byte 128 are two values, each cut.
    let mut state = RuleState::new(rule(
        "[count]\nby = [\"target.source_ip\"]\nat_least = 2\nwithin = \"2m\"\n\
         collect = [\"target.user\"]",
    ));
    feed(&mut state, &login(Outcome::Failure, &long(b'x'), IP, 0));
    let fired = feed(
        &mut state,
        &login(Outcome::Failure, &long(b'y'), IP, SECOND),
    );
    let values = &fired[0].collected[0].values;
    assert_eq!(values.len(), 2);
    for value in values {
        assert!(value.cut);
        assert_eq!(value.value, KeyValue::Bytes(vec![b'a'; 128]));
    }
}

/// A count rule tracking at most `cap` keys.
fn capped(cap: usize) -> RuleState {
    RuleState::with_max_keys(
        rule("[count]\nby = [\"target.source_ip\"]\nat_least = 5\nwithin = \"2m\""),
        cap,
    )
}

fn ip(n: u32) -> String {
    Ipv4Addr::from(u32::from_be_bytes([10, 0, 0, 0]) + n).to_string()
}

#[test]
fn the_rule_tracks_4096_keys_and_drops_the_oldest() {
    assert_eq!(MAX_KEYS, 4096);
    let mut state = brute_force();
    let mut signals = Vec::new();
    for n in 0..4096 {
        signals.extend(state.observe(&failure(Some(&ip(n)), i128::from(n)), at(0)));
    }
    assert_eq!(state.keys(), 4096);
    assert!(reports(&signals).is_empty());
    // Key 0 is touched again, so key 1, whose newest event is now the oldest, is dropped.
    state.observe(&failure(Some(&ip(0)), 5000), at(0));
    let signals = state.observe(&failure(Some(&ip(9999)), 5001), at(0));
    assert_eq!(state.keys(), 4096);
    assert_eq!(state.counters().evicted, 1);
    assert_eq!(reports(&signals).len(), 1);
    assert_eq!(reports(&signals)[0].dropped, 1);
    assert_eq!(reports(&signals)[0].rule.as_str(), "TW-IDN-901");
    // Key 0 kept its 2 failures: 3 more fire. Key 1 lost its one: 4 more do not.
    let key_0: Vec<usize> = (0..3)
        .map(|n| firings(state.observe(&failure(Some(&ip(0)), 6000 + n), at(0))).len())
        .collect();
    assert_eq!(key_0, [0, 0, 1]);
    for n in 0..4 {
        let event = failure(Some(&ip(1)), 7000 + n);
        assert!(firings(state.observe(&event, at(0))).is_empty());
    }
}

#[test]
fn a_full_state_is_reported_at_most_once_an_hour() {
    let mut state = capped(2);
    let mut reported = Vec::new();
    for n in 0..10 {
        let now = at(i128::from(n) * 10 * MINUTE);
        let event = failure(Some(&ip(n)), i128::from(n) * 10 * MINUTE);
        for report in reports(&state.observe(&event, now)) {
            reported.push((n, report.dropped, report.at));
        }
    }
    // Keys 2 to 9 each drop one: reported at once, then after an hour with the count since.
    assert_eq!(state.counters().evicted, 8);
    assert_eq!(reported, [(2, 1, at(20 * MINUTE)), (8, 6, at(80 * MINUTE))]);
}

#[test]
fn flooding_keys_cannot_hide_a_slow_brute_force() {
    // One guess from the attacker's address, then failures from many /64s of a /48, again and
    // again: the attacker's key is dropped before it reaches 5, but the rule says so.
    let mut state = capped(16);
    let mut reported = 0;
    let mut fired = 0;
    for round in 0..5_i128 {
        let time = round * SECOND;
        for signal in state.observe(&failure(Some("2001:db8:ffff:1::1"), time), at(time)) {
            match signal {
                Signal::Fired(_) => fired += 1,
                Signal::StateFull(_) => reported += 1,
                Signal::Again(_) => {}
            }
        }
        for n in 0..16 {
            let decoy = format!("2001:db8:ffff:{:x}::1", 0x100 + round * 16 + n);
            reported += reports(&state.observe(&failure(Some(&decoy), time), at(time))).len();
        }
    }
    assert_eq!(fired, 0);
    assert!(reported >= 1);
}

#[test]
fn events_of_other_kinds_are_ignored() {
    let mut state = brute_force();
    for time in 0..10 {
        let success = login(Outcome::Success, b"root", IP, time * SECOND);
        assert!(state.observe(&success, success.time).is_empty());
    }
    assert_eq!(state.keys(), 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whatever arrives, the state never holds more keys than its cap, and a rule that drops a
    /// key always reports it at least once.
    #[test]
    fn the_cap_holds_and_eviction_is_always_reported(
        events in proptest::collection::vec((0_u32..40, -600_i128..600), 0..300),
    ) {
        let mut state = capped(8);
        let mut reported = false;
        for (key, seconds) in events {
            let event = failure(Some(&ip(key)), seconds * SECOND);
            let signals = state.observe(&event, at(0));
            reported |= !reports(&signals).is_empty();
            prop_assert!(state.keys() <= 8);
        }
        prop_assert_eq!(state.counters().evicted > 0, reported);
    }

    /// Events that all fit in one window fire once, whatever their arrival order.
    #[test]
    fn arrival_order_within_a_window_does_not_matter(
        times in proptest::collection::vec(0_i128..=120, 1..12),
        seed in any::<u64>(),
    ) {
        let mut shuffled = times.clone();
        // A deterministic shuffle from the seed.
        let mut x = seed;
        for i in (1..shuffled.len()).rev() {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            shuffled.swap(i, (x >> 33) as usize % (i + 1));
        }
        let count = |order: &[i128]| {
            let mut state = brute_force();
            order.iter().map(|&s| feed(&mut state, &failure(IP, s * SECOND)).len()).sum::<usize>()
        };
        let expected = usize::from(times.len() >= 5);
        prop_assert_eq!(count(&times), expected);
        prop_assert_eq!(count(&shuffled), expected);
    }
}

#[test]
fn a_clock_that_stepped_back_does_not_blind_a_known_key() {
    // The clock was an hour ahead: two failures were dated T+1h. It steps back to T, and five
    // failures at T within 2 minutes must fire, not be ignored as late.
    let mut state = brute_force();
    for n in 0..2 {
        let event = failure(IP, HOUR + n * SECOND);
        assert!(firings(state.observe(&event, at(HOUR))).is_empty());
    }
    let fired: Vec<usize> = (0..5)
        .map(|n| firings(state.observe(&failure(IP, n * 30 * SECOND), at(0))).len())
        .collect();
    assert_eq!(fired, [0, 0, 0, 0, 1]);
    let counters = state.counters();
    assert_eq!((counters.clock_reset, counters.late), (1, 0));
}

#[test]
fn a_reset_key_forgets_its_burst_and_collected_values() {
    let mut state = brute_force();
    for (n, user) in ["a", "b", "c", "d", "e"].iter().enumerate() {
        let event = login(
            Outcome::Failure,
            user.as_bytes(),
            IP,
            HOUR + n as i128 * SECOND,
        );
        state.observe(&event, at(HOUR));
    }
    // Without the reset the key would still be in its burst and fire only an hour later.
    let mut fired = Vec::new();
    for (n, user) in ["v", "w", "x", "y", "z"].iter().enumerate() {
        let event = login(Outcome::Failure, user.as_bytes(), IP, n as i128 * SECOND);
        fired.extend(firings(state.observe(&event, at(0))));
    }
    assert_eq!(fired.len(), 1);
    assert!(!fired[0].repeat);
    let users: Vec<KeyValue> = fired[0].collected[0]
        .values
        .iter()
        .map(|kept| kept.value.clone())
        .collect();
    let expected: Vec<KeyValue> = ["v", "w", "x", "y", "z"]
        .iter()
        .map(|user| KeyValue::Bytes(user.as_bytes().to_vec()))
        .collect();
    assert_eq!(users, expected);
}

#[test]
fn a_key_is_reset_only_past_the_ahead_bound() {
    // Newest exactly 5 minutes ahead of the clock is still trusted: the event is late.
    let mut state = brute_force();
    state.observe(&failure(IP, 5 * MINUTE), at(5 * MINUTE));
    state.observe(&failure(IP, 0), at(0));
    let counters = state.counters();
    assert_eq!((counters.clock_reset, counters.late), (0, 1));
    // One nanosecond more and the key is reset.
    let mut state = brute_force();
    state.observe(&failure(IP, 5 * MINUTE + 1), at(5 * MINUTE + 1));
    state.observe(&failure(IP, 0), at(0));
    let counters = state.counters();
    assert_eq!((counters.clock_reset, counters.late), (1, 0));
}

#[test]
fn keys_dated_ahead_of_the_clock_are_dropped_first() {
    let mut state = capped(2);
    state.observe(&failure(Some(&ip(1)), HOUR), at(HOUR));
    // The clock steps back. Key 2 is now the oldest by time, but key 1 is dated ahead.
    state.observe(&failure(Some(&ip(2)), 0), at(0));
    state.observe(&failure(Some(&ip(3)), SECOND), at(0));
    assert_eq!(state.counters().evicted, 1);
    // Key 2 kept its failure: four more fire.
    let fired: Vec<usize> = (2..6)
        .map(|n| firings(state.observe(&failure(Some(&ip(2)), n * SECOND), at(0))).len())
        .collect();
    assert_eq!(fired, [0, 0, 0, 1]);
}

#[test]
fn a_key_exactly_at_the_ahead_bound_is_dropped_by_age_as_usual() {
    let mut state = capped(2);
    state.observe(&failure(Some(&ip(1)), 5 * MINUTE), at(0));
    state.observe(&failure(Some(&ip(2)), 0), at(0));
    // Key 2 is the oldest and goes; key 1, still trusted, keeps its failure.
    state.observe(&failure(Some(&ip(3)), SECOND), at(0));
    let fired: Vec<usize> = (1..5)
        .map(|n| {
            firings(state.observe(&failure(Some(&ip(1)), 5 * MINUTE - n * SECOND), at(0))).len()
        })
        .collect();
    assert_eq!(fired, [0, 0, 0, 1]);
}

#[test]
fn a_firing_taken_back_fires_again_at_the_next_event() {
    let mut state = brute_force();
    assert_eq!(fires(&mut state, IP, &[0, 1, 2, 3, 4]), [0, 0, 0, 0, 1]);
    state.take_back();
    let fired = feed(&mut state, &failure(IP, 5 * SECOND));
    assert_eq!(fired.len(), 1);
    // As the first time: the alert of the burst was never raised.
    assert_eq!((fired[0].count, fired[0].repeat), (5, false));
    // Not taken back: the key waits an hour, as usual.
    assert_eq!(fires(&mut state, IP, &[6, 7]), [0, 0]);
}

#[test]
fn a_repeat_taken_back_keeps_counting_since_the_last_firing() {
    let mut state = brute_force();
    fires(&mut state, IP, &[0, 1, 2, 3, 4]);
    let minutes: Vec<i128> = (1..60).map(|n| 4 + n * 60).collect();
    assert_eq!(fires(&mut state, IP, &minutes).iter().sum::<usize>(), 0);
    let fired = feed(&mut state, &failure(IP, 4 * SECOND + HOUR));
    assert_eq!((fired[0].count, fired[0].repeat), (60, true));
    state.take_back();
    let fired = feed(&mut state, &failure(IP, 5 * SECOND + HOUR));
    assert_eq!((fired[0].count, fired[0].repeat), (61, true));
    assert_eq!(fired[0].first, at(64 * SECOND));
}

#[test]
fn only_the_firing_of_the_last_event_can_be_taken_back() {
    let mut state = brute_force();
    fires(&mut state, IP, &[0, 1, 2, 3, 4]);
    // Another event came since, even one the rule does not match: nothing to take back.
    let other = login(Outcome::Success, b"root", IP, 5 * SECOND);
    assert!(feed(&mut state, &other).is_empty());
    state.take_back();
    assert_eq!(fires(&mut state, IP, &[6]), [0]);
    // Nor twice, nor when nothing fired.
    let mut state = brute_force();
    state.take_back();
    fires(&mut state, IP, &[0, 1, 2, 3, 4]);
    state.take_back();
    state.take_back();
    assert_eq!(fires(&mut state, IP, &[5]), [1]);
}

/// 3 different names tried from one address in a minute.
fn many_names() -> RuleState {
    RuleState::new(rule(
        "[count]\nby = [\"target.source_ip\"]\nat_least = 3\nwithin = \"1m\"\ndistinct = \"target.user\"",
    ))
}

/// The times, in seconds, at which `many_names` fires for these names.
fn fires_for(names: &[(&str, i128)]) -> Vec<i128> {
    let mut state = many_names();
    let mut fired = Vec::new();
    for (name, second) in names {
        let event = login(
            Outcome::Failure,
            name.as_bytes(),
            Some("192.0.2.1"),
            second * SECOND,
        );
        if !feed(&mut state, &event).is_empty() {
            fired.push(*second);
        }
    }
    fired
}

#[test]
fn distinct_counts_the_values_and_not_the_events() {
    assert_eq!(
        fires_for(&[("a", 0), ("a", 1), ("a", 2), ("a", 3), ("b", 4)]),
        []
    );
    assert_eq!(
        fires_for(&[("a", 0), ("a", 1), ("b", 2), ("b", 3), ("c", 4)]),
        [4]
    );
    // The first is too old by then, unless it came again since.
    assert_eq!(fires_for(&[("a", 0), ("b", 50), ("c", 61)]), []);
    assert_eq!(
        fires_for(&[("a", 0), ("b", 50), ("a", 55), ("c", 61)]),
        [61]
    );
    // What came late does not make a value older than it is.
    assert_eq!(
        fires_for(&[("a", 20), ("a", 0), ("b", 50), ("c", 75)]),
        [75]
    );
    // Both ends count, and a value that slid out makes room for another.
    assert_eq!(fires_for(&[("a", 0), ("b", 30), ("c", 60)]), [60]);
    assert_eq!(
        fires_for(&[("a", 0), ("b", 50), ("c", 70), ("d", 100)]),
        [100]
    );
}

#[test]
fn a_firing_on_distinct_values_lists_one_event_for_each() {
    let mut state = many_names();
    let events: Vec<Event> = [("a", 0), ("a", 1), ("b", 2), ("c", 3)]
        .into_iter()
        .map(|(name, s)| {
            login(
                Outcome::Failure,
                name.as_bytes(),
                Some("192.0.2.1"),
                s * SECOND,
            )
        })
        .collect();
    let fired: Vec<Firing> = events.iter().flat_map(|e| feed(&mut state, e)).collect();
    assert_eq!(fired.len(), 1);
    assert_eq!((fired[0].count, fired[0].first), (3, at(SECOND)));
    let latest: Vec<EventId> = events[1..].iter().map(|event| event.id).collect();
    assert_eq!(fired[0].events, latest);
}

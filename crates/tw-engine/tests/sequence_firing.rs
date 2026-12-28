//! Two-step sequences over event time: a run of failures, then a success from the same source
//! within the window; `raise`, firing again, and failures a success never erases (ADR 0012).

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::Path;

use proptest::prelude::*;
use tw_engine::{Firing, KeyValue, Rule, RuleState, Severity, Signal};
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

/// A rule of `severity` on sshd logins with `tail` after its `[[match]]` block.
fn rule(severity: &str, tail: &str) -> Rule {
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"TW-IDN-902\"\ntitle = \"t\"\nseverity = \"{severity}\"\n\
         attack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\ncategory = \"authentication\"\n\
         \n[[match]]\nfield = \"target.service\"\nequals = \"sshd\"\n{tail}"
    );
    Rule::from_toml(Path::new("TW-IDN-902.toml"), text.as_bytes()).unwrap()
}

/// TW-IDN-002 as ADR 0012 sketches it: 3 failures then a success from one source in 10
/// minutes, `critical` when the success is for a user that also failed.
fn success_after_failures() -> RuleState {
    RuleState::new(rule(
        "high",
        "[sequence]\nby = [\"target.source_ip\"]\nwithin = \"10m\"\ncollect = [\"target.user\"]\n\
         [[sequence.step]]\nat_least = 3\n\
         match = [{ field = \"target.outcome\", equals = \"failure\" }]\n\
         [[sequence.step]]\nmatch = [{ field = \"target.outcome\", equals = \"success\" }]\n\
         [[sequence.raise]]\nsame = [\"target.user\"]\nseverity = \"critical\"\n",
    ))
}

fn login(outcome: Outcome, user: &[u8], ip: &str, time: i128) -> Event {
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
                source: Some(Remote::new(ip.parse().unwrap(), Some(51234))),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

const IP: &str = "203.0.113.7";

fn failure(user: &str, time: i128) -> Event {
    login(Outcome::Failure, user.as_bytes(), IP, time)
}

fn success(user: &str, time: i128) -> Event {
    login(Outcome::Success, user.as_bytes(), IP, time)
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

/// Feeds failures for `users`, one a second from `start`; none of them may fire.
fn fail(state: &mut RuleState, users: &[&str], start: i128) {
    for (n, user) in users.iter().enumerate() {
        let event = failure(user, start + n as i128 * SECOND);
        assert!(feed(state, &event).is_empty(), "a failure fired");
    }
}

/// The severity of each firing caused by a success for `user` at `time`.
fn succeed(state: &mut RuleState, user: &str, time: i128) -> Vec<(Severity, bool)> {
    feed(state, &success(user, time))
        .iter()
        .map(|firing| (firing.severity, firing.repeat))
        .collect()
}

fn users(firing: &Firing) -> Vec<KeyValue> {
    firing.collected[0]
        .values
        .iter()
        .map(|kept| kept.value.clone())
        .collect()
}

fn bytes(text: &str) -> KeyValue {
    KeyValue::Bytes(text.as_bytes().to_vec())
}

#[test]
fn a_success_after_enough_failures_fires_with_the_run() {
    let mut state = success_after_failures();
    let failures: Vec<Event> = ["alice", "bob", "carol"]
        .iter()
        .enumerate()
        .map(|(n, user)| failure(user, n as i128 * 10 * SECOND))
        .collect();
    for event in &failures {
        assert!(feed(&mut state, event).is_empty());
    }
    let last = success("dave", 30 * SECOND);
    let fired = feed(&mut state, &last);
    assert_eq!(fired.len(), 1);
    let firing = &fired[0];
    assert_eq!(firing.rule.as_str(), "TW-IDN-902");
    assert_eq!(firing.severity, Severity::High, "dave never failed");
    assert_eq!(
        firing.key,
        [("target.source_ip", KeyValue::Ip(IP.parse().unwrap()))]
    );
    assert_eq!((firing.first, firing.last), (at(0), at(30 * SECOND)));
    assert_eq!((firing.count, firing.repeat), (3, false));
    let mut expected: Vec<EventId> = failures.iter().map(|event| event.id).collect();
    expected.push(last.id);
    assert_eq!(firing.events, expected);
    assert_eq!(firing.trigger, last.id);
    assert_eq!(
        users(firing),
        [bytes("alice"), bytes("bob"), bytes("carol")]
    );
}

#[test]
fn a_success_for_a_user_that_failed_raises_the_severity() {
    let mut state = success_after_failures();
    fail(&mut state, &["alice", "bob", "carol"], 0);
    assert_eq!(
        succeed(&mut state, "bob", 10 * SECOND),
        [(Severity::Critical, false)]
    );
}

#[test]
fn the_run_and_the_success_must_fit_in_the_window() {
    // Two failures are not enough.
    let mut state = success_after_failures();
    fail(&mut state, &["a", "b"], 0);
    assert!(succeed(&mut state, "a", 10 * SECOND).is_empty());
    // Exactly 10 minutes from the first failure to the success: both ends are included.
    let mut state = success_after_failures();
    for time in [0, 5 * MINUTE, 9 * MINUTE] {
        assert!(feed(&mut state, &failure("a", time)).is_empty());
    }
    assert_eq!(succeed(&mut state, "x", 10 * MINUTE).len(), 1);
    // One nanosecond more and it does not fire.
    let mut state = success_after_failures();
    for time in [0, 5 * MINUTE, 9 * MINUTE] {
        assert!(feed(&mut state, &failure("a", time)).is_empty());
    }
    assert!(succeed(&mut state, "x", 10 * MINUTE + 1).is_empty());
}

#[test]
fn only_the_latest_failures_make_the_run() {
    // Four failures; the latest three are within 10 minutes of the success, the first is not.
    let mut state = success_after_failures();
    for time in [0, 8 * MINUTE, 9 * MINUTE, 10 * MINUTE] {
        assert!(feed(&mut state, &failure("a", time)).is_empty());
    }
    let fired = feed(&mut state, &success("x", 11 * MINUTE));
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].first, at(8 * MINUTE));
    assert_eq!(
        fired[0].events.len(),
        4,
        "the latest 3 failures and the success"
    );
}

#[test]
fn a_success_needs_failures_from_its_own_source_before_it() {
    let mut state = success_after_failures();
    // Successes alone are not tracked: they never create a key.
    for n in 0..100 {
        let ip = format!("198.51.100.{n}");
        let event = login(Outcome::Success, b"a", &ip, n * SECOND);
        assert!(feed(&mut state, &event).is_empty());
    }
    assert_eq!(state.keys(), 0);
    // Failures from one source, a success from another.
    fail(&mut state, &["a", "b", "c"], 0);
    let other = login(Outcome::Success, b"a", "198.51.100.1", 10 * SECOND);
    assert!(feed(&mut state, &other).is_empty());
    // A success before the failures does not fire once they come.
    let mut state = success_after_failures();
    assert!(succeed(&mut state, "a", 0).is_empty());
    fail(&mut state, &["a", "b", "c"], SECOND);
}

#[test]
fn a_success_never_erases_earlier_failures() {
    // The attacker logs in with an account they own between guesses: the failures before it
    // still count.
    let mut state = success_after_failures();
    fail(&mut state, &["alice", "bob"], 0);
    assert!(succeed(&mut state, "mallory", 5 * SECOND).is_empty());
    fail(&mut state, &["carol"], 10 * SECOND);
    let fired = feed(&mut state, &success("bob", 15 * SECOND));
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].severity, Severity::Critical);
    assert_eq!(fired[0].count, 3);
    assert_eq!(
        users(&fired[0]),
        [bytes("alice"), bytes("bob"), bytes("carol")]
    );
    // Nor does a success that fired: they still raise the next one.
    let mut state = success_after_failures();
    fail(&mut state, &["alice", "bob", "carol"], 0);
    assert_eq!(succeed(&mut state, "dave", 5 * SECOND).len(), 1);
    assert_eq!(
        succeed(&mut state, "alice", 6 * SECOND),
        [(Severity::Critical, true)]
    );
}

#[test]
fn a_run_fires_again_at_most_once_an_hour_unless_more_severe() {
    let mut state = success_after_failures();
    fail(&mut state, &["alice", "bob", "carol"], 0);
    // Own account first: `high`. The cracked one next is more severe, never held back.
    assert_eq!(
        succeed(&mut state, "mallory", 10 * SECOND),
        [(Severity::High, false)]
    );
    assert_eq!(
        succeed(&mut state, "bob", 20 * SECOND),
        [(Severity::Critical, true)]
    );
    // As severe as before, within the hour: held back.
    assert!(succeed(&mut state, "alice", 30 * SECOND).is_empty());
    assert!(succeed(&mut state, "mallory", 40 * SECOND).is_empty());
    // The run goes on with a failure every 4 minutes, so the window still holds at each
    // success below; an hour after the last firing, the next one fires again, with the
    // failures since then.
    for n in 1..=15 {
        fail(&mut state, &["eve"], n * 4 * MINUTE);
    }
    assert!(succeed(&mut state, "eve", 20 * SECOND + HOUR - 1).is_empty());
    let fired = feed(&mut state, &success("eve", 20 * SECOND + HOUR));
    assert_eq!(fired.len(), 1);
    assert!(fired[0].repeat);
    assert_eq!(fired[0].count, 15);
    assert_eq!(fired[0].first, at(4 * MINUTE));
}

#[test]
fn a_quiet_key_starts_a_new_run() {
    let mut state = success_after_failures();
    fail(&mut state, &["alice", "bob", "carol"], 0);
    assert_eq!(succeed(&mut state, "bob", 10 * SECOND).len(), 1);
    // More than 10 minutes without a failure: the run and its users are forgotten.
    fail(&mut state, &["x", "y", "z"], 20 * MINUTE);
    let fired = feed(&mut state, &success("bob", 21 * MINUTE));
    assert_eq!(fired.len(), 1);
    assert_eq!(
        fired[0].severity,
        Severity::High,
        "bob failed in the old run only"
    );
    assert!(!fired[0].repeat);
    assert_eq!(users(&fired[0]), [bytes("x"), bytes("y"), bytes("z")]);
}

#[test]
fn raise_applies_when_collect_overflowed() {
    let names: Vec<String> = (0..33).map(|n| format!("user{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    // user32 is the 33rd: counted, not kept.
    let mut state = success_after_failures();
    fail(&mut state, &names, 0);
    let fired = feed(&mut state, &success("user32", MINUTE));
    assert_eq!(fired[0].collected[0].others, 1);
    assert_eq!(fired[0].severity, Severity::Critical);
    // Any user: whether it failed is unknown, so the rule raises.
    let mut state = success_after_failures();
    fail(&mut state, &names, 0);
    assert_eq!(
        succeed(&mut state, "never-tried", MINUTE),
        [(Severity::Critical, false)]
    );
    // With 32 users, nothing overflowed: an untried user is not raised.
    let mut state = success_after_failures();
    fail(&mut state, &names[..32], 0);
    assert_eq!(
        succeed(&mut state, "never-tried", MINUTE),
        [(Severity::High, false)]
    );
}

#[test]
fn raise_compares_whole_values_not_cut_ones() {
    let tried = format!("{}x", "a".repeat(128));
    let other = format!("{}y", "a".repeat(128));
    let mut state = success_after_failures();
    fail(&mut state, &[&tried, "b", "c"], 0);
    assert_eq!(
        succeed(&mut state, &other, 10 * SECOND),
        [(Severity::High, false)]
    );
    let mut state = success_after_failures();
    fail(&mut state, &[&tried, "b", "c"], 0);
    assert_eq!(
        succeed(&mut state, &tried, 10 * SECOND),
        [(Severity::Critical, false)]
    );
}

#[test]
fn the_most_severe_raise_that_holds_wins() {
    // `same` lists two fields: both must match. Two blocks: the most severe that holds wins.
    let mut state = RuleState::new(rule(
        "medium",
        "[sequence]\nby = [\"target.source_ip\"]\nwithin = \"10m\"\n\
         collect = [\"target.user\", \"target.service\"]\n\
         [[sequence.step]]\nat_least = 3\n\
         match = [{ field = \"target.outcome\", equals = \"failure\" }]\n\
         [[sequence.step]]\nmatch = [{ field = \"target.outcome\", equals = \"success\" }]\n\
         [[sequence.raise]]\nsame = [\"target.service\"]\nseverity = \"high\"\n\
         [[sequence.raise]]\nsame = [\"target.user\", \"target.service\"]\n\
         severity = \"critical\"\n",
    ));
    fail(&mut state, &["alice", "bob", "carol"], 0);
    assert_eq!(
        succeed(&mut state, "mallory", 10 * SECOND),
        [(Severity::High, false)]
    );
    assert_eq!(
        succeed(&mut state, "bob", 20 * SECOND),
        [(Severity::Critical, true)]
    );
}

#[test]
fn an_event_matching_both_steps_counts_in_the_run() {
    // Step 1: any failure. Step 2: any login as root, failed or not.
    let mut state = RuleState::new(rule(
        "high",
        "[sequence]\nby = [\"target.source_ip\"]\nwithin = \"10m\"\n\
         [[sequence.step]]\nat_least = 3\n\
         match = [{ field = \"target.outcome\", equals = \"failure\" }]\n\
         [[sequence.step]]\nmatch = [{ field = \"target.user\", equals = \"root\" }]\n",
    ));
    fail(&mut state, &["root", "root", "root"], 0);
    assert_eq!(succeed(&mut state, "root", 10 * SECOND).len(), 1);
}

#[test]
fn an_event_matching_neither_step_is_left_out() {
    // Step 1: any failure. Step 2: any login as root. A success for alice is neither.
    let mut state = RuleState::new(rule(
        "high",
        "[sequence]\nby = [\"target.source_ip\"]\nwithin = \"10m\"\n\
         [[sequence.step]]\nat_least = 3\n\
         match = [{ field = \"target.outcome\", equals = \"failure\" }]\n\
         [[sequence.step]]\nmatch = [{ field = \"target.user\", equals = \"root\" }]\n",
    ));
    fail(&mut state, &["alice", "bob"], 0);
    assert!(succeed(&mut state, "alice", 5 * SECOND).is_empty());
    assert!(
        succeed(&mut state, "root", 10 * SECOND).is_empty(),
        "2 failures only"
    );
}

#[test]
fn a_firing_lists_at_most_32_events_with_the_final_one_last() {
    let mut state = RuleState::new(rule(
        "high",
        "[sequence]\nby = [\"target.source_ip\"]\nwithin = \"10m\"\n\
         [[sequence.step]]\nat_least = 40\n\
         match = [{ field = \"target.outcome\", equals = \"failure\" }]\n\
         [[sequence.step]]\nmatch = [{ field = \"target.outcome\", equals = \"success\" }]\n",
    ));
    let names: Vec<String> = (0..40).map(|n| format!("user{n}")).collect();
    fail(
        &mut state,
        &names.iter().map(String::as_str).collect::<Vec<_>>(),
        0,
    );
    let last = success("x", MINUTE);
    let fired = feed(&mut state, &last);
    assert_eq!(fired[0].count, 40);
    assert_eq!(fired[0].events.len(), 32);
    assert_eq!(fired[0].events.last(), Some(&last.id));
}

#[test]
fn a_success_obeys_the_time_bounds_and_the_clock_reset() {
    let mut state = success_after_failures();
    fail(&mut state, &["a", "b", "c"], 0);
    // Dated 6 minutes ahead of the clock: left out.
    let ahead = success("a", 6 * MINUTE + 3 * SECOND);
    assert!(firings(state.observe(&ahead, at(3 * SECOND))).is_empty());
    assert_eq!(state.counters().ahead, 1);
    // The clock stepped back an hour: the failures are no longer trusted.
    let mut state = success_after_failures();
    for n in 0..3 {
        let event = failure("a", HOUR + n * SECOND);
        assert!(firings(state.observe(&event, at(HOUR))).is_empty());
    }
    let back = success("a", 10 * SECOND);
    assert!(firings(state.observe(&back, at(10 * SECOND))).is_empty());
    assert_eq!(state.counters().clock_reset, 1);
}

proptest! {
    /// Within the window, the order the failures arrive in never changes the firing.
    #[test]
    fn arrival_order_of_the_run_does_not_matter(
        times in proptest::collection::vec(0..600i128, 3..10).prop_shuffle(),
    ) {
        // The clock is the newest time so far: it never runs behind the events it took.
        let mut state = success_after_failures();
        let mut clock = 0;
        for (n, time) in times.iter().enumerate() {
            clock = clock.max(*time);
            let event = failure(&format!("u{n}"), time * SECOND);
            prop_assert!(firings(state.observe(&event, at(clock * SECOND))).is_empty());
        }
        let fired = feed(&mut state, &success("u0", 600 * SECOND));
        prop_assert_eq!(fired.len(), 1);
        prop_assert_eq!(fired[0].severity, Severity::Critical);
        prop_assert_eq!(fired[0].count, 3);
    }
}

#[test]
fn a_sequence_taken_back_fires_again_at_the_next_success() {
    let mut state = success_after_failures();
    fail(&mut state, &["alice", "bob", "carol"], 0);
    let high = [(Severity::High, false)];
    assert_eq!(succeed(&mut state, "mallory", 10 * SECOND), high);
    state.take_back();
    assert_eq!(succeed(&mut state, "mallory", 11 * SECOND), high);
    // A more severe repeat taken back leaves the burst as severe as what was raised.
    let critical = [(Severity::Critical, true)];
    assert_eq!(succeed(&mut state, "bob", 12 * SECOND), critical);
    state.take_back();
    assert!(succeed(&mut state, "mallory", 13 * SECOND).is_empty());
    assert_eq!(succeed(&mut state, "bob", 14 * SECOND), critical);
    assert!(succeed(&mut state, "bob", 15 * SECOND).is_empty());
}

//! Whom `tw-core` asks to stop when passwords are taken away: the other end of the link is the test.

use tw_schema::Process;
use tw_schema::act::{Answer, Ask, Outcome, Seen};

use super::super::tests::{Bench, at};
use super::*;
use crate::winlog::tests::told_of_a_thief;

const THIEF: &str = "/home/al/Downloads/game";

fn did(pid: u32, exe: &str, seconds: i128) -> Did {
    Did {
        process: Process {
            pid,
            ppid: Some(1),
            uid: 1000,
            exe: FilePath::new(exe).unwrap(),
        },
        time: at(seconds),
    }
}

impl Bench {
    fn theft(mode: PauseMode, at_reading: bool) -> Self {
        let mut bench = Self::with(PauseMode::Off, mode);
        bench.pauses.thieves.at_reading = at_reading;
        bench
    }

    fn steals(&mut self, rule: &str, who: &[Did], seconds: i128) -> Vec<Ask> {
        let rule = FeatureId::new(rule).unwrap();
        self.pauses.fired(&rule, &[], who, at(seconds));
        self.asked()
    }

    fn answer(&mut self, id: u64, outcome: Outcome) {
        let answer = Answer {
            id,
            outcome,
            process: Some(Seen {
                uid: 1000,
                exe: FilePath::new(THIEF).unwrap(),
            }),
            closed: 2,
            shut_out: outcome == Outcome::Ended,
        };
        self.answers.send(answer).unwrap();
    }
}

fn whom(asked: &[Ask]) -> Vec<(u32, Role, Timestamp)> {
    asked
        .iter()
        .map(|ask| (ask.pid, ask.role, ask.seen))
        .collect()
}

#[test]
fn the_one_that_goes_out_is_asked_for_then_the_one_that_read() {
    let mut bench = Bench::theft(PauseMode::Pause, false);
    let who = [did(50, "/usr/bin/curl", 3), did(42, THIEF, 1)];
    let asked = bench.steals(LEFT, &who, 4);
    assert_eq!(
        whom(&asked),
        [(50, Role::Sender, at(3)), (42, Role::Reader, at(1))]
    );
    assert!(asked.iter().all(|ask| !ask.simulate));
    bench.answer(asked[0].id, Outcome::Paused);
    let paused = bench.pauses.answers(at(5));
    assert_eq!((paused[0].pid, paused[0].closed), (50, 2));
    assert_eq!(paused[0].by.as_str(), LEFT);
    let status = bench.pauses.status();
    assert_eq!(
        (status.mode.as_str(), status.theft.as_str()),
        ("off", "pause")
    );
    let shown = &status.latest[0];
    assert_eq!((shown.rule.as_str(), shown.role.as_str()), (LEFT, "sender"));
    assert_eq!((shown.paused, shown.closed), (true, 2));
}

#[test]
fn a_process_is_asked_for_once_and_another_one_too() {
    let mut bench = Bench::theft(PauseMode::Simulate, false);
    let asked = bench.steals(LEFT, &[did(42, THIEF, 1)], 1);
    assert!(asked[0].simulate);
    assert!(bench.steals(LEFT, &[did(42, THIEF, 2)], 2).is_empty());
    // The rule says nothing more, and it is another process.
    let rule = FeatureId::new(LEFT).unwrap();
    bench.pauses.fired_again(&rule, &[did(43, THIEF, 3)], at(3));
    assert_eq!(whom(&bench.asked()), [(43, Role::Sender, at(3))]);
    // Windows gave its number to another program.
    let other = [did(42, "/home/al/other", 4)];
    assert_eq!(bench.steals(LEFT, &other, 4).len(), 1);
    assert_eq!(bench.steals(LEFT, &[did(42, THIEF, 3700)], 3700).len(), 1);
}

#[test]
fn once_stopped_it_is_left_alone_whatever_else_it_did() {
    let mut bench = Bench::theft(PauseMode::Pause, false);
    let who = [did(50, "/usr/bin/curl", 3), did(42, THIEF, 1)];
    let asked = bench.steals(LEFT, &who, 4);
    bench.answer(asked[1].id, Outcome::Paused);
    bench.pauses.answers(at(5));
    // Its owner had it go on, and it goes out by itself.
    assert!(bench.steals(LEFT, &[did(42, THIEF, 6)], 6).is_empty());
    // It was spared as the reader, and that is another matter.
    let mut bench = Bench::theft(PauseMode::Pause, false);
    let asked = bench.steals(LEFT, &who, 4);
    bench.answer(asked[1].id, Outcome::Desktop);
    bench.pauses.answers(at(5));
    let asked = bench.steals(LEFT, &[did(42, THIEF, 6)], 6);
    assert_eq!(whom(&asked), [(42, Role::Sender, at(6))]);
}

#[test]
fn reading_is_enough_on_windows_only() {
    let who = [did(42, THIEF, 1)];
    let mut linux = Bench::theft(PauseMode::Pause, false);
    assert!(linux.steals(READ, &who, 1).is_empty());
    let mut windows = Bench::theft(PauseMode::End, true);
    // An opening is told once in a while there.
    let dir = tempfile::tempdir().unwrap();
    let [file, memory] = ["stopping.json", "trial.json"].map(|name| dir.path().join(name));
    let records = crate::winlog::Parser::default();
    let choice = super::super::Choice::open(None, Some(PauseMode::End), file, memory);
    windows.pauses.choice = Some(choice.hearing(records.clone()));
    assert_eq!(
        [told_of_a_thief(&records), told_of_a_thief(&records)],
        [1, 0]
    );
    let asked = windows.steals(READ, &who, 1);
    assert_eq!(whom(&asked), [(42, Role::Reader, at(1))]);
    windows.answer(asked[0].id, Outcome::Ended);
    let ended = windows.pauses.answers(at(2));
    // Started again at once, it is ended again.
    assert_eq!(told_of_a_thief(&records), 1);
    assert!(ended[0].ended && ended[0].shut_out);
    assert!(windows.pauses.status().latest[0].shut_out);
    // The firewall is late.
    assert!(windows.steals(LEFT, &who, 14).is_empty());
}

#[test]
fn nothing_is_asked_without_a_number_or_for_another_rule_or_when_it_is_off() {
    let mut bench = Bench::theft(PauseMode::Pause, true);
    assert!(bench.steals(LEFT, &[did(0, THIEF, 1)], 1).is_empty());
    for rule in ["TW-NET-025", "TW-FIL-014", "TW-FIL-007"] {
        assert!(bench.steals(rule, &[did(42, THIEF, 1)], 1).is_empty());
    }
    let mut off = Bench::theft(PauseMode::Off, true);
    assert!(off.steals(LEFT, &[did(42, THIEF, 1)], 1).is_empty());
}

#[test]
fn without_tw_act_it_is_said_once_and_tried_again() {
    let mut bench = Bench::theft(PauseMode::Pause, false);
    let (ours, theirs) = tw_os::net::UnixStream::pair().unwrap();
    bench.link.set(None);
    for seconds in 1..4 {
        assert!(
            bench
                .steals(LEFT, &[did(42, THIEF, seconds)], seconds)
                .is_empty()
        );
    }
    let latest = bench.pauses.status().latest;
    assert_eq!(latest.len(), 1);
    assert_eq!(latest[0].outcome, NOT_THERE);
    assert_eq!(latest[0].exe.as_ref().unwrap().as_str(), THIEF);
    bench.link.set(Some(ours));
    theirs.set_nonblocking(true).unwrap();
    bench.actor = std::io::BufReader::new(theirs);
    assert_eq!(bench.steals(LEFT, &[did(42, THIEF, 5)], 5).len(), 1);
}

#[test]
fn what_is_remembered_has_an_end() {
    let mut bench = Bench::theft(PauseMode::Simulate, false);
    for pid in 1..2000 {
        bench.steals(LEFT, &[did(pid, THIEF, 1)], 1);
    }
    assert!(bench.pauses.thieves.asked.len() <= MAX_ASKED);
}

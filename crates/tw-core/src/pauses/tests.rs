//! Whom `tw-core` asks to pause: the other end of the link is the test.

use std::io::BufReader;
use std::sync::mpsc::{self, Sender, SyncSender};
use tw_os::net::UnixStream;

use tw_schema::act::{self, Seen};
use tw_schema::{Action, EventId, FileTarget, Hostname, Process, Source};

use super::*;

pub(super) const ALICE: u32 = 1000;

pub(super) fn at(seconds: i128) -> Timestamp {
    Timestamp::from_unix_nanos(1_797_000_000_000_000_000 + seconds * 1_000_000_000).unwrap()
}

pub(super) fn wrote(uid: u32, pid: u32, parent: u32, path: &str, time: i128) -> Event {
    Event {
        id: EventId::generate(),
        time: at(time),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("fanotify.writes").unwrap(),
        action: Action::new("write").unwrap(),
        body: Body::Act {
            actor: Process {
                pid,
                ppid: Some(parent),
                uid,
                exe: FilePath::new("/tmp/x").unwrap(),
            },
            target: Target::File(FileTarget {
                path: FilePath::new(path).unwrap(),
                secret: None,
                scrambled: true,
                script: None,
                assistant: None,
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

pub(super) struct Bench {
    pub(super) pauses: Pauses,
    pub(super) link: ActorLink,
    pub(super) actor: BufReader<UnixStream>,
    pub(super) answers: SyncSender<Answer>,
}

impl Bench {
    fn new(mode: PauseMode) -> Self {
        Self::with(mode, PauseMode::Off)
    }

    pub(super) fn with(mode: PauseMode, theft: PauseMode) -> Self {
        let (ours, theirs) = UnixStream::pair().unwrap();
        theirs.set_nonblocking(true).unwrap();
        let link = ActorLink::default();
        link.set(Some(ours));
        let (answers, receiver) = mpsc::sync_channel(16);
        Self {
            pauses: Pauses::new(mode, theft, PauseMode::Off, Some((link.clone(), receiver))),
            link,
            actor: BufReader::new(theirs),
            answers,
        }
    }

    fn alarm(&mut self, uid: u32, time: i128) {
        let rule = FeatureId::new("TW-FIL-007").unwrap();
        let key = [("actor.uid", KeyValue::Integer(u64::from(uid)))];
        self.pauses.fired(&rule, &key, &[], at(time));
    }

    /// The processes asked for since the last time.
    pub(super) fn asked(&mut self) -> Vec<Ask> {
        let mut next = || match act::read(&mut self.actor).ok().flatten()? {
            Request::Stop(ask) => Some(ask),
            Request::Network(_) | Request::Named(_) => panic!("nobody asked for it"),
        };
        std::iter::from_fn(&mut next).collect()
    }

    fn whom(&mut self) -> Vec<(u32, Role)> {
        self.asked().iter().map(|ask| (ask.pid, ask.role)).collect()
    }
}

#[test]
fn a_program_that_encrypts_is_asked_for_once_when_the_rule_fires() {
    let mut bench = Bench::new(PauseMode::Pause);
    for number in 0..5 {
        let path = format!("/home/a/{number}.jpg");
        bench
            .pauses
            .observe(&wrote(ALICE, 42, 7, &path, number), at(number));
    }
    assert_eq!(bench.whom(), [], "not before the rule fires");
    bench.alarm(ALICE, 4);
    let asked = bench.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!((asked[0].pid, asked[0].role), (42, Role::Writer));
    assert_eq!(asked[0].seen, at(0), "when it was first seen");
    assert!(!asked[0].simulate);
    bench
        .pauses
        .observe(&wrote(ALICE, 42, 7, "/home/a/6.jpg", 6), at(6));
    bench.alarm(ALICE, 6);
    assert_eq!(bench.whom(), [], "once");
}

#[test]
fn a_script_is_found_by_what_it_starts() {
    let mut bench = Bench::new(PauseMode::Simulate);
    for number in 0..5 {
        let path = format!("/home/a/{number}.jpg");
        let pid = 100 + u32::try_from(number).unwrap();
        bench
            .pauses
            .observe(&wrote(ALICE, pid, 7, &path, number), at(number));
    }
    bench.alarm(ALICE, 4);
    let asked = bench.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!((asked[0].pid, asked[0].role), (7, Role::Parent));
    assert!(asked[0].simulate);
}

#[test]
fn others_are_left_alone() {
    let mut bench = Bench::new(PauseMode::Pause);
    for number in 0..5 {
        let path = format!("/home/a/{number}.jpg");
        bench
            .pauses
            .observe(&wrote(ALICE, 42, 7, &path, number), at(number));
    }
    // One file only, the same one twice, and another user.
    bench
        .pauses
        .observe(&wrote(ALICE, 50, 8, "/home/a/x.pdf", 4), at(4));
    bench
        .pauses
        .observe(&wrote(ALICE, 51, 9, "/home/a/y.pdf", 4), at(4));
    bench
        .pauses
        .observe(&wrote(ALICE, 51, 9, "/home/a/y.pdf", 4), at(4));
    bench
        .pauses
        .observe(&wrote(1001, 60, 10, "/home/b/1.pdf", 4), at(4));
    bench
        .pauses
        .observe(&wrote(1001, 60, 10, "/home/b/2.pdf", 4), at(4));
    bench.alarm(ALICE, 4);
    assert_eq!(bench.whom(), [(42, Role::Writer)]);
    // Another rule asks for nothing.
    let rule = FeatureId::new("TW-FIL-019").unwrap();
    let key = [("actor.uid", KeyValue::Integer(1001))];
    bench.pauses.fired(&rule, &key, &[], at(5));
    assert_eq!(bench.whom(), []);
}

#[test]
fn the_alarm_lasts_ten_minutes_after_the_last_file() {
    let mut bench = Bench::new(PauseMode::Pause);
    let two = |bench: &mut Bench, pid: u32, time: i128| {
        for number in 0..2 {
            let path = format!("/home/a/{pid}-{number}.jpg");
            bench
                .pauses
                .observe(&wrote(ALICE, pid, 7, &path, time), at(time));
        }
    };
    two(&mut bench, 42, 0);
    bench.alarm(ALICE, 0);
    assert_eq!(bench.whom(), [(42, Role::Writer)]);
    // The rule does not fire again for an hour.
    two(&mut bench, 43, 500);
    assert_eq!(bench.whom(), [(43, Role::Writer)]);
    two(&mut bench, 44, 1099);
    assert_eq!(bench.whom(), [(44, Role::Writer)]);
    two(&mut bench, 45, 1700);
    assert_eq!(
        bench.whom(),
        [],
        "quiet for ten minutes: the rule has to fire again"
    );
    bench.alarm(ALICE, 1700);
    assert_eq!(bench.whom(), [(45, Role::Writer)]);
}

#[test]
fn an_answer_is_told_and_one_that_nobody_asked_for_is_not() {
    let mut bench = Bench::new(PauseMode::Pause);
    for number in 0..2 {
        let path = format!("/home/a/{number}.jpg");
        bench.pauses.observe(&wrote(ALICE, 42, 7, &path, 0), at(0));
        bench.pauses.observe(&wrote(ALICE, 43, 8, &path, 0), at(0));
    }
    bench.alarm(ALICE, 0);
    let asked = bench.asked();
    assert_eq!(asked.len(), 2);
    let process = || {
        Some(Seen {
            uid: ALICE,
            exe: FilePath::new("/tmp/x").unwrap(),
        })
    };
    let answer = |id, outcome, process| Answer {
        id,
        outcome,
        process,
        closed: 0,
        shut_out: false,
    };
    bench
        .answers
        .send(answer(asked[0].id, Outcome::Paused, process()))
        .unwrap();
    bench
        .answers
        .send(answer(asked[0].id, Outcome::Paused, process()))
        .unwrap();
    bench
        .answers
        .send(answer(asked[1].id, Outcome::Gone, None))
        .unwrap();
    bench
        .answers
        .send(answer(99, Outcome::Paused, process()))
        .unwrap();
    let paused = bench.pauses.answers(at(1));
    assert_eq!(paused.len(), 1);
    assert_eq!((paused[0].pid, paused[0].simulated), (42, false));
    let status = bench.pauses.status();
    assert_eq!(
        (status.mode.as_str(), status.connected, status.total),
        ("pause", true, 1)
    );
    let shown: Vec<(u32, bool, &str)> = status
        .latest
        .iter()
        .map(|pause| (pause.pid, pause.paused, pause.outcome.as_str()))
        .collect();
    assert_eq!(shown, [(43, false, "already gone"), (42, true, "paused")]);
}

#[test]
fn on_windows_it_is_ended_or_would_have_been() {
    for (mode, outcome, simulated) in [
        (PauseMode::End, Outcome::Ended, false),
        (PauseMode::Simulate, Outcome::WouldEnd, true),
    ] {
        let mut bench = Bench::new(mode);
        for (path, time) in [("/a/1.jpg", 0), ("/a/2.jpg", 1)] {
            bench
                .pauses
                .observe(&wrote(ALICE, 42, 1, path, time), at(time));
        }
        bench.alarm(ALICE, 1);
        let asked = bench.asked();
        assert_eq!((asked.len(), asked[0].simulate), (1, simulated));
        let process = Some(Seen {
            uid: ALICE,
            exe: FilePath::new("/tmp/x").unwrap(),
        });
        let id = asked[0].id;
        bench
            .answers
            .send(Answer {
                id,
                outcome,
                process,
                closed: 0,
                shut_out: false,
            })
            .unwrap();
        let ended = bench.pauses.answers(at(2));
        assert_eq!((ended[0].ended, ended[0].simulated), (true, simulated));
        assert!(!bench.pauses.status().latest[0].paused, "nothing to resume");
    }
}

#[test]
fn a_program_that_is_only_likely_is_left_alone() {
    let mut bench = Bench::new(PauseMode::End);
    for index in 0..10 {
        let path = format!("/a/{index}.jpg");
        bench.pauses.observe(&wrote(ALICE, 0, 1, &path, 0), at(0));
    }
    bench.alarm(ALICE, 0);
    assert!(bench.asked().is_empty());
}

#[test]
fn without_tw_act_it_is_said_once_and_tried_again() {
    let mut bench = Bench::new(PauseMode::Pause);
    let (ours, theirs) = UnixStream::pair().unwrap();
    bench.link.set(None);
    for number in 0..5 {
        let path = format!("/home/a/{number}.jpg");
        bench
            .pauses
            .observe(&wrote(ALICE, 42, 7, &path, number), at(number));
        bench.alarm(ALICE, number);
    }
    let status = bench.pauses.status();
    assert!(!status.connected);
    assert_eq!(status.latest.len(), 1);
    assert_eq!(status.latest[0].outcome, "tw-act is not there");
    bench.link.set(Some(ours));
    bench.actor = BufReader::new(theirs);
    bench
        .pauses
        .observe(&wrote(ALICE, 42, 7, "/home/a/9.jpg", 9), at(9));
    bench.actor.get_ref().set_nonblocking(true).unwrap();
    assert_eq!(bench.whom(), [(42, Role::Writer)]);
}

#[test]
fn off_is_off_and_ordinary_files_say_nothing() {
    let mut bench = Bench::new(PauseMode::Off);
    let mut honest = Bench::new(PauseMode::Pause);
    for number in 0..5 {
        let path = format!("/home/a/{number}.jpg");
        let mut event = wrote(ALICE, 42, 7, &path, 0);
        bench.pauses.observe(&event, at(0));
        if let Body::Act {
            target: Target::File(file),
            ..
        } = &mut event.body
        {
            file.scrambled = false;
        }
        honest.pauses.observe(&event, at(0));
    }
    bench.alarm(ALICE, 0);
    honest.alarm(ALICE, 0);
    assert_eq!((bench.whom(), honest.whom()), (vec![], vec![]));
}

#[test]
fn what_is_remembered_has_an_end() {
    let mut bench = Bench::new(PauseMode::Pause);
    for number in 0..2000_u32 {
        let path = format!("/home/a/{number}.jpg");
        bench
            .pauses
            .observe(&wrote(number, number + 2, 7, &path, 0), at(0));
        bench.pauses.observe(&wrote(ALICE, 42, 7, &path, 0), at(0));
    }
    assert!(bench.pauses.users.len() <= MAX_USERS);
}

/// Only to say that the types can cross threads: the engine owns one.
#[test]
fn it_can_go_to_the_engine_thread() {
    fn goes<T: Send>() {}
    goes::<Pauses>();
    goes::<Sender<Answer>>();
}

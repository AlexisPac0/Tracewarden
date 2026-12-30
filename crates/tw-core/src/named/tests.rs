//! What a person had stopped, as `tw-act` says it: the other end of the link is the test.

use std::io::BufReader;
use std::thread;

use tw_os::net::UnixStream;
use tw_schema::act::{self, Outcome, Seen};
use tw_schema::{FilePath, Timestamp};

use super::*;

struct Bench {
    stopper: Stopper,
    actor: BufReader<UnixStream>,
}

fn path(path: &str) -> FilePath {
    FilePath::new(path).unwrap()
}

fn process() -> ProcessStatus {
    ProcessStatus {
        pid: 4242,
        seen: Timestamp::from_unix_nanos(1_797_000_000_000_000_000).unwrap(),
        program: Some(path("/tmp/x")),
    }
}

impl Bench {
    fn new() -> Self {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let link = ActorLink::default();
        link.set(Some(ours));
        Self {
            stopper: Stopper::new(link),
            actor: BufReader::new(theirs),
        }
    }

    /// Asks for it as the user 1000, while the other end does `then` with the request.
    fn ask(&mut self, then: impl FnOnce(&Stopper, AskNamed)) -> StoppedStatus {
        let stopper = self.stopper.clone();
        let by = FeatureId::new("TW-EXE-013").unwrap();
        let asking = thread::spawn(move || stopper.stop(812, by, &process(), Some(1000)));
        match act::read(&mut self.actor).unwrap().unwrap() {
            Request::Named(ask) => then(&self.stopper, ask),
            other => panic!("{other:?}"),
        }
        asking.join().unwrap()
    }
}

fn answer(id: u64, outcome: Outcome) -> AnswerNamed {
    AnswerNamed {
        id,
        outcome,
        process: Some(Seen {
            uid: 1000,
            exe: path("/tmp/y"),
        }),
        others: 2,
        left: 1,
        closed: 3,
        shut_out: false,
    }
}

#[test]
fn what_was_done_is_said_to_who_asked_and_to_the_engine() {
    let mut bench = Bench::new();
    let done = bench.ask(|stopper, ask| {
        assert_eq!((ask.pid, ask.asker), (4242, Some(1000)));
        assert_eq!(ask.seen, process().seen);
        stopper.answered(answer(ask.id, Outcome::Paused));
    });
    assert!(done.is_done() && done.needs_admin());
    assert_eq!((done.state.as_str(), done.pid), ("paused", 4242));
    assert_eq!((done.others, done.left, done.closed), (2, 1, 3));
    // What it is now, and not what it was when the alert came.
    assert_eq!(done.program, Some(path("/tmp/y")));
    let news = bench.stopper.news();
    let [named] = news.as_slice() else {
        panic!("{news:?}");
    };
    assert_eq!(
        (named.about.alert, named.about.by.as_str()),
        (812, "TW-EXE-013")
    );
    assert!(bench.stopper.news().is_empty());
}

#[test]
fn it_says_why_nothing_was_done() {
    let mut bench = Bench::new();
    let refused = bench.ask(|stopper, ask| {
        // One that nobody waits for.
        stopper.answered(answer(ask.id + 7, Outcome::Paused));
        stopper.answered(AnswerNamed {
            others: 0,
            left: 0,
            ..answer(ask.id, Outcome::NotYours)
        });
    });
    assert_eq!(refused.state, "not_yours");
    assert!(!refused.is_done() && refused.needs_admin());
    assert_eq!(bench.stopper.news().len(), 1);

    let left = bench.ask(|stopper, _| stopper.left());
    assert_eq!((left.state.as_str(), left.pid), ("no_actor", 4242));
    assert_eq!(left.program, process().program);
    let nobody = Stopper::default();
    let by = FeatureId::new("TW-EXE-013").unwrap();
    assert_eq!(nobody.stop(1, by, &process(), None).state, "no_actor");
}

#[test]
fn only_an_alert_can_be_named() {
    let bench = Bench::new();
    let history = HistoryView::default();
    let done = stop(&bench.stopper, &history, 812, Some(1000));
    assert_eq!((done.state.as_str(), done.pid), ("no_alert", 0));
}

//! Whom `tw-core` asks to stop when a tool that controls this machine starts: the other end of the link is the test.

use tw_schema::act::{Answer, Ask, Outcome, Seen};
use tw_schema::{Action, ControlTarget, EventId, FilePath, Hostname, Process, Source};

use super::super::tests::{Bench, at};
use super::*;

const PATH: &str = r"C:\Users\al\Downloads\AnyDesk.exe";

fn starts(tool: &str, pid: u32, is_new: bool, seconds: i128) -> Event {
    Event {
        id: EventId::generate(),
        time: at(seconds),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("proc.control").unwrap(),
        action: Action::new("run").unwrap(),
        body: Body::Act {
            actor: Process {
                pid,
                ppid: Some(1),
                uid: 1001,
                exe: FilePath::new(PATH).unwrap(),
            },
            target: Target::Control(ControlTarget {
                tool: ToolName::new(tool).unwrap(),
                is_new,
                is_found: !is_new,
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

impl Bench {
    fn control(mode: PauseMode) -> Self {
        let mut bench = Self::with(PauseMode::Off, PauseMode::Off);
        bench.pauses.controllers = Controllers::new(mode);
        bench
    }

    fn sees(&mut self, event: &Event, seconds: i128) -> Vec<Ask> {
        self.pauses.observe(event, at(seconds));
        self.asked()
    }

    fn done(&mut self, id: u64, outcome: Outcome) {
        let answer = Answer {
            id,
            outcome,
            process: Some(Seen {
                uid: 1001,
                exe: FilePath::new(PATH).unwrap(),
            }),
            closed: 0,
            shut_out: true,
        };
        self.answers.send(answer).unwrap();
    }
}

#[test]
fn each_process_is_asked_for_and_the_tool_is_told_once() {
    let mut bench = Bench::control(PauseMode::End);
    let mut ids = Vec::new();
    for (pid, seconds) in [(42, 1), (43, 2), (44, 700)] {
        let asked = bench.sees(&starts("AnyDesk", pid, true, seconds), seconds);
        assert_eq!(asked.len(), 1);
        let ask = &asked[0];
        assert_eq!(
            (ask.pid, ask.role, ask.simulate, ask.seen),
            (pid, Role::Controller, false, at(seconds))
        );
        ids.push(ask.id);
    }
    bench.done(ids[0], Outcome::Ended);
    bench.done(ids[1], Outcome::ShutOut);
    let told = bench.pauses.answers(at(3));
    assert_eq!(told.len(), 1, "the second process is not told");
    assert_eq!(
        (told[0].pid, told[0].ended, told[0].shut_out),
        (42, true, true)
    );
    assert_eq!(told[0].tool.as_ref().unwrap().as_str(), "AnyDesk");
    assert_eq!(told[0].by.as_str(), RULE);
    bench.done(ids[2], Outcome::Ended);
    assert_eq!(
        bench.pauses.answers(at(701)).len(),
        1,
        "ten minutes later, it is"
    );
    let status = bench.pauses.status();
    assert_eq!((status.control.as_str(), status.total), ("end", 3));
    let shown = &status.latest[1];
    assert_eq!(
        (
            shown.pid,
            shown.role.as_str(),
            shown.tool.as_deref(),
            shown.shut_out
        ),
        (43, "controller", Some("AnyDesk"), true)
    );
}

#[test]
fn what_was_there_before_is_left_alone() {
    let mut bench = Bench::control(PauseMode::End);
    assert!(bench.sees(&starts("AnyDesk", 42, false, 1), 1).is_empty());
    assert!(
        bench.sees(&starts("AnyDesk", 0, true, 2), 2).is_empty(),
        "nobody"
    );
    let mut off = Bench::control(PauseMode::Off);
    assert!(off.sees(&starts("AnyDesk", 42, true, 1), 1).is_empty());
    let mut simulated = Bench::control(PauseMode::Simulate);
    let asked = simulated.sees(&starts("AnyDesk", 42, true, 1), 1);
    assert!(asked[0].simulate);
}

#[test]
fn it_is_said_once_for_each_tool_that_nobody_could_stop_it() {
    let mut bench = Bench::control(PauseMode::End);
    bench.link.set(None);
    for (tool, pid) in [("AnyDesk", 42), ("AnyDesk", 43), ("RustDesk", 44)] {
        bench.pauses.observe(&starts(tool, pid, true, 1), at(1));
    }
    let shown = bench.pauses.status().latest;
    let pids: Vec<u32> = shown.iter().map(|one| one.pid).collect();
    assert_eq!(pids, [44, 42]);
    assert_eq!(shown[0].outcome, NOT_THERE);
}

#[test]
fn one_that_nobody_could_stop_is_asked_for_once_tw_act_is_there() {
    let mut bench = Bench::control(PauseMode::Pause);
    let (link, there) = (ActorLink::default(), bench.link.clone());
    // It starts with the machine, before tw-act.
    let (_, answers) = std::sync::mpsc::sync_channel(1);
    let actor = bench.pauses.actor.replace((link, answers)).unwrap();
    let start = starts("AnyDesk", 42, true, 1);
    bench.pauses.observe(&start, at(1));
    assert_eq!(bench.pauses.left(at(2)), [], "nobody is there yet");
    bench.pauses.actor = Some(actor);
    assert!(there.is_connected());
    assert_eq!(
        bench.pauses.left(at(3)).as_slice(),
        std::slice::from_ref(&start)
    );
    assert_eq!(bench.pauses.left(at(4)), [], "once");
    let asked = bench.sees(&start, 3);
    assert_eq!((asked[0].pid, asked[0].seen), (42, at(1)));

    // It had stopped too many in this minute.
    bench.done(asked[0].id, Outcome::TooMany);
    assert_eq!(bench.pauses.answers(at(5)).len(), 0);
    assert_eq!(bench.pauses.left(at(60)), []);
    assert_eq!(bench.pauses.left(at(65)), [start]);
}

#[test]
fn only_tools_that_we_know_can_be_allowed() {
    let names = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert!(check(&names(&["AnyDesk", "ScreenConnect (1a2b3c4d5e6f7a8b)"])).is_ok());
    for bad in ["anydesk", "/usr/bin/anydesk", "", "Any"] {
        assert!(check(&names(&[bad])).is_err(), "{bad}");
    }
}

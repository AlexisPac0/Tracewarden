//! From files turned to noise to a process that is paused: the real rule, the engine, the socket, and `tw-act` on a real process.

#![cfg(unix)] // `tw-act` only exists for Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use tw_core::EventBus;
use tw_core::actor::ActorSocket;
use tw_core::bans::{Bans, BansConfig};
use tw_core::engine::{self, EngineSetup};
use tw_core::pauses::{PauseMode, Pauses};
use tw_core::rules::RulesLoad;
use tw_engine::{LoadedRule, Rule};
use tw_schema::alert::{Alert, Body as AlertBody, Severity, Sha256};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Source, Target,
    Timestamp,
};

const PATIENCE: Duration = Duration::from_secs(10);

struct Sleeper(Child);

impl Sleeper {
    fn state(&self) -> char {
        let stat = fs::read_to_string(format!("/proc/{}/stat", self.0.id())).unwrap();
        stat.rsplit_once(") ").unwrap().1.chars().next().unwrap()
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn rule() -> LoadedRule {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/files/TW-FIL-007.toml");
    let text = fs::read(&file).unwrap();
    LoadedRule {
        rule: Rule::from_toml(&file, &text).unwrap(),
        file: PathBuf::from("/rules/files/TW-FIL-007.toml"),
        sha256: Sha256::from_bytes([7; 32]),
    }
}

fn wrote(pid: u32, number: u32) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("fanotify.writes").unwrap(),
        action: Action::new("write").unwrap(),
        body: Body::Act {
            actor: Process {
                pid,
                ppid: Some(1),
                uid: 1000,
                exe: FilePath::new("/usr/bin/sleep").unwrap(),
            },
            target: Target::File(FileTarget {
                path: FilePath::new(format!("/home/a/{number}.jpg")).unwrap(),
                secret: None,
                scrambled: true,
                script: None,
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

/// Five files by a process that sleeps; gives the alerts, and whether the process is paused.
fn encrypt(mode: PauseMode) -> (Vec<Alert>, char) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run/act.sock");
    let us = nix::unistd::getuid().as_raw();
    let (socket, link, answers) = ActorSocket::start(&path, us).unwrap();
    let ours = tw_act::link::connect(&path).unwrap();
    let there = link.clone();
    let actor = thread::spawn(move || {
        // The control group of a test is anywhere.
        tw_act::link::obey(&ours, &mut tw_act::Actor::for_sessions("/"))
    });
    let deadline = Instant::now() + PATIENCE;
    while !there.is_connected() {
        assert!(Instant::now() < deadline, "tw-act never came");
        thread::sleep(Duration::from_millis(5));
    }
    let mut builder = EventBus::builder();
    let events = builder.subscribe("engine", NonZeroUsize::new(64).unwrap());
    let bus = builder.build();
    let (sender, alerts) = mpsc::sync_channel(64);
    let setup = EngineSetup {
        rules: RulesLoad {
            rules: vec![rule()],
            refused: Vec::new(),
        },
        rules_dir: PathBuf::from("/rules"),
        host: Hostname::new("pc").unwrap(),
        tampered: None,
        bans: Bans::without_memory(&BansConfig::default()),
        pauses: Pauses::new(mode, Some((link, answers))),
        allowed: tw_core::config::Allowed::default(),
        approvals: PathBuf::from("/no/approvals.json"),
    };
    let engine = engine::spawn(events, setup, sender).unwrap();
    let sleeper = Sleeper(Command::new("sleep").arg("60").spawn().unwrap());
    for number in 0..5 {
        bus.publish(wrote(sleeper.0.id(), number));
    }
    let raised: Vec<Alert> = (0..2)
        .map(|_| alerts.recv_timeout(PATIENCE).expect("two alerts").alert)
        .collect();
    // Paused, it stops at its next step: right after its start, that takes a moment.
    let settled = if mode == PauseMode::Pause { 'T' } else { 'S' };
    let deadline = Instant::now() + PATIENCE;
    while sleeper.state() != settled && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let state = sleeper.state();
    let pauses = engine.pauses();
    drop(bus);
    engine.join().unwrap();
    assert_eq!(pauses.read().total, 1);
    socket.stop();
    actor.join().unwrap().unwrap();
    (raised, state)
}

#[test]
fn the_program_that_encrypts_is_paused() {
    let (alerts, state) = encrypt(PauseMode::Pause);
    assert_eq!(state, 'T');
    assert_eq!(alerts[0].feature.as_str(), "TW-FIL-007");
    assert_eq!(alerts[1].severity, Severity::High);
    let AlertBody::Pause(pause) = &alerts[1].body else {
        panic!("{:?}", alerts[1]);
    };
    assert!(!pause.simulated);
    assert_eq!(pause.by.as_str(), "TW-FIL-007");
}

#[test]
fn a_simulation_says_the_same_and_changes_nothing() {
    let (alerts, state) = encrypt(PauseMode::Simulate);
    assert_eq!(state, 'S');
    assert_eq!(alerts[1].severity, Severity::Info);
    let AlertBody::Pause(pause) = &alerts[1].body else {
        panic!("{:?}", alerts[1]);
    };
    assert!(pause.simulated);
}

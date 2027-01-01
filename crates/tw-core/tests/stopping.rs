//! From what a program did to the process that is paused: the real rules, the engine, the socket, and `tw-act` on a real process.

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
use tw_core::named::Stopper;
use tw_core::network::NetworkWatch;
use tw_core::pauses::{PauseMode, Pauses};
use tw_core::rules::RulesLoad;
use tw_core::story::Stories;
use tw_engine::{LoadedRule, Rule};
use tw_schema::act::Role;
use tw_schema::alert::{Alert, Body as AlertBody, Severity, Sha256};
use tw_schema::{
    Action, Body, ConnectionTarget, Event, EventId, FilePath, FileTarget, Hostname, Process,
    Protocol, Secret, Source, Target, Timestamp,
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

fn rule(name: &str) -> LoadedRule {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../rules/{name}.toml"));
    let text = fs::read(&file).unwrap();
    LoadedRule {
        rule: Rule::from_toml(&file, &text).unwrap(),
        file: PathBuf::from(format!("/rules/{name}.toml")),
        sha256: Sha256::from_bytes([7; 32]),
    }
}

fn act(pid: u32, action: &str, target: Target) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("test.stopping").unwrap(),
        action: Action::new(action).unwrap(),
        body: Body::Act {
            actor: Process {
                pid,
                ppid: Some(1),
                uid: 1000,
                exe: FilePath::new("/usr/bin/sleep").unwrap(),
            },
            target,
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

/// It turned a file to noise.
fn wrote(pid: u32, number: u32) -> Event {
    let file = FileTarget {
        path: FilePath::new(format!("/home/a/{number}.jpg")).unwrap(),
        secret: None,
        scrambled: true,
        script: None,
        assistant: None,
    };
    act(pid, "write", Target::File(file))
}

/// It read the cookies of a browser, then went out.
fn stole(pid: u32) -> [Event; 2] {
    let file = FileTarget {
        path: FilePath::new("/home/a/.mozilla/firefox/x/cookies.sqlite").unwrap(),
        secret: Some(Secret::Browser),
        scrambled: false,
        script: None,
        assistant: None,
    };
    let to = ConnectionTarget {
        protocol: Protocol::Tcp,
        program: FilePath::new("/usr/bin/sleep").unwrap(),
        ip: "203.0.113.7".parse().unwrap(),
        port: 443,
        is_new: false,
    };
    [
        act(pid, "open", Target::File(file)),
        act(pid, "connect", Target::Connection(to)),
    ]
}

/// Publishes what processes that sleep did, and waits for `raised` alerts. Gives them, and the state of each process.
fn watch(
    rules: &[&str],
    (ransomware, theft): (PauseMode, PauseMode),
    processes: usize,
    raised: usize,
    does: impl Fn(u32) -> Vec<Event>,
) -> (Vec<Alert>, Vec<char>) {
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
            rules: rules.iter().map(|name| rule(name)).collect(),
            refused: Vec::new(),
        },
        rules_dir: PathBuf::from("/rules"),
        host: Hostname::new("pc").unwrap(),
        tampered: None,
        bans: Bans::without_memory(&BansConfig::default()),
        pauses: Pauses::new(ransomware, theft, PauseMode::Off, Some((link, answers))),
        network: NetworkWatch::default(),
        stopper: Stopper::default(),
        allowed: tw_core::config::Allowed::default(),
        approvals: PathBuf::from("/no/approvals.json"),
        stories: Stories::default(),
    };
    let engine = engine::spawn(events, setup, sender).unwrap();
    let sleepers: Vec<Sleeper> = (0..processes)
        .map(|_| Sleeper(Command::new("sleep").arg("60").spawn().unwrap()))
        .collect();
    for event in sleepers.iter().flat_map(|sleeper| does(sleeper.0.id())) {
        bus.publish(event);
    }
    let raised: Vec<Alert> = (0..raised)
        .map(|_| alerts.recv_timeout(PATIENCE).expect("an alert").alert)
        .collect();
    // Paused, it stops at its next step: right after its start, that takes a moment.
    let settled = if [ransomware, theft].contains(&PauseMode::Pause) {
        'T'
    } else {
        'S'
    };
    let deadline = Instant::now() + PATIENCE;
    let states = || -> Vec<char> { sleepers.iter().map(Sleeper::state).collect() };
    while states().iter().any(|&state| state != settled) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let states = states();
    let pauses = engine.pauses();
    drop(bus);
    engine.join().unwrap();
    assert_eq!(pauses.read().total, processes as u64);
    socket.stop();
    actor.join().unwrap().unwrap();
    (raised, states)
}

fn encrypt(mode: PauseMode) -> (Vec<Alert>, char) {
    let modes = (mode, PauseMode::Off);
    let five = |pid| (0..5).map(|number| wrote(pid, number)).collect();
    let (alerts, states) = watch(&["files/TW-FIL-007"], modes, 1, 2, five);
    (alerts, states[0])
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

#[test]
fn a_thief_is_paused_each_time_and_told_once() {
    let rules = ["files/TW-FIL-004", "network/TW-NET-024"];
    let modes = (PauseMode::Off, PauseMode::Pause);
    // The first is told by both rules. The second reads the same file for the same program, and is paused all the same.
    let (alerts, states) = watch(&rules, modes, 2, 5, |pid| stole(pid).to_vec());
    assert_eq!(states, ['T', 'T']);
    let mut told: Vec<&str> = alerts.iter().map(|alert| alert.feature.as_str()).collect();
    told.sort_unstable();
    assert_eq!(
        told,
        [
            "TW-FIL-004",
            "TW-FIL-004",
            "TW-NET-024",
            "TW-RSP-007",
            "TW-RSP-007"
        ]
    );
    for alert in &alerts {
        if let AlertBody::Pause(pause) = &alert.body {
            assert_eq!(alert.severity, Severity::High);
            assert_eq!(
                (pause.role, pause.by.as_str()),
                (Role::Sender, "TW-NET-024")
            );
        }
    }
}

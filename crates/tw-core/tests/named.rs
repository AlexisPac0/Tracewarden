//! From an alert to the program that its owner has stopped (ADR 0061): the parts of `tw-core` with a real rule, the local API, and `tw-act` on real processes.

#![cfg(unix)] // The tests of `tw-act` end real processes of Windows.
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

use tw_api::{AlertStatus, Request, Response, StoppedStatus};
use tw_core::EventBus;
use tw_core::actor::{ActorLink, ActorSocket};
use tw_core::api::{Access, ApiServer};
use tw_core::bans::{Bans, BansConfig};
use tw_core::config::Allowed;
use tw_core::engine::{self, EngineHandle, EngineSetup};
use tw_core::history::HistoryKeeper;
use tw_core::journal::{Journal, JournalConfig};
use tw_core::named;
use tw_core::pauses::{PauseMode, Pauses};
use tw_core::rules::RulesLoad;
use tw_core::storage::{self, StorageHandle};
use tw_core::story::Stories;
use tw_engine::{LoadedRule, Rule};
use tw_os::net::UnixStream;
use tw_schema::alert::Sha256;
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Start,
    Target, Timestamp, Work,
};

const PATIENCE: Duration = Duration::from_secs(10);

/// A script and what it started.
struct Family(Child);

impl Family {
    fn new() -> Self {
        let script = "sleep 60 & sleep 60; wait";
        let family = Self(Command::new("sh").args(["-c", script]).spawn().unwrap());
        family.wait_for("SSS");
        family
    }

    /// The letters of the states of all of them: `S` asleep, `T` paused.
    fn states(&self) -> String {
        let mut all = tw_os::family::below(self.0.id());
        all.insert(0, self.0.id());
        let state = |pid: u32| {
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            stat.rsplit_once(") ")?.1.chars().next()
        };
        all.into_iter().filter_map(state).collect()
    }

    #[track_caller]
    fn wait_for(&self, states: &str) {
        let deadline = Instant::now() + PATIENCE;
        while self.states() != states {
            assert!(Instant::now() < deadline, "still {}", self.states());
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Family {
    fn drop(&mut self) {
        for pid in tw_os::family::below(self.0.id()) {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The sensor saw `pid` start as a miner.
fn mines(pid: u32) -> Event {
    let path = |path| FilePath::new(path).unwrap();
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("test.named").unwrap(),
        action: Action::new("exec").unwrap(),
        body: Body::Act {
            actor: Process {
                pid,
                ppid: Some(1),
                uid: tw_os::user_id(),
                exe: path("/usr/bin/bash"),
            },
            target: Target::Process(ProcessTarget {
                exe: path("/home/a/.cache/x"),
                argv: Argv::truncating(["x"]),
                start: Start {
                    work: Some(Work::MiningName),
                    ..Start::default()
                },
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn ask(socket: &Path, request: &Request) -> Response {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    tw_api::write_request(&mut stream, request).unwrap();
    tw_api::read_response(&mut stream).unwrap()
}

/// Waits for an alert of `feature`.
fn alert(socket: &Path, feature: &str) -> AlertStatus {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let Response::History(history) = ask(socket, &Request::History) else {
            panic!("no history");
        };
        let found = history
            .alerts
            .into_iter()
            .find(|alert| alert.feature == feature);
        if let Some(found) = found {
            return found;
        }
        assert!(Instant::now() < deadline, "no {feature}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn stop(socket: &Path, seq: u64) -> StoppedStatus {
    match ask(socket, &Request::Stop(seq)) {
        Response::Stopped(done) => done,
        other => panic!("{other:?}"),
    }
}

/// The rule on miners, as it is. The daemon would only take it from a folder of root.
fn rules() -> RulesLoad {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/execution/TW-EXE-013.toml");
    let rule = LoadedRule {
        rule: Rule::from_toml(&file, &fs::read(&file).unwrap()).unwrap(),
        file: PathBuf::from("/rules/execution/TW-EXE-013.toml"),
        sha256: Sha256::from_bytes([7; 32]),
    };
    RulesLoad {
        rules: vec![rule],
        refused: Vec::new(),
    }
}

/// The parts of `tw-core` that take part in it, put together as the daemon does.
struct Core {
    bus: EventBus,
    engine: EngineHandle,
    storage: StorageHandle,
    actor: ActorSocket,
    link: ActorLink,
    api: ApiServer,
}

impl Core {
    fn start(dir: &Path) -> Self {
        let us = tw_os::user_id();
        let (actor, link, answers) = ActorSocket::start(&dir.join("run/act.sock"), us).unwrap();
        let mut builder = EventBus::builder();
        let queue = NonZeroUsize::new(64).unwrap();
        let storage_events = builder.subscribe("storage", queue);
        let engine_events = builder.subscribe("engine", queue);
        let bus = builder.build();
        let (journal, _) = Journal::open(dir.join("journal"), JournalConfig::default()).unwrap();
        let history = HistoryKeeper::open(dir.join("history.json"));
        let view = history.view();
        let (alerts, alerts_in) = mpsc::sync_channel(64);
        let host = Hostname::new("pc").unwrap();
        let storage =
            storage::spawn(storage_events, journal, alerts_in, host.clone(), history).unwrap();
        let off = PauseMode::Off;
        let setup = EngineSetup {
            rules: rules(),
            rules_dir: PathBuf::from("/rules"),
            host,
            tampered: None,
            bans: Bans::without_memory(&BansConfig::default()),
            pauses: Pauses::new(off, off, off, Some((link.clone(), answers))),
            network: actor.network(),
            stopper: actor.stopper(),
            allowed: Allowed::default(),
            approvals: PathBuf::from("/no/approvals.json"),
            stories: Stories::default(),
        };
        let engine = engine::spawn(engine_events, setup, alerts).unwrap();
        let stopper = actor.stopper();
        let mine = Access::group(nix::unistd::getegid().as_raw());
        let answer = move |request, asker| match request {
            Request::History => Response::History(view.read()),
            Request::Stop(alert) => Response::Stopped(named::stop(&stopper, &view, alert, asker)),
            other => panic!("{other:?}"),
        };
        let api = ApiServer::start(&dir.join("run/api.sock"), mine, answer).unwrap();
        Self {
            bus,
            engine,
            storage,
            actor,
            link,
            api,
        }
    }

    fn stop(self) {
        self.api.stop();
        drop(self.bus);
        self.engine.join().unwrap();
        self.actor.stop();
        self.storage.join().unwrap();
    }
}

#[test]
fn the_program_of_an_alert_is_stopped_with_what_it_started() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::start(dir.path());
    let api = dir.path().join("run/api.sock");
    let family = Family::new();
    core.bus.publish(mines(family.0.id()));
    let mines = alert(&api, "TW-EXE-013");
    let process = mines.process.as_ref().unwrap();
    assert_eq!(process.pid, family.0.id());
    assert_eq!(
        process.program.as_ref().unwrap().as_str(),
        "/home/a/.cache/x"
    );

    let nobody = stop(&api, mines.seq);
    assert_eq!(nobody.state, "no_actor");
    assert_eq!(family.states(), "SSS");
    assert_eq!(stop(&api, 4_000_000).state, "no_alert");

    let ours = tw_act::link::connect(&dir.path().join("run/act.sock")).unwrap();
    // The control group of a test is anywhere.
    let actor =
        thread::spawn(move || tw_act::link::obey(&ours, &mut tw_act::Actor::for_sessions("/")));
    let deadline = Instant::now() + PATIENCE;
    while !core.link.is_connected() {
        assert!(Instant::now() < deadline, "tw-act never came");
        thread::sleep(Duration::from_millis(10));
    }
    let done = stop(&api, mines.seq);
    assert_eq!((done.state.as_str(), done.others), ("paused", 2));
    assert!(done.is_done() && !done.needs_admin());
    family.wait_for("TTT");

    // The journal has it, without a button of its own.
    let told = alert(&api, "TW-RSP-010");
    assert_eq!((told.severity.as_str(), told.process), ("info", None));
    let deadline = Instant::now() + PATIENCE;
    let pauses = loop {
        let pauses = core.engine.pauses().read();
        if !pauses.latest.is_empty() {
            break pauses;
        }
        assert!(Instant::now() < deadline, "status does not show it");
        thread::sleep(Duration::from_millis(10));
    };
    let shown = &pauses.latest[0];
    assert_eq!((shown.role.as_str(), shown.paused), ("named", true));
    assert_eq!((shown.alert, shown.others), (Some(mines.seq), 2));
    assert_eq!(shown.rule, "TW-EXE-013");

    core.stop();
    actor.join().unwrap().unwrap();
}

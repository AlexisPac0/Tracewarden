//! `tw-act` on real processes, those of the test, through a real socket.

#![cfg(unix)] // Processes are paused there only: see `act_windows.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs::{self, Permissions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, TcpListener, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tw_act::{Actor, link};
use tw_schema::Timestamp;
use tw_schema::act::{self, Ask, AskNamed, Outcome, PREAMBLE, Reply, Request, Role};

struct Sleeper(Child);

impl Sleeper {
    fn new() -> Self {
        Self(Command::new("sleep").arg("60").spawn().unwrap())
    }

    /// The letter of its state: `S` asleep, `T` paused.
    fn state(&self) -> char {
        let stat = fs::read_to_string(format!("/proc/{}/stat", self.0.id())).unwrap();
        stat.rsplit_once(") ").unwrap().1.chars().next().unwrap()
    }

    #[track_caller]
    fn wait_for(&self, state: char) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.state() != state {
            assert!(Instant::now() < deadline, "still {}", self.state());
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ask(pid: u32, simulate: bool) -> Ask {
    Ask {
        id: 9,
        pid,
        seen: Timestamp::now(),
        role: Role::Writer,
        simulate,
    }
}

/// Everything is a session here: the control group of a test is anywhere.
fn actor() -> Actor {
    Actor::for_sessions("/")
}

#[test]
fn a_process_is_paused_and_can_go_on() {
    let sleeper = Sleeper::new();
    sleeper.wait_for('S');
    let pid = sleeper.0.id();
    let mut actor = actor();
    let would = actor.answer(&ask(pid, true));
    assert_eq!((would.id, would.outcome), (9, Outcome::WouldPause));
    assert_eq!(sleeper.state(), 'S', "a simulation changes nothing");
    let done = actor.answer(&ask(pid, false));
    assert_eq!(done.outcome, Outcome::Paused);
    let process = done.process.unwrap();
    // Ubuntu has it elsewhere, in Rust.
    let exe = process.exe.as_str();
    assert!(
        exe.starts_with("/usr/") && exe.ends_with("sleep"),
        "{process:?}"
    );
    assert_eq!(process.uid, nix::unistd::getuid().as_raw());
    sleeper.wait_for('T');
    // As the sheet says to do it.
    let resumed = Command::new("kill")
        .args(["-CONT", &pid.to_string()])
        .status();
    assert!(resumed.unwrap().success());
    sleeper.wait_for('S');
}

/// The address of this machine for the others; `None` if it has no network.
fn my_address() -> Option<IpAddr> {
    let any = UdpSocket::bind("0.0.0.0:0").unwrap();
    // Sends nothing: only asks which way it would go.
    any.connect("192.0.2.1:9").ok()?;
    let ip = any.local_addr().unwrap().ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

#[test]
fn the_connections_of_a_thief_are_closed_and_not_those_of_another() {
    let Some(ip) = my_address() else {
        eprintln!("SKIPPED: no network");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = format!("exec 3<>/dev/tcp/{ip}/{port}; read -r line <&3");
    let thief = Sleeper(Command::new("bash").args(["-c", &script]).spawn().unwrap());
    let (mut other_end, _) = listener.accept().unwrap();
    thief.wait_for('S');
    let mut actor = actor();
    let mut ask = |role, simulate| {
        let ask = Ask {
            role,
            ..ask(thief.0.id(), simulate)
        };
        let answer = actor.answer(&ask);
        (answer.outcome, answer.closed)
    };
    assert_eq!(ask(Role::Writer, true), (Outcome::WouldPause, 0));
    assert_eq!(ask(Role::Sender, true), (Outcome::WouldPause, 1));
    assert_eq!(ask(Role::Writer, false), (Outcome::Paused, 0));
    thief.wait_for('T');
    other_end.write_all(b"still open").unwrap();
    if !nix::unistd::getuid().is_root() {
        eprintln!("SKIPPED: only root can close a connection of others");
        return;
    }
    assert_eq!(ask(Role::Sender, false), (Outcome::Paused, 1));
    let error = other_end.read(&mut [0; 8]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
}

#[ignore = "another test starts it, under the name of a tool"]
#[test]
fn a_program_that_waits() {
    thread::sleep(Duration::from_secs(60));
}

#[test]
fn a_tool_that_controls_this_machine_is_known_by_its_name_even_as_a_service() {
    let dir = tempfile::tempdir().unwrap();
    let started = |name: &str| {
        // This test itself, under another name: the commands of some systems do not work under one that is not theirs.
        let program = dir.path().join(name);
        fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        let sleeper = Command::new(program)
            .args(["--ignored", "--exact", "a_program_that_waits"])
            .stdout(Stdio::null())
            .spawn();
        let sleeper = Sleeper(sleeper.unwrap());
        sleeper.wait_for('S');
        sleeper
    };
    let (tool, other) = (started("anydesk"), started("backup"));
    let mut elsewhere = Actor::for_sessions("/no.slice/");
    let mut ask = |sleeper: &Sleeper, role| {
        let ask = Ask {
            role,
            ..ask(sleeper.0.id(), false)
        };
        elsewhere.answer(&ask).outcome
    };
    assert_eq!(ask(&other, Role::Controller), Outcome::System);
    assert_eq!(ask(&tool, Role::Sender), Outcome::System);
    assert_eq!(tool.state(), 'S');
    assert_eq!(ask(&tool, Role::Controller), Outcome::Paused);
    tool.wait_for('T');
    assert_eq!(other.state(), 'S');
}

#[test]
fn what_is_gone_or_new_or_not_in_a_session_is_left_alone() {
    let sleeper = Sleeper::new();
    sleeper.wait_for('S');
    let pid = sleeper.0.id();
    let mut before = ask(pid, false);
    before.seen = Timestamp::from_unix_nanos(before.seen.as_unix_nanos() - 60_000_000_000).unwrap();
    assert_eq!(actor().answer(&before).outcome, Outcome::Another);
    let mut elsewhere = Actor::for_sessions("/no.slice/");
    assert_eq!(elsewhere.answer(&ask(pid, false)).outcome, Outcome::System);
    for first in [0, 1] {
        assert_eq!(actor().answer(&ask(first, false)).outcome, Outcome::Vital);
    }
    for nobody in [u32::MAX, 4_194_305] {
        let answer = actor().answer(&ask(nobody, false));
        assert_eq!((answer.outcome, answer.process), (Outcome::Gone, None));
    }
    assert_eq!(sleeper.state(), 'S');
}

#[test]
fn a_mistake_has_an_end() {
    let sleeper = Sleeper::new();
    sleeper.wait_for('S');
    let mut actor = actor();
    let outcomes: Vec<Outcome> = (0..18)
        .map(|_| actor.answer(&ask(sleeper.0.id(), true)).outcome)
        .collect();
    assert_eq!(outcomes[..16], [Outcome::WouldPause; 16]);
    assert_eq!(outcomes[16..], [Outcome::TooMany; 2]);
}

fn named(pid: u32, asker: u32) -> AskNamed {
    AskNamed {
        id: 10,
        pid,
        seen: Timestamp::now(),
        asker: Some(asker),
    }
}

/// The letter of the state of each process below `pid`.
fn states_below(pid: u32) -> Vec<char> {
    let state = |pid: u32| {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(") ")?.1.chars().next()
    };
    tw_os::family::below(pid)
        .into_iter()
        .filter_map(state)
        .collect()
}

#[test]
fn what_was_named_is_paused_with_all_that_it_started() {
    let me = nix::unistd::getuid().as_raw();
    let script = "sh -c 'sleep 60; :' & sleep 60; wait";
    let shell = Sleeper(Command::new("sh").args(["-c", script]).spawn().unwrap());
    let beside = Sleeper::new();
    let pid = shell.0.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    while states_below(pid) != ['S'; 3] {
        assert!(Instant::now() < deadline, "{:?}", states_below(pid));
        thread::sleep(Duration::from_millis(5));
    }
    let mut actor = actor();
    let done = actor.answer_named(&named(pid, me));
    assert_eq!((done.id, done.outcome), (10, Outcome::Paused));
    assert_eq!((done.others, done.left, done.shut_out), (3, 0, false));
    shell.wait_for('T');
    let deadline = Instant::now() + Duration::from_secs(5);
    while states_below(pid) != ['T'; 3] {
        assert!(Instant::now() < deadline, "{:?}", states_below(pid));
        thread::sleep(Duration::from_millis(5));
    }
    beside.wait_for('S');
    for pid in tw_os::family::below(pid) {
        let _ = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status();
    }
}

#[test]
fn only_its_owner_and_root_have_a_program_stopped() {
    let sleeper = Sleeper::new();
    sleeper.wait_for('S');
    let (pid, me) = (sleeper.0.id(), nix::unistd::getuid().as_raw());
    let mut actor = actor();
    let mut ask = |asker| {
        let ask = AskNamed {
            asker,
            ..named(pid, 0)
        };
        actor.answer_named(&ask).outcome
    };
    assert_eq!(ask(Some(me + 1)), Outcome::NotYours);
    // The kernel always says it here.
    assert_eq!(ask(None), Outcome::NotYours);
    assert_eq!(sleeper.state(), 'S');
    assert_eq!(ask(Some(0)), Outcome::Paused);
    sleeper.wait_for('T');
}

#[test]
fn a_ransomware_does_not_use_up_the_clicks_of_its_victim() {
    let sleeper = Sleeper::new();
    sleeper.wait_for('S');
    let (pid, me) = (sleeper.0.id(), nix::unistd::getuid().as_raw());
    let mut actor = actor();
    for _ in 0..17 {
        actor.answer(&ask(pid, true));
    }
    assert_eq!(actor.answer(&ask(pid, true)).outcome, Outcome::TooMany);
    let outcomes: Vec<Outcome> = (0..17)
        .map(|_| actor.answer_named(&named(pid, me)).outcome)
        .collect();
    assert_eq!(outcomes[..16], [Outcome::Paused; 16]);
    assert_eq!(outcomes[16], Outcome::TooMany);
}

#[test]
fn it_obeys_the_owner_of_the_folder_and_no_other_message() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("act.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let sleeper = Sleeper::new();
    sleeper.wait_for('S');

    // Others could put a socket of theirs in its place.
    fs::set_permissions(dir.path(), Permissions::from_mode(0o770)).unwrap();
    assert!(link::connect(&path).is_err());
    fs::set_permissions(dir.path(), Permissions::from_mode(0o750)).unwrap();

    let ours = link::connect(&path).unwrap();
    let (mut core, _) = listener.accept().unwrap();
    let served = thread::spawn(move || link::obey(&ours, &mut actor()));
    let mut hello = [0; 8];
    core.read_exact(&mut hello).unwrap();
    assert_eq!(hello, PREAMBLE);
    let request = Request::Stop(ask(sleeper.0.id(), false));
    act::write(&mut core, &request).unwrap();
    let Some(Reply::Stop(answer)) = act::read(&mut core).unwrap() else {
        panic!("no answer about the process");
    };
    assert_eq!(answer.outcome, Outcome::Paused);
    sleeper.wait_for('T');
    act::write(&mut core, &"kill everyone").unwrap();
    assert!(served.join().unwrap().is_err(), "it leaves");
    assert_eq!(act::read::<Reply>(&mut core).unwrap(), None);
}

#[test]
fn a_socket_held_by_another_user_is_refused() {
    if !nix::unistd::getuid().is_root() {
        eprintln!("SKIPPED, it takes root to give a folder away");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("act.sock");
    let _listener = UnixListener::bind(&path).unwrap();
    std::os::unix::fs::chown(dir.path(), Some(65534), None).unwrap();
    let error = link::connect(&path).unwrap_err();
    assert!(error.to_string().contains("another user"), "{error}");
}

#[test]
fn the_command_line_says_what_it_is() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tw-act"))
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["--version"]).stdout.starts_with(b"tw-act "));
    assert!(run(&["--help"]).status.success());
    for bad in [&["relative.sock"][..], &["--kill"], &["/a", "/b"]] {
        assert_eq!(run(bad).status.code(), Some(2), "{bad:?}");
    }
}

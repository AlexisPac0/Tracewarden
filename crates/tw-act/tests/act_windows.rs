//! `tw-act` on real processes of Windows, those of the test, through a real socket.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::io::Read as _;
use std::process::{Child, Command, Stdio};
use std::thread;

use tw_act::{Actor, link};
use tw_os::access;
use tw_os::net::UnixListener;
use tw_schema::Timestamp;
use tw_schema::act::{self, Ask, Outcome, PREAMBLE, Reply, Request, Role};

struct Sleeper(Child);

impl Sleeper {
    fn new() -> Self {
        let child = Command::new(r"C:\Windows\System32\ping.exe")
            .args(["-n", "120", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn();
        Self(child.unwrap())
    }

    fn is_running(&mut self) -> bool {
        self.0.try_wait().unwrap().is_none()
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

/// Whatever the session of the test is.
fn actor() -> Actor {
    Actor::for_sessions("")
}

#[test]
fn a_process_is_ended_and_not_in_a_simulation() {
    let mut sleeper = Sleeper::new();
    let pid = sleeper.0.id();
    let mut actor = actor();
    let would = actor.answer(&ask(pid, true));
    assert_eq!((would.id, would.outcome), (9, Outcome::WouldEnd));
    let process = would.process.unwrap();
    assert!(
        process
            .exe
            .as_str()
            .eq_ignore_ascii_case(r"C:\Windows\System32\ping.exe")
    );
    assert_eq!(process.uid, tw_os::user_id());
    assert!(sleeper.is_running(), "a simulation changes nothing");
    assert_eq!(actor.answer(&ask(pid, false)).outcome, Outcome::Ended);
    assert!(!sleeper.is_running());
    let again = actor.answer(&ask(pid, false));
    assert!(
        matches!(again.outcome, Outcome::Gone | Outcome::Failed),
        "{again:?}"
    );
}

#[test]
fn what_is_gone_or_new_or_vital_is_left_alone() {
    let mut sleeper = Sleeper::new();
    let mut before = ask(sleeper.0.id(), false);
    before.seen = Timestamp::from_unix_nanos(before.seen.as_unix_nanos() - 60_000_000_000).unwrap();
    assert_eq!(actor().answer(&before).outcome, Outcome::Another);
    assert_eq!(actor().answer(&ask(0, false)).outcome, Outcome::Vital);
    // No process has such a number: they are multiples of four.
    assert_eq!(
        actor().answer(&ask(4_000_000_001, true)).outcome,
        Outcome::Gone
    );
    assert!(sleeper.is_running());
}

#[test]
fn it_obeys_one_message_and_only_in_a_folder_that_is_closed() {
    let dir = tempfile::tempdir().unwrap();
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    let grant = Command::new(r"C:\Windows\System32\icacls.exe")
        .arg(&open)
        .args(["/grant", "*S-1-1-0:(OI)(CI)M"])
        .output();
    assert!(grant.unwrap().status.success());
    let _elsewhere = UnixListener::bind(open.join("act.sock")).unwrap();
    assert!(link::connect(&open.join("act.sock")).is_err());

    let closed = dir.path().join("closed");
    std::fs::create_dir(&closed).unwrap();
    access::make_private(&closed).unwrap();
    let listener = UnixListener::bind(closed.join("act.sock")).unwrap();
    let ours = link::connect(&closed.join("act.sock")).unwrap();
    let (mut core, _) = listener.accept().unwrap();
    let mut sleeper = Sleeper::new();
    let served = thread::spawn(move || link::obey(&ours, &mut actor()));
    let mut hello = [0; 8];
    core.read_exact(&mut hello).unwrap();
    assert_eq!(hello, PREAMBLE);
    let request = Request::Stop(ask(sleeper.0.id(), false));
    act::write(&mut core, &request).unwrap();
    let Some(Reply::Stop(answer)) = act::read(&mut core).unwrap() else {
        panic!("no answer about the process");
    };
    assert_eq!(answer.outcome, Outcome::Ended);
    assert!(!sleeper.is_running());
    act::write(&mut core, &"kill everyone").unwrap();
    assert!(served.join().unwrap().is_err(), "it leaves");
}

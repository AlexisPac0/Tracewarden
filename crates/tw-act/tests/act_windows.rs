//! `tw-act` on real processes of Windows, those of the test, through a real socket.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::io::Read as _;
use std::os::windows::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::thread;

use tw_act::{Actor, link};
use tw_os::access;
use tw_os::net::UnixListener;
use tw_schema::Timestamp;
use tw_schema::act::{self, Ask, AskNamed, Outcome, PREAMBLE, Reply, Request, Role};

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

#[ignore = "another test starts it, under another name"]
#[test]
fn a_program_that_waits() {
    thread::sleep(std::time::Duration::from_secs(120));
}

/// How many programs with this name run.
fn running(name: &str) -> usize {
    let filter = format!("IMAGENAME eq {name}");
    let list = Command::new(r"C:\Windows\System32\tasklist.exe")
        .args(["/NH", "/FO", "CSV", "/FI", &filter])
        .output()
        .unwrap();
    let list = String::from_utf8_lossy(&list.stdout).to_ascii_lowercase();
    list.matches(&name.to_ascii_lowercase()).count()
}

#[test]
fn what_was_named_is_ended_with_all_that_it_started() {
    let dir = tempfile::tempdir().unwrap();
    // This test itself, under a name of its own, to be counted.
    let name = format!("tw-named-{}.exe", std::process::id());
    let copy = dir.path().join(&name);
    std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
    let waits = format!("{} --ignored --exact a_program_that_waits", copy.display());
    // The second command line is started by the first one.
    let line = format!("/c cmd /c {waits} & {waits}");
    let mut top = Command::new(r"C:\Windows\System32\cmd.exe")
        .raw_arg(&line)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    while running(&name) == 0 {
        assert!(start.elapsed().as_secs() < 20, "it did not start");
        thread::sleep(std::time::Duration::from_millis(100));
    }
    let named = AskNamed {
        id: 10,
        pid: top.id(),
        seen: Timestamp::now(),
        asker: None,
    };
    let done = actor().answer_named(&named);
    assert_eq!((done.id, done.outcome), (10, Outcome::Ended));
    // The other command line, and what it waits for.
    assert_eq!((done.others, done.left), (2, 0), "{done:?}");
    assert!(top.try_wait().unwrap().is_some());
    assert_eq!(running(&name), 0);
    if done.shut_out {
        let kept = tw_os::network::shut_out_programs()
            .unwrap()
            .into_iter()
            .find(|kept| kept.program.as_str().ends_with(&name))
            .unwrap();
        assert!(kept.named && kept.tool.is_none());
        tw_os::network::let_in(&kept.program).unwrap();
    }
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

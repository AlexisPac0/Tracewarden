//! Our programs in a real kernel, and what they say of real starts. A plain `UnixListener` is in place of tw-core.
//!
//! They need root, and load something into the kernel of the machine they run on: they are ignored, and
//! `cargo xtask vm-test` runs them in a virtual machine. CI runs them on its own, which is thrown away.
//!
//! That machine must have the addresses 192.0.2.1, 192.0.2.2, 10.99.0.1 and 2001:db8::1: they stand for others, and nothing leaves it.

#![cfg(unix)] // A source of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufReader, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use nix::sys::memfd::{MFdFlags, memfd_create};
use tw_os::pairs::Pairs;
use tw_schema::{Body, ConnectionTarget, Process, ProcessTarget, Target, framing};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::connect::{self, Connections};
use tw_sensor::exec::{Exec, Probes, Recent, SOURCE};
use tw_sensor::store::Store;

const PATIENCE: Duration = Duration::from_secs(20);

struct Bench {
    dir: tempfile::TempDir,
    conn: BufReader<UnixStream>,
    exec: Exec,
    connections: Connections,
    client: Client,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let socket = dir.path().join("sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let client = Client::start(ClientConfig::new(socket)).unwrap();
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut conn = BufReader::new(stream);
        framing::read_preamble(&mut conn).unwrap();
        let mut probes = Probes::load().expect("the kernel takes our programs");
        let line = probes.line().expect("the kernel takes the second one too");
        assert!(probes.line().is_none());
        let recent = Recent::default();
        let exec = Exec::start(probes, None, false, None, client.sender(), recent.clone()).unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        let connections =
            Connections::start(line, recent, store, client.sender(), Pairs::default()).unwrap();
        Self {
            dir,
            conn,
            exec,
            connections,
            client,
        }
    }

    /// A program of our own at `path`, in the folder of the test. Told to list its tests, it does nothing else.
    fn program(&self, path: &str) -> PathBuf {
        let path = self.dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::copy(me(), &path).unwrap();
        path
    }

    /// The next start that `is_it`. The machine starts others.
    fn next(&mut self, is_it: impl Fn(&ProcessTarget) -> bool) -> (Process, ProcessTarget) {
        loop {
            let event = self.event();
            if let Body::Act {
                actor,
                target: Target::Process(target),
            } = event.body
            {
                assert_eq!(event.source.as_str(), SOURCE);
                if is_it(&target) {
                    return (actor, target);
                }
            }
        }
    }

    fn event(&mut self) -> tw_schema::Event {
        framing::read_frame(&mut self.conn)
            .unwrap_or_else(|error| panic!("{error}, with {:?}", self.client.stats()))
            .unwrap()
    }

    /// The next connection of a program in the folder of the test.
    fn next_way(&mut self) -> (Process, ConnectionTarget) {
        loop {
            let event = self.event();
            if let Body::Act {
                actor,
                target: Target::Connection(target),
            } = event.body
            {
                assert_eq!(event.source.as_str(), connect::SOURCE);
                if Path::new(actor.exe.as_str()).starts_with(self.dir.path()) {
                    return (actor, target);
                }
            }
        }
    }

    fn stop(self) {
        self.connections.stop();
        self.exec.stop();
        self.client.stop();
    }
}

fn me() -> PathBuf {
    std::env::current_exe().unwrap()
}

/// Runs `command` with `mark` among its arguments, to know it again.
fn run(command: &mut Command, mark: &str) {
    let status = command
        .args(["--list", mark])
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
}

fn has(mark: &str) -> impl Fn(&ProcessTarget) -> bool + '_ {
    move |target| target.argv.args().iter().any(|arg| arg.as_str() == mark)
}

#[test]
#[ignore = "loads programs into the kernel: cargo xtask vm-test"]
fn a_start_says_the_real_path_the_arguments_and_who_started_it() {
    let mut bench = Bench::new();
    let program = bench.program("a folder/é/program");
    let link = bench.dir.path().join("link");
    std::os::unix::fs::symlink(&program, &link).unwrap();
    // Gone before anyone can look: only the kernel can still say where it was.
    run(&mut Command::new(&link), "one");
    fs::remove_file(&program).unwrap();

    let (actor, target) = bench.next(has("one"));
    assert_eq!(Path::new(target.exe.as_str()), program);
    assert_eq!(target.argv.args().len(), 3);
    assert_eq!(target.argv.truncation(), None);
    assert_eq!(Path::new(actor.exe.as_str()), me());
    assert_eq!(actor.ppid, Some(std::process::id()));
    assert_eq!((actor.uid, target.start.uid), (0, Some(0)));
    let start = &target.start;
    assert!(!start.gained_root && !start.fileless && !start.own_network);
    assert_eq!((&start.script, &start.remote), (&None, &None));

    // As in a container.
    run(
        Command::new("unshare").args(["--net", me().to_str().unwrap()]),
        "alone",
    );
    let (_, target) =
        bench.next(|target| has("alone")(target) && Path::new(target.exe.as_str()) == me());
    assert!(target.start.own_network);

    let long = "x".repeat(3000);
    run(Command::new(me()).args([&long, &long]), "two");
    let (_, target) = bench.next(|target| {
        target
            .argv
            .args()
            .get(1)
            .is_some_and(|a| a.as_str() == long)
    });
    assert!(target.argv.truncation().unwrap().original_bytes() > 6000);
    bench.stop();
}

#[test]
#[ignore = "loads programs into the kernel: cargo xtask vm-test"]
fn a_script_is_told_beside_its_interpreter() {
    let mut bench = Bench::new();
    let script = bench.dir.path().join("script");
    let mut file = File::create(&script).unwrap();
    writeln!(file, "#!{}", me().display()).unwrap();
    drop(file);
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    run(&mut Command::new(&script), "three");
    let (_, target) = bench.next(has("three"));
    assert_eq!(Path::new(target.exe.as_str()), me());
    let asked = target.start.script.unwrap();
    assert_eq!(Path::new(asked.as_str()), script);
    bench.stop();
}

#[test]
#[ignore = "loads programs into the kernel: cargo xtask vm-test"]
fn a_program_that_is_only_in_memory_is_told_as_such() {
    let mut bench = Bench::new();
    let memory = memfd_create("lab", MFdFlags::empty()).unwrap();
    let mut memory = File::from(memory);
    memory.write_all(&fs::read(me()).unwrap()).unwrap();
    // The kernel runs no file that is open to be written: this one is read again through its number.
    let path = format!("/proc/{}/fd/{}", std::process::id(), memory.as_raw_fd());
    let read_only = File::open(&path).unwrap();
    drop(memory);
    let path = format!("/proc/{}/fd/{}", std::process::id(), read_only.as_raw_fd());
    run(&mut Command::new(path), "four");
    let (_, target) = bench.next(has("four"));
    assert_eq!(target.exe.as_str(), "memfd:lab");
    assert!(target.start.fileless);
    bench.stop();
}

#[test]
#[ignore = "loads programs into the kernel: cargo xtask vm-test"]
fn a_connection_as_input_or_output_is_told_with_its_other_end() {
    let mut bench = Bench::new();
    for (address, mark) in [("127.0.0.1:0", "five"), ("[::1]:0", "six")] {
        let listener = TcpListener::bind(address).unwrap();
        let there = listener.local_addr().unwrap();
        let stream = TcpStream::connect(there).unwrap();
        run(Command::new(me()).stdin(OwnedFd::from(stream)), mark);
        let (_, target) = bench.next(has(mark));
        let remote = target.start.remote.unwrap();
        assert_eq!(
            (remote.ip(), remote.port()),
            (there.ip(), Some(there.port()))
        );

        // The other way: the program writes to it.
        let stream = TcpStream::connect(there).unwrap();
        let mut command = Command::new(me());
        let command = command.stdin(Stdio::null()).stdout(OwnedFd::from(stream));
        assert!(
            command
                .args(["--list", mark, "out"])
                .status()
                .unwrap()
                .success()
        );
        let (_, target) = bench.next(has("out"));
        assert!(target.start.remote.is_some());
    }
    // A pipe or a socket of this machine is no connection.
    let (one, _other) = UnixStream::pair().unwrap();
    run(Command::new(me()).stdin(OwnedFd::from(one)), "seven");
    assert_eq!(bench.next(has("seven")).1.start.remote, None);
    bench.stop();
}

#[test]
#[ignore = "loads programs into the kernel: cargo xtask vm-test"]
fn what_gives_an_interpreter_its_program_is_told() {
    let mut bench = Bench::new();
    // It writes what it is asked, and goes nowhere.
    let curl = bench.dir.path().join("curl");
    fs::copy("/usr/bin/echo", &curl).unwrap();
    let curl = format!("{} true https://example.com/i", curl.display());
    for (line, expected) in [
        ("echo dHJ1ZQ== | base64 -d | bash".to_owned(), "base64 -d"),
        (format!("{curl} | bash -s -- nine"), curl.as_str()),
        (format!("bash <({curl})"), &curl),
    ] {
        let status = Command::new("bash").args(["-c", &line]).status().unwrap();
        assert!(status.success(), "{line}");
        let (_, target) = bench.next(|target| target.start.input.is_some());
        assert!(target.exe.as_str().ends_with("/bash"), "{target:?}");
        let input = target.start.input.unwrap();
        assert_eq!(input.text().as_str(), Some(expected), "{line}");
    }
    bench.stop();
}

#[test]
#[ignore = "loads programs into the kernel: cargo xtask vm-test"]
fn root_that_gives_its_rights_away_gains_nothing() {
    let mut bench = Bench::new();
    let program = bench.program("program");
    run(Command::new(&program).uid(1000).gid(1000), "eight");
    let (actor, target) = bench.next(has("eight"));
    assert_eq!((actor.uid, target.start.uid), (0, Some(1000)));
    assert!(!target.start.gained_root);
    bench.stop();
}

#[test]
#[ignore = "loads programs into the kernel: cargo xtask vm-test"]
fn a_burst_of_starts_is_told_whole() {
    const STARTS: usize = 500;
    let mut bench = Bench::new();
    let program = bench.program("program");
    let running: Vec<_> = (0..STARTS)
        .map(|n| {
            let mut command = Command::new(&program);
            command.args(["--list", "burst", &n.to_string()]);
            command.stdout(Stdio::null()).spawn().unwrap()
        })
        .collect();
    let mut told = BTreeSet::new();
    while told.len() < STARTS {
        let (_, target) = bench.next(has("burst"));
        told.insert(target.argv.args()[3].as_str().to_owned());
    }
    for mut child in running {
        child.wait().unwrap();
    }
    bench.stop();
}

/// Where the test below goes, when it runs in a process of its own.
const GO: &str = "TW_TEST_GO";

#[test]
#[ignore = "started by the next one"]
fn goes_out() {
    for to in std::env::var(GO).unwrap_or_default().split_whitespace() {
        TcpStream::connect(to).unwrap();
    }
}

/// Runs `program`, a copy of this file, which goes to each of `to`. `script` is its first argument.
fn go(program: &Path, folder: &Path, script: &str, to: &[&TcpListener]) {
    let to: Vec<String> = to
        .iter()
        .map(|listener| listener.local_addr().unwrap().to_string())
        .collect();
    let mut command = Command::new(program);
    let status = command
        .args([script, "goes_out", "--ignored"])
        .env(GO, to.join(" "))
        .current_dir(folder)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
#[ignore = "loads programs into the kernel: cargo xtask vm-test"]
fn a_program_that_goes_to_another_machine_is_told_once() {
    let mut bench = Bench::new();
    let there = |address: &str| {
        TcpListener::bind(address).unwrap_or_else(|error| panic!("{address}: {error}"))
    };
    let here = there("127.0.0.1:0");
    let far = there("192.0.2.1:0");
    let farther = there("192.0.2.2:0");
    let near = there("10.99.0.1:0");
    let other = there("[2001:db8::1]:0");
    let folder = bench.dir.path().to_owned();

    let program = bench.program("a folder/program");
    // The first is this machine, and the third is known by then.
    go(&program, &folder, "x", &[&here, &far, &farther, &near]);
    // Gone before anyone looks.
    fs::remove_file(&program).unwrap();
    for (listener, ip) in [(&far, "192.0.2.1"), (&near, "10.99.0.1")] {
        let (actor, way) = bench.next_way();
        assert_eq!(Path::new(actor.exe.as_str()), program);
        assert_eq!(way.program, actor.exe);
        assert_eq!((way.ip, way.is_new), (ip.parse().unwrap(), true));
        assert_eq!(way.port, listener.local_addr().unwrap().port());
        assert_eq!((actor.uid, actor.ppid), (0, Some(std::process::id())));
    }

    // What an interpreter runs is another program each time.
    let python = bench.program("bin/python3.14");
    for script in ["agent.py", "./tools/../other.py"] {
        go(&python, &folder, script, &[&other]);
        let (actor, way) = bench.next_way();
        assert_eq!(Path::new(actor.exe.as_str()), python);
        let name = Path::new(script).file_name().unwrap();
        assert_eq!(Path::new(way.program.as_str()), folder.join(name));
        assert_eq!((way.ip, way.is_new), ("2001:db8::1".parse().unwrap(), true));
    }

    // A copy of a process, which started nothing itself, and a socket for both kinds of addresses.
    let mapped = format!("[::ffff:192.0.2.1]:{}", far.local_addr().unwrap().port());
    TcpStream::connect(mapped).unwrap();
    bench.stop();
}

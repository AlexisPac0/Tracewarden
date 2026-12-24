//! The ports source, on lists written as the kernel writes them, with real sockets of this very process, and a plain
//! `UnixListener` in place of tw-core.

#![cfg(unix)] // A source of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs;
use std::io::BufReader;
use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

use tw_schema::{Body, PortTarget, Process, Protocol, Target, framing};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::ports::{Ports, PortsConfig, SOURCE, UNKNOWN};
use tw_sensor::store::Store;

const PATIENCE: Duration = Duration::from_secs(10);
const INTERVAL: Duration = Duration::from_millis(20);

/// Every address, and this machine only, as the kernel writes them.
const ALL: &str = "00000000";
const LOOPBACK: &str = "0100007F";
const NOBODY: u64 = 999_999_999_999;

struct Bench {
    dir: tempfile::TempDir,
    listener: UnixListener,
}

/// The source and what it is connected to, for one run.
struct Run {
    conn: BufReader<UnixStream>,
    ports: Ports,
    client: Client,
}

/// A socket of this process. Its kind does not matter: only its number is looked for.
struct Held(UnixDatagram);

impl Held {
    fn new() -> Self {
        Self(UnixDatagram::unbound().unwrap())
    }

    fn inode(&self) -> u64 {
        let link = fs::read_link(format!("/proc/self/fd/{}", self.0.as_raw_fd())).unwrap();
        let link = link.to_str().unwrap();
        link["socket:[".len()..link.len() - 1].parse().unwrap()
    }
}

fn tcp(address: &str, port: u16, inode: u64) -> String {
    format!(
        "   0: {address}:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1\n"
    )
}

fn udp(address: &str, port: u16, inode: u64) -> String {
    tcp(address, port, inode).replace(" 0A ", " 07 ")
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("sock")).unwrap();
        fs::create_dir(dir.path().join("net")).unwrap();
        let bench = Self { dir, listener };
        bench.write("udp", "");
        bench.write("tcp", "");
        bench
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Replaces a list in one step, or the source could see it empty.
    fn write(&self, name: &str, lines: &str) {
        let new = self.path("new");
        fs::write(
            &new,
            format!("  sl  local_address rem_address   st\n{lines}"),
        )
        .unwrap();
        fs::rename(new, self.path("net").join(name)).unwrap();
    }

    fn start(&self) -> Run {
        self.start_every(INTERVAL)
    }

    fn start_every(&self, interval: Duration) -> Run {
        let mut config = ClientConfig::new(self.path("sock"));
        config.backoff_min = Duration::from_millis(10);
        let client = Client::start(config).unwrap();
        let (stream, _) = self.listener.accept().unwrap();
        let mut conn = BufReader::new(stream);
        framing::read_preamble(&mut conn).unwrap();
        let mut config = PortsConfig::default();
        config.net = self.path("net");
        config.interval = interval;
        let store = Store::open(&self.path("state")).unwrap();
        let ports = Ports::start(config, store, client.sender()).unwrap();
        Run {
            conn,
            ports,
            client,
        }
    }
}

impl Run {
    /// Waits for the end of the first look of the first run, with nothing in the lists.
    fn after_the_first_look(self, bench: &Bench) -> Self {
        while !bench.path("state/ports.json").exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        self
    }

    fn next(&mut self, patience: Duration) -> Option<(String, Process, PortTarget)> {
        self.conn
            .get_ref()
            .set_read_timeout(Some(patience))
            .unwrap();
        let event = framing::read_frame(&mut self.conn).ok()??;
        assert_eq!(event.source.as_str(), SOURCE);
        let Body::Act {
            actor,
            target: Target::Port(port),
        } = event.body
        else {
            panic!("{event:?}");
        };
        Some((event.action.as_str().to_owned(), actor, port))
    }

    #[track_caller]
    fn expect(&mut self, action: &str, number: u16, is_new: bool) -> (Process, PortTarget) {
        let (found, actor, port) = self.next(PATIENCE).expect("a port");
        assert_eq!(
            (found.as_str(), port.number, port.is_new),
            (action, number, is_new)
        );
        (actor, port)
    }

    #[track_caller]
    fn expect_nothing(&mut self) {
        assert_eq!(self.next(Duration::from_millis(300)), None);
    }

    fn stop(self) {
        self.ports.stop();
        self.client.stop();
    }
}

#[test]
fn a_program_that_starts_to_wait_is_new_once() {
    let bench = Bench::new();
    let (web, ssh, shell) = (Held::new(), Held::new(), Held::new());
    let line = tcp(ALL, 80, web.inode());
    bench.write("tcp", &line);
    let mut run = bench.start();
    // There before the first run.
    run.expect("found", 80, false);
    let line = line + &tcp(ALL, 4444, shell.inode());
    bench.write("tcp", &line);
    let (actor, port) = run.expect("listen", 4444, true);
    let this = std::env::current_exe().unwrap();
    assert_eq!(
        (actor.pid, actor.ppid, actor.exe.as_str()),
        (
            std::process::id(),
            Some(std::os::unix::process::parent_id()),
            this.to_str().unwrap()
        )
    );
    assert_eq!(
        (port.protocol, port.address.to_string().as_str()),
        (Protocol::Tcp, "0.0.0.0")
    );
    // It closes, and opens again: known, and told a moment ago.
    bench.write("tcp", "");
    std::thread::sleep(Duration::from_millis(100));
    bench.write("tcp", &line);
    run.expect_nothing();
    run.stop();
    // While the sensor was stopped, another one opened.
    bench.write("tcp", &(line + &tcp(ALL, 22, ssh.inode())));
    let mut run = bench.start();
    run.expect("found", 80, false);
    run.expect("found", 4444, false);
    run.expect("found", 22, true);
    run.expect_nothing();
    run.stop();
}

#[test]
fn a_port_opened_to_others_is_new_even_if_this_machine_knew_it() {
    let bench = Bench::new();
    let held = Held::new();
    let mut run = bench.start().after_the_first_look(&bench);
    bench.write("tcp", &tcp(LOOPBACK, 5173, held.inode()));
    run.expect("listen", 5173, true);
    bench.write("tcp", &tcp(ALL, 5173, held.inode()));
    run.expect("listen", 5173, true);
    // The same over IPv6 is the same.
    let ipv6 = "00000000000000000000000000000000";
    bench.write("tcp6", &tcp(ipv6, 5173, held.inode()));
    run.expect_nothing();
    run.stop();
}

#[test]
fn a_port_nobody_holds_is_told_at_the_second_look() {
    let bench = Bench::new();
    bench.write("tcp", &tcp(ALL, 2049, NOBODY));
    let mut run = bench.start();
    // As it was there at the first look, it is known.
    let (actor, _) = run.expect("found", 2049, false);
    assert_eq!((actor.pid, actor.ppid, actor.uid), (0, None, 1000));
    assert_eq!(actor.exe.as_str(), UNKNOWN);
    let line = tcp(ALL, 2049, NOBODY);
    bench.write("tcp", &(line + &tcp(ALL, 31337, NOBODY + 1)));
    let (actor, _) = run.expect("listen", 31337, true);
    assert_eq!(actor.exe.as_str(), UNKNOWN);
    run.expect_nothing();
    run.stop();
}

#[test]
fn a_port_that_closes_before_the_second_look_is_not_told() {
    let bench = Bench::new();
    let second = Duration::from_secs(1);
    let mut run = bench.start_every(second).after_the_first_look(&bench);
    bench.write("tcp", &tcp(ALL, 31337, NOBODY));
    // Seen once, a second after the first look, and gone before the next.
    std::thread::sleep(second * 3 / 2);
    bench.write("tcp", "");
    std::thread::sleep(second);
    run.expect_nothing();
    run.stop();
}

#[test]
fn a_program_that_asks_a_question_does_not_wait_for_others() {
    let bench = Bench::new();
    let held = Held::new();
    let mut run = bench.start().after_the_first_look(&bench);
    bench.write("udp", &udp(ALL, 40000, held.inode()));
    run.expect_nothing();
    bench.write("udp", &udp(ALL, 5353, held.inode()));
    let (_, port) = run.expect("listen", 5353, true);
    assert_eq!(port.protocol, Protocol::Udp);
    // On TCP, a port that the system picks is told, and another of the same program is not new.
    bench.write("tcp", &tcp(ALL, 40000, held.inode()));
    run.expect("listen", 40000, true);
    bench.write("tcp", &tcp(ALL, 40001, held.inode()));
    run.expect_nothing();
    run.stop();
}

#[test]
fn a_list_that_cannot_be_read_is_not_an_empty_one() {
    let bench = Bench::new();
    let held = Held::new();
    bench.write("tcp", &tcp(ALL, 80, held.inode()));
    fs::rename(bench.path("net"), bench.path("away")).unwrap();
    let mut run = bench.start();
    run.expect_nothing();
    assert!(!bench.path("state/ports.json").exists());
    fs::rename(bench.path("away"), bench.path("net")).unwrap();
    run.expect("found", 80, false);
    run.stop();
}

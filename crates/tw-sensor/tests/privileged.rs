//! The source of programs with more rights, on a folder that looks like a machine, with a plain `UnixListener` in place
//! of tw-core. Files of whoever runs the tests stand for those of the system: `first_person` is moved.

#![cfg(unix)] // A source of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs::{self, Permissions};
use std::io::BufReader;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use tw_schema::{Body, Change, FileChange, Privilege, framing};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::privileged::{Privileged, PrivilegedConfig, SOURCE};
use tw_sensor::store::Store;

const PATIENCE: Duration = Duration::from_secs(10);
const INTERVAL: Duration = Duration::from_millis(20);
const NEVER: Duration = Duration::from_secs(3600);

/// A machine of one disk, and two where rights do not count.
const MOUNTS: &str = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:9 / /mnt/usb rw,nosuid - ext4 /dev/sdb1 rw\n3 1 0:8 / /dev/shm rw,nosuid - tmpfs tmpfs rw\n";

struct Bench {
    dir: tempfile::TempDir,
    listener: UnixListener,
    config: PrivilegedConfig,
}

struct Run {
    conn: BufReader<UnixStream>,
    source: Privileged,
    client: Client,
}

impl Bench {
    /// With `sudo`, and everything gone through each time.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("sock")).unwrap();
        fs::write(dir.path().join("mounts"), MOUNTS).unwrap();
        let mut config = PrivilegedConfig::default();
        config.root = dir.path().join("root");
        config.mounts = dir.path().join("mounts");
        (config.usual, config.all) = (INTERVAL, Duration::ZERO);
        (config.settle, config.pause) = (Duration::ZERO, Duration::ZERO);
        config.first_person = u32::MAX;
        let bench = Self {
            dir,
            listener,
            config,
        };
        bench.write("/usr/bin/sudo", "sudo", 0o4755);
        bench.write("/usr/bin/bash", "bash", 0o755);
        bench
    }

    fn path(&self, path: &str) -> PathBuf {
        self.config.root.join(path.trim_start_matches('/'))
    }

    /// Puts a file in place in one step.
    fn write(&self, path: &str, text: &str, mode: u32) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let new = self.dir.path().join("new");
        fs::write(&new, text).unwrap();
        fs::set_permissions(&new, Permissions::from_mode(mode)).unwrap();
        fs::rename(new, path).unwrap();
    }

    fn chmod(&self, path: &str, mode: u32) {
        fs::set_permissions(self.path(path), Permissions::from_mode(mode)).unwrap();
    }

    fn start(&self) -> Run {
        let mut config = ClientConfig::new(self.dir.path().join("sock"));
        config.backoff_min = Duration::from_millis(10);
        let client = Client::start(config).unwrap();
        let (stream, _) = self.listener.accept().unwrap();
        let mut conn = BufReader::new(stream);
        framing::read_preamble(&mut conn).unwrap();
        let store = Store::open(&self.dir.path().join("state")).unwrap();
        let source = Privileged::start(self.config.clone(), store, client.sender()).unwrap();
        Run {
            conn,
            source,
            client,
        }
    }

    /// The same, once everything there is known.
    fn start_known(&self) -> Run {
        let run = self.start();
        let start = Instant::now();
        while !self.dir.path().join("state/privileged.json").exists() {
            assert!(start.elapsed() < PATIENCE);
            std::thread::sleep(Duration::from_millis(5));
        }
        run
    }
}

impl Run {
    fn next(&mut self, patience: Duration) -> Option<(String, FileChange)> {
        self.conn
            .get_ref()
            .set_read_timeout(Some(patience))
            .unwrap();
        let event = framing::read_frame(&mut self.conn).ok()??;
        assert_eq!(event.source.as_str(), SOURCE);
        let Body::FileChange(file) = event.body else {
            panic!("{event:?}");
        };
        Some((event.action.as_str().to_owned(), file))
    }

    #[track_caller]
    fn expect(&mut self, action: &str, path: &str, privilege: Privilege) -> Change {
        let (found, file) = self.next(PATIENCE).expect("a program");
        assert_eq!(
            (found.as_str(), file.path.as_str(), file.privilege),
            (action, path, Some(privilege))
        );
        file.change
    }

    #[track_caller]
    fn expect_nothing(&mut self) {
        assert_eq!(self.next(Duration::from_millis(300)), None);
    }

    fn stop(self) {
        self.source.stop();
        self.client.stop();
    }
}

#[test]
fn a_program_that_gets_more_rights_is_told_once_wherever_it_is() {
    let bench = Bench::new();
    let mut run = bench.start_known();
    run.expect_nothing();
    // The oldest trick: a shell that runs as root.
    bench.write("/home/a/.cache/deep/er/.x", "bash", 0o4755);
    let change = run.expect("create", "/home/a/.cache/deep/er/.x", Privilege::Setuid);
    let after = change.after().unwrap();
    assert_eq!((after.mode.bits(), after.size), (0o4755, 4));
    assert!(after.sha256.is_some());
    // A file that was there, without them.
    bench.chmod("/usr/bin/bash", 0o2755);
    run.expect("create", "/usr/bin/bash", Privilege::Setgid);
    // More again: the same as the first, which was told, and not known from the start.
    bench.chmod("/usr/bin/bash", 0o4755);
    run.expect("create", "/usr/bin/bash", Privilege::Setuid);
    run.expect_nothing();
    run.stop();
    // While nobody looked.
    bench.write("/srv/y", "y", 0o4711);
    let mut run = bench.start();
    run.expect("create", "/srv/y", Privilege::Setuid);
    run.expect_nothing();
    run.stop();
}

#[test]
fn an_update_is_not_new_and_neither_is_a_copy() {
    let bench = Bench::new();
    let mut run = bench.start_known();
    bench.write("/.snapshots/1/usr/bin/sudo", "sudo", 0o4755);
    run.expect_nothing();
    bench.write("/usr/bin/sudo", "sudo 2", 0o4755);
    let change = run.expect("modify", "/usr/bin/sudo", Privilege::Setuid);
    assert_eq!(change.before().map(|state| state.size), Some(4));
    // The same content, for more people.
    bench.write("/usr/bin/copy", "sudo 2", 0o4777);
    run.expect("create", "/usr/bin/copy", Privilege::Setuid);
    run.expect_nothing();
    run.stop();
}

#[test]
fn one_that_lost_its_rights_is_new_when_it_gets_them_back() {
    let bench = Bench::new();
    let mut run = bench.start_known();
    bench.chmod("/usr/bin/sudo", 0o755);
    std::thread::sleep(Duration::from_millis(200));
    bench.chmod("/usr/bin/sudo", 0o4755);
    run.expect("create", "/usr/bin/sudo", Privilege::Setuid);
    // A disk that is not plugged takes its folders away: nothing is forgotten.
    bench.write("/data/bin/z", "z", 0o4755);
    run.expect("create", "/data/bin/z", Privilege::Setuid);
    let (here, away) = (bench.path("/data/bin"), bench.dir.path().join("away"));
    fs::rename(&here, &away).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    fs::rename(&away, &here).unwrap();
    run.expect_nothing();
    run.stop();
}

#[test]
fn what_gives_nothing_is_left_out() {
    let bench = Bench::new();
    let mut run = bench.start_known();
    // It cannot be run; the bit means something else; it does not count there.
    bench.write("/opt/data", "x", 0o4644);
    bench.write("/opt/locked", "x", 0o2745);
    bench.write("/mnt/usb/x", "x", 0o4755);
    // Neither a folder nor a link is a program.
    fs::create_dir(bench.path("/opt/shared")).unwrap();
    bench.chmod("/opt/shared", 0o2775);
    fs::create_dir(bench.dir.path().join("outside")).unwrap();
    let outside = bench.dir.path().join("outside/x");
    fs::write(&outside, "x").unwrap();
    fs::set_permissions(&outside, Permissions::from_mode(0o4755)).unwrap();
    symlink(&outside, bench.path("/opt/link")).unwrap();
    symlink(outside.parent().unwrap(), bench.path("/opt/folder")).unwrap();
    run.expect_nothing();
    run.stop();
}

#[test]
fn the_usual_folders_are_looked_at_more_often_than_the_rest() {
    let mut bench = Bench::new();
    bench.config.all = NEVER;
    bench.write("/etc/passwd", "a:x:1000:1000::/home/a:/bin/sh\n", 0o644);
    let mut run = bench.start_known();
    bench.write("/var/lib/deep/er/x", "far", 0o4755);
    bench.write("/dev/shm/x", "it does not count there", 0o4755);
    bench.write("/usr/bin/x", "usual", 0o4755);
    run.expect("create", "/usr/bin/x", Privilege::Setuid);
    bench.write("/home/a/bin/x", "home", 0o4755);
    run.expect("create", "/home/a/bin/x", Privilege::Setuid);
    bench.write("/tmp/1/2/x", "tmp", 0o4755);
    run.expect("create", "/tmp/1/2/x", Privilege::Setuid);
    run.expect_nothing();
    run.stop();
    // At the next start, everything.
    let mut run = bench.start();
    run.expect("create", "/var/lib/deep/er/x", Privilege::Setuid);
    run.stop();
}

#[test]
fn a_folder_that_only_root_enters_gives_nothing_until_it_opens() {
    if !nix::unistd::geteuid().is_root() {
        eprintln!("SKIPPED, it takes a folder of root");
        return;
    }
    let bench = Bench::new();
    bench.write("/var/lib/docker/x/su", "su", 0o4755);
    bench.chmod("/var/lib/docker", 0o710);
    let mut run = bench.start_known();
    run.expect_nothing();
    bench.chmod("/var/lib/docker", 0o711);
    run.expect("create", "/var/lib/docker/x/su", Privilege::Setuid);
    run.stop();
}

#[test]
fn capabilities_count_too() {
    let bench = Bench::new();
    let mut run = bench.start_known();
    bench.write("/usr/bin/python3", "python", 0o755);
    let set = Command::new("setcap")
        .arg("cap_setuid+ep")
        .arg(bench.path("/usr/bin/python3"))
        .status();
    if !set.is_ok_and(|status| status.success()) {
        eprintln!("SKIPPED, it takes root and setcap");
        return;
    }
    run.expect("create", "/usr/bin/python3", Privilege::Capabilities);
    run.stop();
}

#[test]
fn a_program_hidden_too_deep_for_its_path_is_told_by_its_end() {
    let bench = Bench::new();
    let mut run = bench.start_known();
    // One level at a time, as the whole path is longer than the kernel takes.
    let code = "import os,sys\nos.chdir(sys.argv[1])\nfor i in range(30):\n    os.mkdir('d'*200); os.chdir('d'*200)\nopen('x','w').write('deep'); os.chmod('x',0o4755)";
    let made = Command::new("python3")
        .args(["-c", code])
        .arg(bench.path("/"))
        .status();
    assert!(made.unwrap().success());
    let (_, file) = run.next(PATIENCE).expect("a program");
    let path = file.path.as_str();
    assert!(path.starts_with('…') && path.ends_with("ddd/x"), "{path}");
    run.stop();
}

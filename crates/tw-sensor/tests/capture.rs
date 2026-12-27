//! The capture source with the real kernel, on devices made for the test: `/dev/null` under the name of a
//! webcam. It takes the rights of an administrator: without them, each test says that it was skipped.

#![cfg(unix)] // A source of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::Duration;

use nix::sys::stat::{Mode, SFlag, makedev, mknod};
use tw_schema::{Body, Process, Secret, Target, framing};
use tw_sensor::capture::{ACTION, Capture, CaptureConfig, Lines, SOURCE};
use tw_sensor::client::{Client, ClientConfig};

const PATIENCE: Duration = Duration::from_secs(10);

/// What the kernel says of the keys of a keyboard.
const KEYBOARD: &str = "402000007 ff803078f800d001 feffffdfffcfffff fffffffffffffffe";

struct Bench {
    dir: tempfile::TempDir,
    client: Client,
    conn: BufReader<UnixStream>,
    capture: Option<Capture>,
}

impl Bench {
    /// Two webcams, a sound card, and what is beside them. `None` without the right to.
    fn new(quiet: Duration) -> Option<Self> {
        let lines = match Lines::open() {
            Ok(lines) => lines,
            Err(error) => {
                eprintln!("SKIPPED, it takes CAP_SYS_ADMIN: {error}");
                return None;
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("sock")).unwrap();
        let mut config = ClientConfig::new(dir.path().join("sock"));
        config.backoff_min = Duration::from_millis(10);
        let client = Client::start(config).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let mut conn = BufReader::new(stream);
        framing::read_preamble(&mut conn).unwrap();
        let sender = client.sender();
        let mut bench = Self {
            dir,
            client,
            conn,
            capture: None,
        };
        fs::create_dir(bench.path("snd")).unwrap();
        fs::create_dir(bench.path("input")).unwrap();
        for name in [
            "video0",
            "video12",
            "videos",
            "video",
            "null",
            "snd/pcmC0D0c",
            "snd/pcmC0D0p",
            "snd/controlC0",
            "input/event0",
            "input/event1",
            "input/event2",
            "input/mice",
            "hidraw0",
            "hidraw1",
        ] {
            bench.make(name);
        }
        // As a power button, a keyboard and a mouse of a real machine.
        let mouse = "1f0000 0 0 0 0";
        bench.says("class/input/event0/device", "8000 10000000000000 0");
        bench.says("class/input/event1/device", KEYBOARD);
        bench.says("class/input/event2/device", mouse);
        bench.says("class/hidraw/hidraw0/device/input/input7", mouse);
        bench.says("class/hidraw/hidraw1/device/input/input8", mouse);
        bench.says("class/hidraw/hidraw1/device/input/input9", KEYBOARD);
        fs::write(bench.path("video3"), "a file, not a device").unwrap();
        let mut config = CaptureConfig::default();
        config.devices = bench.path("");
        config.system = bench.path("sys");
        config.interval = Duration::from_millis(100);
        config.quiet = quiet;
        config.glance = Duration::from_millis(100);
        bench.capture = Some(Capture::start(config, lines, sender).unwrap());
        std::thread::sleep(Duration::from_millis(300));
        Some(bench)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The keys that the kernel says an input has.
    fn says(&self, input: &str, keys: &str) {
        let folder = self.path("sys").join(input).join("capabilities");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("key"), format!("{keys}\n")).unwrap();
    }

    fn make(&self, name: &str) {
        // The numbers of /dev/null.
        mknod(
            &self.path(name),
            SFlag::S_IFCHR,
            Mode::S_IRUSR | Mode::S_IWUSR,
            makedev(1, 3),
        )
        .unwrap();
    }

    /// A program that opens a device and keeps it for a third of a second, as to take a picture.
    fn film(&self, name: &str) -> Child {
        let code = "import sys, time; f = open(sys.argv[1]); time.sleep(0.3)";
        Command::new("python3")
            .args(["-c", code])
            .arg(self.path(name))
            .spawn()
            .unwrap()
    }

    fn next(&mut self, patience: Duration) -> Option<(Process, Secret, String)> {
        self.conn
            .get_ref()
            .set_read_timeout(Some(patience))
            .unwrap();
        let event = framing::read_frame(&mut self.conn).ok()??;
        assert_eq!(
            (event.source.as_str(), event.action.as_str()),
            (SOURCE, ACTION)
        );
        let Body::Act {
            actor,
            target: Target::File(file),
        } = event.body
        else {
            panic!("{event:?}");
        };
        Some((actor, file.secret.unwrap(), file.path.as_str().to_owned()))
    }

    #[track_caller]
    fn expect(&mut self, name: &str, kind: Secret) -> Process {
        let (who, found, path) = self.next(PATIENCE).expect("an opening");
        assert_eq!((found, PathBuf::from(path)), (kind, self.path(name)));
        who
    }

    #[track_caller]
    fn expect_nothing(&mut self) {
        assert_eq!(self.next(Duration::from_millis(500)), None);
    }
}

#[test]
fn whoever_takes_a_picture_or_records_is_named() {
    let Some(mut bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    for (name, kind) in [
        ("video12", Secret::Camera),
        ("snd/pcmC0D0c", Secret::Microphone),
        ("video0", Secret::Camera),
        ("input/event1", Secret::Keyboard),
        ("hidraw1", Secret::Keyboard),
    ] {
        let mut child = bench.film(name);
        let who = bench.expect(name, kind);
        assert_eq!((who.pid, who.ppid), (child.id(), Some(std::process::id())));
        let python = who.exe.as_str();
        assert!(python.contains("/python3"), "{python}");
        assert!(!python.starts_with("/proc/"), "{python}");
        child.wait().unwrap();
    }
    // To play a sound, to change the volume, what only looks like a webcam, and what has keys and cannot type.
    for name in [
        "snd/pcmC0D0p",
        "snd/controlC0",
        "videos",
        "video",
        "video3",
        "null",
        "input/event0",
        "input/event2",
        "input/mice",
        "hidraw0",
    ] {
        bench.film(name).wait().unwrap();
    }
    bench.expect_nothing();
}

#[test]
fn a_keyboard_that_is_closed_at_once_is_not_listened_to_unless_it_is_opened_again_and_again() {
    let Some(mut bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    let mut open = |times: u32| {
        let code = "import sys, time\nfor _ in range(int(sys.argv[2])): open(sys.argv[1]).close(); time.sleep(0.02)\ntime.sleep(0.3)";
        let status = Command::new("python3")
            .args(["-c", code])
            .args([bench.path("input/event1"), times.to_string().into()])
            .status();
        assert!(status.unwrap().success());
        bench
            .next(Duration::from_millis(500))
            .map(|(_, kind, _)| kind)
    };
    // To know what it is, as udev does.
    assert_eq!(open(1), None);
    assert_eq!(open(10), Some(Secret::Keyboard));
}

#[test]
fn the_program_that_a_shell_opened_the_keyboard_for_is_named() {
    let Some(mut bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    // The shell has it open for a moment, then is `sleep`.
    let status = Command::new("bash")
        .args(["-c", "exec < \"$0\"; read -t 0.05 x; exec sleep 0.4"])
        .arg(bench.path("input/event1"))
        .status();
    assert!(status.unwrap().success());
    let who = bench.expect("input/event1", Secret::Keyboard);
    assert!(who.exe.as_str().ends_with("/sleep") || who.exe.as_str().ends_with("/coreutils"));
}

#[test]
fn whoever_listened_to_the_keyboard_before_is_named_too() {
    let Some(mut bench) = Bench::new(Duration::from_secs(3600)) else {
        return;
    };
    bench.capture.take().unwrap().stop();
    let code =
        "import sys, time; f = open(sys.argv[1]); print(); sys.stdout.flush(); time.sleep(30)";
    let start = |name: &str| {
        let mut child = Command::new("python3")
            .args(["-c", code])
            .arg(bench.path(name))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let out = child.stdout.take().unwrap();
        BufReader::new(out).read_line(&mut line).unwrap();
        child
    };
    // A webcam that is open is told when it is opened: the sensor may start again during a call.
    let mut children = [start("input/event1"), start("video0")];
    let mut config = CaptureConfig::default();
    config.devices = bench.path("");
    config.system = bench.path("sys");
    let sender = bench.client.sender();
    bench.capture = Some(Capture::start(config, Lines::open().unwrap(), sender).unwrap());
    let who = bench.expect("input/event1", Secret::Keyboard);
    assert_eq!(who.pid, children[0].id());
    bench.expect_nothing();
    for child in &mut children {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

#[test]
fn a_webcam_plugged_later_or_again_is_watched_too() {
    let Some(mut bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    fs::remove_file(bench.path("video0")).unwrap();
    bench.make("video5");
    std::thread::sleep(Duration::from_millis(300));
    bench.make("video0");
    std::thread::sleep(Duration::from_millis(300));
    // Between two searches: the name never went away, the device did.
    bench.make("new");
    fs::rename(bench.path("new"), bench.path("video12")).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    for name in ["video5", "video0", "video12"] {
        bench.film(name).wait().unwrap();
        bench.expect(name, Secret::Camera);
    }
    bench.capture.take().unwrap().stop();
    bench.film("video0").wait().unwrap();
    bench.expect_nothing();
}

#[test]
fn the_same_program_is_told_once_for_all_webcams_and_once_for_the_microphone() {
    let Some(mut bench) = Bench::new(Duration::from_secs(3600)) else {
        return;
    };
    // As a browser that looks at each webcam to list them.
    bench.film("video0").wait().unwrap();
    bench.expect("video0", Secret::Camera);
    bench.film("video12").wait().unwrap();
    bench.expect_nothing();
    bench.film("snd/pcmC0D0c").wait().unwrap();
    bench.expect("snd/pcmC0D0c", Secret::Microphone);
}

#[test]
fn a_program_that_has_both_open_is_told_with_the_right_device() {
    let Some(mut bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    let code = "import sys, time; a = open(sys.argv[1]); time.sleep(0.3); b = open(sys.argv[2]); time.sleep(0.3)";
    let mut child = Command::new("python3")
        .args(["-c", code])
        .args([bench.path("snd/pcmC0D0c"), bench.path("video12")])
        .spawn()
        .unwrap();
    bench.expect("snd/pcmC0D0c", Secret::Microphone);
    bench.expect("video12", Secret::Camera);
    child.wait().unwrap();
}

#[test]
fn without_the_right_the_lines_are_refused_rather_than_silent_about_who() {
    if !nix::unistd::geteuid().is_root() {
        assert!(Lines::open().is_err());
        return;
    }
    // As nobody, in another process: the rights of this one are those of every test.
    let status = Command::new("setpriv")
        .args(["--reuid=65534", "--regid=65534", "--clear-groups", "--"])
        .arg("/proc/self/fd/0")
        .args([
            "--exact",
            "without_the_right_the_lines_are_refused_rather_than_silent_about_who",
        ])
        .stdin(fs::File::open(std::env::current_exe().unwrap()).unwrap())
        .status()
        .unwrap();
    assert!(status.success());
}

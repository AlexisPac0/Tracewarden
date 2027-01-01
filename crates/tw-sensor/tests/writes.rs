//! The writes source with the real kernel, on files made for the test. It takes the rights of an administrator: without
//! them, each test says that it was skipped.

#![cfg(unix)] // A source of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs;
use std::io::{BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use tw_schema::{Body, Process, Target, framing};
use tw_sensor::arrivals::Arrivals;
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::exec::{Recent, UNKNOWN};
use tw_sensor::skills::Skills;
use tw_sensor::writes::{ACTION, Closings, SOURCE, Writes, WritesConfig};

struct Bench {
    dir: tempfile::TempDir,
    _client: Client,
    conn: BufReader<UnixStream>,
    _writes: Writes,
    _skills: Skills,
}

impl Bench {
    /// Watches the file system of a new folder. `None` without the right to.
    fn new() -> Option<Self> {
        Self::on(&[])
    }

    /// The same, with those of `others` too.
    fn on(others: &[PathBuf]) -> Option<Self> {
        // Not in `/tmp`, which can be in memory only.
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let closings = match Closings::open(&[&[dir.path().to_owned()], others].concat()) {
            Ok(closings) => closings,
            Err(error) => {
                eprintln!("SKIPPED, it takes CAP_SYS_ADMIN: {error}");
                return None;
            }
        };
        let listener = UnixListener::bind(dir.path().join("sock")).unwrap();
        let mut config = ClientConfig::new(dir.path().join("sock"));
        config.backoff_min = Duration::from_millis(10);
        let client = Client::start(config).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let mut conn = BufReader::new(stream);
        framing::read_preamble(&mut conn).unwrap();
        let recent = Recent::default();
        let sender = client.sender();
        let skills = Skills::start(Vec::new(), client.sender()).unwrap();
        let arrivals = Arrivals {
            skills: Some(skills.teller()),
            packages: None,
        };
        let writes =
            Writes::start(WritesConfig::default(), closings, recent, arrivals, sender).unwrap();
        Some(Self {
            dir,
            _client: client,
            conn,
            _writes: writes,
            _skills: skills,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The next file of this test that is told, and who wrote it. The others are those of the rest of the machine.
    fn next(&mut self, patience: Duration) -> Option<(Process, String)> {
        self.conn
            .get_ref()
            .set_read_timeout(Some(patience))
            .unwrap();
        loop {
            let event = framing::read_frame(&mut self.conn).ok()??;
            // Whoever installs a skill on this machine meanwhile.
            if event.source.as_str() == tw_sensor::skills::SOURCE {
                continue;
            }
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
            assert!(file.scrambled && file.secret.is_none());
            let folder = fs::canonicalize(self.dir.path()).unwrap();
            if let Some(name) = file.path.as_str().strip_prefix(folder.to_str().unwrap()) {
                return Some((actor, name[1..].to_owned()));
            }
        }
    }

    #[track_caller]
    fn expect(&mut self, name: &str) -> Process {
        let (who, found) = self.next(Duration::from_secs(10)).expect("a file");
        assert_eq!(found, name);
        who
    }
}

/// Noise that does not begin as a known format, which it does once in 1700 times.
fn noise(size: usize) -> Vec<u8> {
    let mut bytes = vec![0; size];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes[0] = b'x';
    bytes
}

#[test]
fn a_file_turned_to_noise_is_told_and_no_other() {
    let Some(mut bench) = Bench::new() else {
        return;
    };
    let python = Command::new("python3").arg("--version").output();
    let _ = python.expect("python3, for a program that lasts");
    let text = "All that we see or seem.\n".repeat(400);
    let jpeg = [&b"\xff\xd8\xff\xe0"[..], &noise(8000)].concat();
    for (name, content) in [
        ("notes.txt", text.as_bytes()),
        ("photo.jpg", &jpeg),
        ("noise", &noise(8000)),
        ("small.txt", &noise(100)),
        ("app.js.br", &noise(8000)),
    ] {
        // By another process: the sensor never looks at what it writes, and here we are the sensor.
        fs::write(bench.path("source"), content).unwrap();
        let status = Command::new("cp")
            .arg(bench.path("source"))
            .arg(bench.path(name))
            .status();
        assert!(status.unwrap().success());
    }
    assert_eq!(bench.next(Duration::from_millis(300)), None);
    // In place, then under another name: both by a program that is still there.
    let script = "import os, sys, time\n\
                  for name in sys.argv[1:]:\n\
                  \x20 f = open(name, 'r+b'); f.write(b'x' + os.urandom(4999)); f.close()\n\
                  os.rename(sys.argv[1], sys.argv[1] + '.locked')\n\
                  open('new.pdf.locked', 'wb').write(b'x' + os.urandom(4999))\n\
                  sys.stdout.write('done'); sys.stdout.flush(); time.sleep(2)\n";
    let mut child = Command::new("python3")
        .args(["-c", script, "notes.txt", "photo.jpg"])
        .current_dir(bench.dir.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut told = Vec::new();
    for _ in 0..3 {
        let (who, name) = bench.next(Duration::from_secs(10)).expect("a file");
        assert_eq!((who.pid, who.ppid), (child.id(), Some(std::process::id())));
        assert_eq!(who.uid, nix::unistd::getuid().as_raw());
        assert!(who.exe.as_str().contains("/python3"), "{who:?}");
        told.push(name);
    }
    // The name is the one of the moment it is looked at.
    assert!(told[0].starts_with("notes.txt"), "{told:?}");
    assert_eq!(told[1..], ["photo.jpg", "new.pdf.locked"]);
    child.wait().unwrap();
    assert_eq!(bench.next(Duration::from_millis(300)), None);
}

#[test]
fn a_program_that_is_gone_leaves_at_least_whose_file_it_is() {
    let Some(mut bench) = Bench::new() else {
        return;
    };
    fs::write(bench.path("source"), noise(5000)).unwrap();
    // `cat` opens nothing for writing: the shell does, and the last to close it is `cat`, which ends right after.
    for number in 0..20 {
        let name = format!("{number}.txt");
        let command = format!("cat source > {name}");
        let status = Command::new("sh")
            .args(["-c", &command])
            .current_dir(bench.dir.path())
            .status();
        assert!(status.unwrap().success());
        let who = bench.expect(&name);
        assert_eq!(who.uid, nix::unistd::getuid().as_raw());
        let exe = who.exe.as_str();
        assert!(exe == UNKNOWN || exe.starts_with('/'), "{who:?}");
    }
}

/// An installer that is gone by the time the skill is whole is still who brought it.
#[test]
fn the_text_of_a_skill_is_handed_over_with_who_wrote_it() {
    // Those in a temporary folder wait to be put somewhere.
    let place = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let Some(mut bench) = Bench::on(&[place.path().to_owned()]) else {
        return;
    };
    let command = "mkdir -p x/scripts && cp /etc/hostname x/scripts/run.sh && cp /etc/hostname x/SKILL.md && cp /etc/hostname x/README.md";
    let status = Command::new("sh")
        .args(["-c", command])
        .current_dir(place.path())
        .status();
    assert!(status.unwrap().success());
    let folder = place.path().canonicalize().unwrap().join("x");
    bench
        .conn
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut sent = Vec::new();
    while sent.last().is_none_or(|(action, _)| action != "end") {
        let event = framing::read_frame(&mut bench.conn).unwrap().unwrap();
        if event.source.as_str() != tw_sensor::skills::SOURCE {
            continue;
        }
        let said = match &event.body {
            Body::Act {
                actor,
                target: Target::File(file),
            } => {
                assert_eq!(Path::new(file.path.as_str()), folder.join("SKILL.md"));
                assert_eq!(actor.uid, nix::unistd::getuid().as_raw());
                String::new()
            }
            Body::Log(log) => String::from_utf8_lossy(log.record().as_bytes()).into_owned(),
            body => panic!("{body:?}"),
        };
        sent.push((event.action.as_str().to_owned(), said));
    }
    let host = fs::read_to_string("/etc/hostname").unwrap();
    let names: Vec<(&str, &str)> = sent
        .iter()
        .map(|(action, said)| (action.as_str(), said.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("arrive", ""),
            ("file", "SKILL.md"),
            ("more", &host),
            ("file", "README.md"),
            ("more", &host),
            ("file", "scripts/run.sh"),
            ("more", &host),
            ("end", "end"),
        ]
    );
}

#[test]
fn a_user_is_told_many_files_but_not_all_of_a_flood() {
    let Some(mut bench) = Bench::new() else {
        return;
    };
    let content = noise(5000);
    for number in 0..200 {
        let mut file = fs::File::create(bench.path(&format!("{number}.pdf"))).unwrap();
        file.write_all(&content).unwrap();
    }
    // We are the one who writes, and the sensor never tells of itself: another process has to.
    assert_eq!(bench.next(Duration::from_millis(300)), None);
    let command = "for i in $(seq 400); do cat 0.pdf > copy-$i.pdf; done";
    let status = Command::new("sh")
        .args(["-c", command])
        .current_dir(bench.dir.path())
        .status();
    assert!(status.unwrap().success());
    let mut count = 0;
    while bench.next(Duration::from_millis(500)).is_some() {
        count += 1;
    }
    // The reserve, and what it grew by meanwhile.
    assert!((200..400).contains(&count), "{count}");
}

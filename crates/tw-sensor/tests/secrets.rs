//! The secrets source with the real kernel, on homes made for the test. It takes the rights of an administrator:
//! without them, each test says that it was skipped.

#![cfg(unix)] // A source of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs::{self, File};
use std::io::BufReader;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use tw_os::pairs::Pairs;
use tw_schema::{Body, Event, EventId, FilePath, Process, Secret, Target, framing};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::secrets::{ACTION, Gate, SOURCE, Secrets, SecretsConfig};

const PATIENCE: Duration = Duration::from_secs(10);

struct Bench {
    dir: tempfile::TempDir,
    client: Client,
    conn: BufReader<UnixStream>,
    secrets: Option<Secrets>,
    pairs: Pairs,
}

impl Bench {
    /// Watches a home with a key and a browser. `None` without the right to.
    fn new(quiet: Duration) -> Option<Self> {
        let gate = match Gate::open() {
            Ok(gate) => gate,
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
        let mut bench = Self {
            dir,
            client,
            conn,
            secrets: None,
            pairs: Pairs::default(),
        };
        fs::create_dir_all(bench.path("etc")).unwrap();
        fs::write(bench.path("etc/passwd"), "a:x:1000:1000::/home/a:/bin/sh\n").unwrap();
        for file in [KEY, LOGINS, TOKEN] {
            fs::create_dir_all(bench.path(file).parent().unwrap()).unwrap();
            fs::write(bench.path(file), "secret").unwrap();
        }
        fs::write(bench.path("home/a/.ssh/config"), "").unwrap();
        let mut config = SecretsConfig::default();
        config.root = bench.path("");
        config.interval = Duration::from_millis(100);
        config.quiet = quiet;
        let pairs = bench.pairs.clone();
        let secrets = Secrets::start(config, gate, bench.client.sender(), pairs);
        bench.secrets = Some(secrets.unwrap());
        // Until the first is seen, nothing is watched yet.
        bench.wait(Duration::from_millis(100));
        let deadline = Instant::now() + PATIENCE;
        while bench.next().is_none() {
            assert!(Instant::now() < deadline, "nothing is ever watched");
            bench.cat("home/a/.ssh/id_first");
            fs::write(bench.path("home/a/.ssh/id_first"), "").unwrap();
        }
        fs::remove_file(bench.path("home/a/.ssh/id_first")).unwrap();
        while bench.next().is_some() {}
        Some(bench)
    }

    fn path(&self, path: &str) -> PathBuf {
        self.dir.path().join("root").join(path)
    }

    fn wait(&self, patience: Duration) {
        self.conn
            .get_ref()
            .set_read_timeout(Some(patience))
            .unwrap();
    }

    fn cat(&self, path: &str) {
        let output = Command::new("cat").arg(self.path(path)).output().unwrap();
        drop(output);
    }

    /// The next opening told: who, what kind of secret, and its path without the root of the test.
    fn next(&mut self) -> Option<(Process, Secret, String)> {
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
    fn expect(&mut self, secret: Secret, path: &str) -> Process {
        self.wait(PATIENCE);
        let (who, found, at) = self.next().expect("an opening");
        assert_eq!((found, at.as_str()), (secret, format!("/{path}").as_str()));
        who
    }

    #[track_caller]
    fn expect_nothing(&mut self) {
        self.wait(Duration::from_millis(300));
        assert_eq!(self.next(), None);
    }
}

const KEY: &str = "home/a/.ssh/id_ed25519";
const LOGINS: &str = "home/a/.mozilla/firefox/x.default/logins.json";
const TOKEN: &str = "home/a/.npmrc";

#[test]
fn a_reader_is_named_however_short_its_life() {
    let Some(mut bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    let cat = fs::canonicalize("/usr/bin/cat").unwrap();
    for _ in 0..50 {
        let child = Command::new("cat")
            .arg(bench.path(KEY))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        child.wait_with_output().unwrap();
        let who = bench.expect(Secret::SshKey, KEY);
        assert_eq!(who.exe.as_str(), cat.to_str().unwrap());
        assert_eq!((who.pid, who.ppid), (pid, Some(std::process::id())));
        assert_eq!(who.uid, nix::unistd::getuid().as_raw());
    }
    bench.cat(LOGINS);
    bench.expect(Secret::Browser, LOGINS);
    bench.cat(TOKEN);
    bench.expect(Secret::PackageToken, TOKEN);
    // What is beside is nobody's business, and neither is what this process opens itself: here, the test.
    bench.cat("home/a/.ssh/config");
    File::open(bench.path(KEY)).unwrap();
    bench.expect_nothing();
}

#[test]
fn a_secret_is_known_under_another_name_and_so_is_the_one_that_takes_its_place() {
    let Some(mut bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    // A hard link, out of the folder.
    fs::hard_link(bench.path(KEY), bench.path("home/a/notes")).unwrap();
    bench.cat("home/a/notes");
    bench.expect(Secret::SshKey, KEY);
    // As a browser does to save: a new file under the old name.
    for _ in 0..3 {
        fs::write(bench.path("home/a/new"), "newer").unwrap();
        fs::rename(bench.path("home/a/new"), bench.path(LOGINS)).unwrap();
        bench.cat(LOGINS);
        bench.expect(Secret::Browser, LOGINS);
    }
    // A new secret, in a folder that had none.
    let keyring = "home/a/.local/share/keyrings/login.keyring";
    fs::create_dir_all(bench.path(keyring).parent().unwrap()).unwrap();
    fs::write(bench.path(keyring), "").unwrap();
    std::thread::sleep(Duration::from_millis(800));
    bench.cat(keyring);
    bench.expect(Secret::Keyring, keyring);
}

#[test]
fn the_same_reader_is_told_once_and_another_again() {
    let Some(mut bench) = Bench::new(Duration::from_secs(3600)) else {
        return;
    };
    bench.cat(KEY);
    bench.expect(Secret::SshKey, KEY);
    bench.cat(KEY);
    bench.expect_nothing();
    bench.cat(LOGINS);
    bench.expect(Secret::Browser, LOGINS);
    // The same program under another name is another one.
    let thief = bench.path("home/a/firefox");
    fs::copy("/usr/bin/cat", &thief).unwrap();
    Command::new(&thief).arg(bench.path(KEY)).output().unwrap();
    let who = bench.expect(Secret::SshKey, KEY);
    assert_eq!(who.exe.as_str(), thief.to_str().unwrap());
}

#[test]
fn a_reader_that_goes_to_the_internet_is_told_even_if_its_program_was() {
    let Some(mut bench) = Bench::new(Duration::from_secs(3600)) else {
        return;
    };
    bench.cat(KEY);
    bench.expect(Secret::SshKey, KEY);
    // Another process of the same program, that nobody told.
    let mut cat = Command::new("cat").arg(bench.path(KEY)).spawn().unwrap();
    cat.wait().unwrap();
    bench.expect_nothing();
    let who = Process {
        pid: cat.id(),
        ppid: Some(std::process::id()),
        uid: nix::unistd::getuid().as_raw(),
        exe: FilePath::new("/usr/bin/cat").unwrap(),
    };
    let far = "203.0.113.7".parse().unwrap();
    let told = bench.pairs.gone(&who, far, None, Instant::now());
    let [event] = told.as_slice() else {
        panic!("{told:?}");
    };
    assert!(matches!(&event.body, Body::Act { actor, .. } if actor.pid == cat.id()));
    // It went out before it opened one.
    let child = Process {
        pid: 1 << 30,
        ppid: None,
        ..who
    };
    let gone = Event {
        id: EventId::generate(),
        ..event.clone()
    };
    let script = format!("read line; read line < {}", bench.path(KEY).display());
    let mut shell = Command::new("bash")
        .args(["-c", &script])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let shell_itself = Process {
        pid: shell.id(),
        ..child
    };
    let told = bench
        .pairs
        .gone(&shell_itself, far, Some(gone.clone()), Instant::now());
    assert_eq!(told, []);
    drop(shell.stdin.take());
    shell.wait().unwrap();
    bench.wait(PATIENCE);
    let events = [(); 2].map(|()| framing::read_frame(&mut bench.conn).unwrap().unwrap());
    assert!(events.contains(&gone), "{events:?}");
    let is_opening =
        |event: &Event| matches!(&event.body, Body::Act { actor, .. } if actor.pid == shell.id());
    assert!(events.iter().any(is_opening), "{events:?}");
}

#[test]
fn nobody_waits_once_it_has_stopped_nor_for_a_pipe() {
    let Some(mut bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    // The kernel opens the file for the sensor too: a pipe with no writer must not hold it.
    let pipe = bench.path("home/a/.ssh/id_pipe");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let mut reader = Command::new("cat").arg(&pipe).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    bench.cat(KEY);
    while bench.expect(Secret::SshKey, KEY).pid == reader.id() {}
    assert!(!bench.secrets.as_ref().unwrap().is_stuck());
    reader.kill().unwrap();
    reader.wait().unwrap();

    bench.secrets.take().unwrap().stop();
    let start = Instant::now();
    bench.cat(KEY);
    assert!(start.elapsed() < Duration::from_secs(1));
    bench.expect_nothing();
}

#[test]
fn a_quiet_gate_is_not_a_stuck_one() {
    let Some(bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    // Longer than it may be silent.
    std::thread::sleep(Duration::from_millis(5600));
    assert!(!bench.secrets.as_ref().unwrap().is_stuck());
}

#[test]
fn whoever_opens_a_decoy_is_told_and_whoever_works_beside_it_is_not() {
    let Some(mut bench) = Bench::new(Duration::ZERO) else {
        return;
    };
    fs::create_dir(bench.path("home/a/Documents")).unwrap();
    let mine = "home/a/Documents/notes.txt";
    fs::write(bench.path(mine), "mine").unwrap();
    let _ = tw_deception::put(&bench.path("home/a"), tw_deception::Wording::English);
    std::thread::sleep(Duration::from_millis(800));
    // To list the folder, or to look at the size of a decoy, is not to open it.
    let documents = bench.path("home/a/Documents");
    Command::new("ls")
        .arg("-l")
        .arg(&documents)
        .output()
        .unwrap();
    bench.cat(mine);
    bench.expect_nothing();
    let decoy = "home/a/Documents/passwords.txt";
    bench.cat(decoy);
    bench.expect(Secret::Decoy, decoy);
    // What goes through everything opens it too.
    Command::new("grep")
        .args(["-r", "hunter2"])
        .arg(&documents)
        .output()
        .unwrap();
    bench.wait(PATIENCE);
    let mut found: Vec<_> = (0..3)
        .map(|_| bench.next().expect("an opening").2)
        .collect();
    found.sort();
    let names = ["passwords.txt", "rootkey.csv", "wallet private key.txt"];
    assert_eq!(found, names.map(|name| format!("/home/a/Documents/{name}")));
    // Its owner writes in it: from then on, it is theirs.
    fs::write(bench.path(decoy), "gmail: mine").unwrap();
    std::thread::sleep(Duration::from_millis(800));
    bench.cat(decoy);
    bench.expect_nothing();
}

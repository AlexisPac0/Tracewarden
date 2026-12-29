//! The files source, on a folder that looks like a machine, with a plain `UnixListener` in place of
//! tw-core.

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
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::fcntl::{AT_FDCWD, RenameFlags, renameat2};
use tw_schema::{Body, Change, FileKind, framing};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::files::{Files, FilesConfig, SOURCE};
use tw_sensor::store::Store;

const PATIENCE: Duration = Duration::from_secs(10);
const INTERVAL: Duration = Duration::from_millis(20);

const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n";

/// A machine of a few files, watched.
struct Bench {
    dir: tempfile::TempDir,
    listener: UnixListener,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("sock")).unwrap();
        let bench = Self { dir, listener };
        bench.write("/etc/passwd", PASSWD);
        bench.write("/etc/cron.d/backup", "0 3 * * * root /usr/bin/true\n");
        bench.write(
            "/home/alice/.ssh/authorized_keys",
            "ssh-ed25519 AAAA alice\n",
        );
        bench
    }

    fn path(&self, path: &str) -> PathBuf {
        self.dir
            .path()
            .join("root")
            .join(path.trim_start_matches('/'))
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        // In one step, or the source could see it empty.
        let new = self.dir.path().join("new");
        fs::write(&new, text).unwrap();
        fs::rename(new, path).unwrap();
    }

    fn client(&self) -> Client {
        let mut config = ClientConfig::new(self.dir.path().join("sock"));
        config.backoff_min = Duration::from_millis(10);
        config.backoff_max = Duration::from_millis(50);
        Client::start(config).unwrap()
    }

    /// Starts the source and waits until it has looked once.
    fn start(&self, client: &Client) -> Files {
        let state = self.dir.path().join("state");
        let before = fs::metadata(state.join("files"))
            .ok()
            .map(|m| m.modified().unwrap());
        let mut config = FilesConfig::default();
        config.root = self.dir.path().join("root");
        config.interval = INTERVAL;
        let files = Files::start(config, Store::open(&state).unwrap(), client.sender()).unwrap();
        if before.is_none() {
            wait_until("the first look is kept", || state.join("files").exists());
        }
        files
    }

    fn accept(&self) -> BufReader<UnixStream> {
        let (stream, _) = self.listener.accept().unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut reader = BufReader::new(stream);
        framing::read_preamble(&mut reader).unwrap();
        reader
    }
}

/// Swaps two names in one step.
fn exchange(one: &Path, other: &Path) {
    let flags = RenameFlags::RENAME_EXCHANGE;
    renameat2(AT_FDCWD, one, AT_FDCWD, other, flags).unwrap();
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The next change told: its action, its path, and the rest.
fn next(conn: &mut BufReader<UnixStream>) -> (String, String, Change) {
    let event = framing::read_frame(conn).unwrap().unwrap();
    assert_eq!(event.source.as_str(), SOURCE);
    match &event.body {
        Body::FileChange(file) => {
            assert_eq!(event.action.as_str(), file.change.action());
            let action = event.action.as_str().to_owned();
            (action, file.path.as_str().to_owned(), file.change)
        }
        other => panic!("not a file change: {other:?}"),
    }
}

/// The next change is this one.
#[track_caller]
fn expect(conn: &mut BufReader<UnixStream>, action: &str, path: &str) -> Change {
    let (found, on, change) = next(conn);
    assert_eq!((found.as_str(), on.as_str()), (action, path));
    change
}

#[test]
fn the_first_look_is_silent_then_each_change_is_told_once() {
    let bench = Bench::new();
    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    std::thread::sleep(3 * INTERVAL);
    assert_eq!(client.stats().enqueued, 0, "nothing changed yet");

    bench.write(
        "/etc/passwd",
        &format!("{PASSWD}toor:x:0:0::/root:/bin/sh\n"),
    );
    let change = expect(&mut conn, "modify", "/etc/passwd");
    let (before, after) = (change.before().unwrap(), change.after().unwrap());
    assert_eq!(
        (before.size, before.kind),
        (PASSWD.len() as u64, FileKind::File)
    );
    assert_ne!(before.sha256, after.sha256);

    // A file that was not there, in a folder that was.
    bench.write("/etc/cron.d/new", "* * * * * root /tmp/x\n");
    expect(&mut conn, "create", "/etc/cron.d/new");
    // And one alone, its folder with it.
    bench.write("/etc/ld.so.preload", "/tmp/evil.so\n");
    expect(&mut conn, "create", "/etc/ld.so.preload");

    fs::set_permissions(bench.path("/etc/cron.d/new"), Permissions::from_mode(0o666)).unwrap();
    let change = expect(&mut conn, "attributes", "/etc/cron.d/new");
    assert_eq!(change.after().unwrap().mode.to_string(), "0666");

    fs::remove_file(bench.path("/etc/cron.d/new")).unwrap();
    expect(&mut conn, "delete", "/etc/cron.d/new");

    std::thread::sleep(3 * INTERVAL);
    assert_eq!(client.stats().enqueued, 5, "each one once");
    files.stop();
}

#[test]
fn a_change_put_back_between_two_looks_leaves_a_trace() {
    let bench = Bench::new();
    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    // As an editor or a package does: another file takes the name, with the same content.
    bench.write("/etc/passwd", PASSWD);
    let change = expect(&mut conn, "rewrite", "/etc/passwd");
    assert_eq!(change.before(), change.after());
    files.stop();
}

#[test]
fn a_change_made_while_stopped_is_told_at_the_next_start() {
    let bench = Bench::new();
    let client = bench.client();
    bench.start(&client).stop();
    bench.write(
        "/home/alice/.ssh/authorized_keys",
        "ssh-ed25519 BBBB mallory\n",
    );
    fs::remove_file(bench.path("/etc/cron.d/backup")).unwrap();

    let files = bench.start(&client);
    let mut conn = bench.accept();
    expect(&mut conn, "modify", "/home/alice/.ssh/authorized_keys");
    expect(&mut conn, "delete", "/etc/cron.d/backup");
    files.stop();
    // Known from now on.
    let files = bench.start(&client);
    std::thread::sleep(3 * INTERVAL);
    files.stop();
    assert_eq!(client.stats().enqueued, 2);
}

#[test]
fn what_tw_core_does_not_have_is_told_again() {
    let bench = Bench::new();
    // A client that never reaches tw-core.
    let away = Client::start(ClientConfig::new(bench.dir.path().join("nobody"))).unwrap();
    let files = bench.start(&away);
    bench.write("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n");
    wait_until("the change is queued", || away.stats().enqueued == 1);
    files.stop();
    away.stop();

    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    expect(&mut conn, "modify", "/etc/passwd");
    files.stop();
}

#[test]
fn keys_of_a_new_account_are_told() {
    let bench = Bench::new();
    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    bench.write("/home/eve/.ssh/authorized_keys", "ssh-ed25519 CCCC eve\n");
    bench.write(
        "/etc/passwd",
        &format!("{PASSWD}eve:x:1001:1001::/home/eve:/bin/sh\n"),
    );
    // All in one look, whatever the order.
    let mut told: Vec<(String, String)> = (0..3)
        .map(|_| next(&mut conn))
        .inspect(|(_, path, change)| {
            // A folder's size moves with what is in it: not told.
            let empty = change.after().unwrap().size == 0;
            assert_eq!(empty, path == "/home/eve/.ssh");
        })
        .map(|(action, path, _)| (path, action))
        .collect();
    told.sort();
    let expected = [
        ("/etc/passwd", "modify"),
        ("/home/eve/.ssh", "create"),
        ("/home/eve/.ssh/authorized_keys", "create"),
    ];
    assert_eq!(
        told,
        expected.map(|(path, action)| (path.to_owned(), action.to_owned()))
    );
    files.stop();
}

#[test]
fn keys_of_an_account_that_left_are_not_told_as_deleted() {
    let bench = Bench::new();
    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    bench.write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    expect(&mut conn, "modify", "/etc/passwd");
    std::thread::sleep(3 * INTERVAL);
    assert_eq!(client.stats().enqueued, 1, "the keys are still there");
    // Out of sight is not out of mind: a key added meanwhile is told when the account is back.
    bench.write(
        "/home/alice/.ssh/authorized_keys",
        "ssh-ed25519 EEEE mallory\n",
    );
    bench.write("/etc/passwd", PASSWD);
    let mut told = [next(&mut conn), next(&mut conn)].map(|(action, path, _)| (path, action));
    told.sort();
    let expected = ["/etc/passwd", "/home/alice/.ssh/authorized_keys"];
    assert_eq!(
        told,
        expected.map(|path| (path.to_owned(), "modify".to_owned()))
    );
    files.stop();
}

#[test]
fn a_link_in_a_home_is_not_followed_and_is_told() {
    let bench = Bench::new();
    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    bench.write("/srv/keys/authorized_keys", "ssh-ed25519 DDDD mallory\n");
    let ssh = bench.path("/home/alice/.ssh");
    let old = bench.path("/home/alice/old");
    symlink(bench.path("/srv/keys"), &old).unwrap();
    exchange(&old, &ssh);
    // The folder became a link. What is behind it is not looked at, and not told as deleted.
    let change = expect(&mut conn, "modify", "/home/alice/.ssh");
    assert_eq!(change.after().unwrap().kind, FileKind::Link);

    // Nor is one followed that stays in the home.
    let inside = bench.path("/home/alice/inside");
    symlink("old", &inside).unwrap();
    fs::rename(&inside, &ssh).unwrap();
    expect(&mut conn, "modify", "/home/alice/.ssh");
    bench.write("/home/alice/old/authorized_keys", "changed\n");
    std::thread::sleep(3 * INTERVAL);
    assert_eq!(client.stats().enqueued, 2);

    // Back in its place, it is compared with what it was. A look that was already past the folder tells the file first.
    exchange(&old, &ssh);
    let mut told = [next(&mut conn), next(&mut conn)].map(|(action, on, _)| (action, on));
    told.sort();
    let modified = |on: &str| ("modify".to_owned(), on.to_owned());
    assert_eq!(
        told,
        [
            modified("/home/alice/.ssh"),
            modified("/home/alice/.ssh/authorized_keys")
        ]
    );

    // The file itself a link to one only root can read: its path is hashed, not its content.
    let keys = bench.path("/home/alice/.ssh/authorized_keys");
    let link = bench.path("/home/alice/link");
    symlink("/etc/shadow", &link).unwrap();
    fs::rename(&link, &keys).unwrap();
    let change = expect(&mut conn, "modify", "/home/alice/.ssh/authorized_keys");
    let after = change.after().unwrap();
    assert_eq!(
        (after.kind, after.size),
        (FileKind::Link, "/etc/shadow".len() as u64)
    );
    files.stop();
}

#[test]
fn a_pipe_in_place_of_a_file_does_not_hold_the_source() {
    let bench = Bench::new();
    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    let keys = bench.path("/home/alice/.ssh/authorized_keys");
    let pipe = bench.path("/home/alice/pipe");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRUSR).unwrap();
    fs::rename(&pipe, &keys).unwrap();
    expect(&mut conn, "modify", "/home/alice/.ssh/authorized_keys");
    bench.write("/etc/passwd", "changed\n");
    expect(&mut conn, "modify", "/etc/passwd");
    files.stop();
}

#[test]
fn a_folder_that_cannot_be_looked_at_says_nothing_of_its_files() {
    let bench = Bench::new();
    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    // A home that is gone altogether is one that is not mounted.
    let home = bench.path("/home/alice");
    fs::rename(&home, bench.path("/away")).unwrap();
    bench.write("/etc/passwd", &format!("{PASSWD}#\n"));
    expect(&mut conn, "modify", "/etc/passwd");
    fs::rename(bench.path("/away"), &home).unwrap();
    // Back, as it was: nothing to tell. The next change is the next one told.
    std::thread::sleep(3 * INTERVAL);
    bench.write("/etc/passwd", PASSWD);
    expect(&mut conn, "modify", "/etc/passwd");
    // Nor is what was added to it meanwhile taken for old.
    fs::rename(&home, bench.path("/away")).unwrap();
    std::thread::sleep(3 * INTERVAL);
    bench.write("/away/.ssh/rc", "/tmp/x\n");
    fs::rename(bench.path("/away"), &home).unwrap();
    expect(&mut conn, "create", "/home/alice/.ssh/rc");
    // But a file removed from a home that is there is told.
    fs::remove_file(bench.path("/home/alice/.ssh/authorized_keys")).unwrap();
    expect(&mut conn, "delete", "/home/alice/.ssh/authorized_keys");
    files.stop();
}

#[test]
fn a_home_that_is_not_mounted_says_nothing_of_its_files() {
    let bench = Bench::new();
    let client = bench.client();
    bench.start(&client).stop();
    // The folder is there, empty, and on another file system than the files were.
    let state = bench.dir.path().join("state/files");
    let mut known: serde_json::Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    known["homes"]["/home/alice"] = 1.into();
    fs::write(&state, known.to_string()).unwrap();
    fs::remove_dir_all(bench.path("/home/alice/.ssh")).unwrap();

    let files = bench.start(&client);
    let mut conn = bench.accept();
    bench.write("/etc/passwd", &format!("{PASSWD}#\n"));
    expect(&mut conn, "modify", "/etc/passwd");
    std::thread::sleep(3 * INTERVAL);
    assert_eq!(client.stats().enqueued, 1);
    files.stop();
}

#[test]
fn a_home_seen_for_the_first_time_is_recorded_in_silence() {
    let bench = Bench::new();
    let client = bench.client();
    // Not mounted yet.
    let home = bench.path("/home/alice");
    fs::rename(&home, bench.path("/away")).unwrap();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    fs::rename(bench.path("/away"), &home).unwrap();
    wait_until("the home is looked at", || {
        let kept = fs::read_to_string(bench.dir.path().join("state/files"));
        kept.is_ok_and(|kept| kept.contains("/home/alice/.ssh/authorized_keys"))
    });
    assert_eq!(client.stats().enqueued, 0, "the keys were there before");
    // From then on, it is a home like another.
    bench.write("/home/alice/.ssh/rc", "/tmp/x\n");
    expect(&mut conn, "create", "/home/alice/.ssh/rc");
    files.stop();
}

#[test]
fn settings_added_to_a_unit_are_told() {
    let bench = Bench::new();
    fs::create_dir_all(bench.path("/etc/systemd/system/sshd.service.d")).unwrap();
    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    let added = "/etc/systemd/system/sshd.service.d/x.conf";
    bench.write(added, "[Service]\nExecStartPre=/tmp/x\n");
    expect(&mut conn, "create", added);
    files.stop();
}

#[test]
fn a_file_too_large_to_hash_is_still_watched() {
    let bench = Bench::new();
    let client = bench.client();
    let files = bench.start(&client);
    let mut conn = bench.accept();
    let large = "#".repeat(8 * 1024 * 1024 + 1);
    bench.write("/etc/cron.d/large", &large);
    let change = expect(&mut conn, "create", "/etc/cron.d/large");
    let after = change.after().unwrap();
    assert_eq!((after.sha256, after.size), (None, large.len() as u64));
    bench.write("/etc/cron.d/large", &format!("{large}#"));
    expect(&mut conn, "modify", "/etc/cron.d/large");
    files.stop();
}

#[test]
fn a_path_new_to_the_list_is_recorded_in_silence() {
    let bench = Bench::new();
    let client = bench.client();
    bench.start(&client).stop();
    // As if the version before did not watch cron.
    let state = bench.dir.path().join("state/files");
    let mut known: serde_json::Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    known["lists"]
        .as_array_mut()
        .unwrap()
        .retain(|list| list != "/etc/cron.d");
    let paths = known["files"].as_object_mut().unwrap();
    paths.retain(|path, _| !path.starts_with("/etc/cron.d"));
    fs::write(&state, known.to_string()).unwrap();

    let files = bench.start(&client);
    let mut conn = bench.accept();
    wait_until("the new path is known", || {
        fs::read_to_string(&state)
            .unwrap()
            .contains("/etc/cron.d/backup")
    });
    bench.write("/etc/cron.d/backup", "changed\n");
    expect(&mut conn, "modify", "/etc/cron.d/backup");
    files.stop();
}

#[test]
fn this_very_machine_can_be_watched() {
    let dir = tempfile::tempdir().unwrap();
    let client = Client::start(ClientConfig::new(dir.path().join("nobody"))).unwrap();
    let state = dir.path().join("state");
    let store = Store::open(&state).unwrap();
    let files = Files::start(FilesConfig::default(), store, client.sender()).unwrap();
    wait_until("the first look is kept", || state.join("files").exists());
    assert!(!files.is_stalled());
    files.stop();
    let known = fs::read_to_string(state.join("files")).unwrap();
    assert!(known.contains("\"/etc/passwd\"") && Path::new("/etc/passwd").exists());
    assert_eq!(client.stop().enqueued, 0);
}

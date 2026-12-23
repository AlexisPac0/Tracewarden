#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use super::*;

fn teller() -> Teller {
    Teller::new(Hostname::new("pc").unwrap()).unwrap()
}

/// `bash` starts this program, as another process that no longer exists.
fn started(path: &str, args: &[&str]) -> Record {
    Record {
        inode: 2,
        before_inode: 1,
        pid: u32::MAX,
        ppid: u32::MAX,
        uid: 1000,
        before_uid: 1000,
        gained_root: false,
        path: Some(path.to_owned()),
        fileless: false,
        script: None,
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        args_total: 0,
        remote: None,
    }
}

fn parts(event: Event) -> (Process, ProcessTarget) {
    match event.body {
        Body::Act {
            actor,
            target: Target::Process(target),
        } => (actor, target),
        other => panic!("not a program: {other:?}"),
    }
}

#[test]
fn a_start_names_what_the_process_ran_before() {
    let mut teller = teller();
    let bash = Record {
        inode: 1,
        before_inode: 9,
        ..started("/usr/bin/bash", &["bash"])
    };
    let (actor, _) = parts(teller.event(bash, Instant::now()).unwrap());
    assert_eq!(actor.exe.as_str(), UNKNOWN);

    let record = Record {
        gained_root: true,
        uid: 0,
        ..started("/tmp/x", &["x", "-d"])
    };
    let (actor, target) = parts(teller.event(record, Instant::now()).unwrap());
    assert_eq!((actor.exe.as_str(), actor.uid), ("/usr/bin/bash", 1000));
    assert_eq!(target.exe.as_str(), "/tmp/x");
    assert_eq!(target.argv, Argv::truncating(["x", "-d"]));
    assert_eq!(target.start.uid, Some(0));
    assert!(target.start.gained_root);
}

#[test]
fn what_repeats_is_told_once_every_ten_minutes() {
    let mut teller = teller();
    let now = Instant::now();
    let mut is_told = |record: Record, after: Duration| teller.event(record, now + after).is_some();
    let soon = Duration::from_secs(1);

    assert!(is_told(started("/usr/bin/cc", &["cc", "a.c"]), soon));
    assert!(!is_told(started("/usr/bin/cc", &["cc", "b.c"]), soon));
    // Outside of the system, the arguments say what it does.
    assert!(is_told(started("/home/a/x", &["x", "1"]), soon));
    assert!(is_told(started("/home/a/x", &["x", "2"]), soon));
    assert!(!is_told(started("/home/a/x", &["x", "2"]), soon));
    // By another user, it is another thing.
    let root = Record {
        uid: 0,
        before_uid: 0,
        ..started("/usr/bin/cc", &["cc"])
    };
    assert!(is_told(root, soon));
    assert!(is_told(started("/usr/bin/cc", &["cc"]), soon + QUIET));
}

#[test]
fn what_is_never_ordinary_is_told_each_time() {
    let base = || started("/usr/bin/bash", &["sh"]);
    let remote = Some(("203.0.113.7".parse().unwrap(), 4444));
    for record in [
        Record {
            gained_root: true,
            ..base()
        },
        Record {
            fileless: true,
            ..base()
        },
        Record { remote, ..base() },
    ] {
        let mut teller = teller();
        for _ in 0..3 {
            assert!(teller.event(record.clone(), Instant::now()).is_some());
        }
    }
}

#[test]
fn memory_stays_bounded_whatever_starts() {
    let mut teller = teller();
    for n in 0..MAX_TOLD as u64 + 10 {
        let record = Record {
            inode: n + 10,
            ..started(&format!("/tmp/{n}"), &[])
        };
        assert!(teller.event(record, Instant::now()).is_some());
    }
    assert!(teller.told.len() <= MAX_TOLD && teller.names.len() <= MAX_NAMES);
}

#[test]
fn a_script_is_found_from_the_folder_it_was_asked_in() {
    let home = || Some(PathBuf::from("/home/a"));
    let of = |path: &str| whole(path, home);
    assert_eq!(
        of("/usr/bin/xdg-open").as_deref(),
        Some("/usr/bin/xdg-open")
    );
    assert_eq!(of("./x.sh").as_deref(), Some("/home/a/x.sh"));
    assert_eq!(of("bin/./x").as_deref(), Some("/home/a/bin/x"));
    // Not where it seems to be: a rule must not take it for a program of the system.
    assert_eq!(of("/usr/../tmp/x"), None);
    assert_eq!(of("../x").as_deref(), Some("../x"));
    assert_eq!(whole("./x", || None).as_deref(), Some("./x"));
}

#[test]
fn arguments_that_did_not_fit_say_how_much_there_was() {
    let args = ["x".to_owned(), "y".repeat(10)];
    assert_eq!(argv(&args, 13).truncation(), None);
    let cut = argv(&args, 9000).truncation().unwrap();
    assert_eq!((cut.original_count(), cut.original_bytes()), (2, 8998));
}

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
        network: 0,
        pipes: [None; 2],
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
fn what_repeats_in_the_folders_of_people_is_looked_at_each_time() {
    let mut teller = teller();
    let (downloads, mut next) = downloads::tests::heard();
    teller.downloads = Some(downloads);
    let now = Instant::now();
    let game = || started("/home/a/Downloads/game", &["game"]);
    let cc = || started("/usr/bin/cc", &["cc"]);

    // What is told is given to it once it is sent.
    assert!(teller.event(game(), now).is_some());
    assert_eq!(next(), None);
    assert!(teller.event(game(), now).is_none());
    assert_eq!(next(), Some(("/home/a/Downloads/game".to_owned(), true)));
    assert!(teller.event(cc(), now).is_some());
    assert!(teller.event(cc(), now).is_none());
    assert_eq!(next(), None);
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
fn a_firewall_that_is_turned_off_and_a_proxy_are_told_each_time() {
    let mut teller = teller();
    teller.network = Some(4_026_531_840);
    let now = Instant::now();
    let systemctl = "/usr/bin/systemctl";
    let status = || started(systemctl, &["systemctl", "status", "firewalld"]);
    let stop = |network: u32| Record {
        network,
        ..started(systemctl, &["systemctl", "stop", "firewalld"])
    };
    assert!(teller.event(status(), now).is_some());
    assert!(teller.event(status(), now).is_none());
    for _ in 0..2 {
        let (_, target) = parts(teller.event(stop(4_026_531_840), now).unwrap());
        assert!(!target.start.own_network);
    }
    // And so is a proxy that is set, among what a desktop asks all day.
    let set = |value: &str| {
        let args = [
            "gsettings",
            "set",
            "org.gnome.system.proxy",
            "autoconfig-url",
            value,
        ];
        started("/usr/bin/gsettings", &args)
    };
    assert!(teller.event(set("http://127.0.0.1/a.pac"), now).is_some());
    assert!(teller.event(set("http://203.0.113.7/a.pac"), now).is_some());
    // In a container, it is a program like any other.
    let (_, target) = parts(teller.event(stop(4_026_532_290), now).unwrap());
    assert!(target.start.own_network);
    assert!(teller.event(stop(4_026_532_290), now).is_none());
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
    assert!(teller.told.len() <= MAX_TOLD && teller.recent.lock().paths.len() <= MAX_NAMES);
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
fn a_script_given_to_an_interpreter_is_the_script_that_was_asked_for() {
    let mut teller = teller();
    let mut script = |record: Record| {
        let (_, target) = parts(teller.event(record, Instant::now())?);
        Some(target.start.script.map(|path| path.as_str().to_owned()))
    };
    let node = |file: &str| started("/usr/bin/node", &["node", file]);
    let asked = |path: &str| Some(Some(path.to_owned()));
    assert_eq!(script(node("/p/.vscode/x.js")), asked("/p/.vscode/x.js"));
    // Another script is news, the same is not.
    assert_eq!(
        script(node("/p/a/../.github/x.js")),
        asked("/p/.github/x.js")
    );
    assert_eq!(script(node("/p/.vscode/x.js")), None);
    // Where it was started from is no longer known.
    assert_eq!(script(node("x.js")), asked("x.js"));
    assert_eq!(
        script(started("/usr/bin/node", &["node", "-v"])),
        Some(None)
    );
    assert_eq!(
        script(started("/usr/bin/cat", &["cat", "/p/x.js"])),
        Some(None)
    );
    // Its first line named the interpreter: the kernel says which script it was.
    let by_itself = Record {
        script: Some("/p/run".to_owned()),
        ..started("/usr/bin/node", &["node", "/p/run", "/p/other.js"])
    };
    assert_eq!(script(by_itself), asked("/p/run"));
}

#[test]
fn arguments_that_did_not_fit_say_how_much_there_was() {
    let args = ["x".to_owned(), "y".repeat(10)];
    assert_eq!(argv(&args, 13).truncation(), None);
    let cut = argv(&args, 9000).truncation().unwrap();
    assert_eq!((cut.original_count(), cut.original_bytes()), (2, 8998));
}

#[test]
fn what_a_process_ran_is_known_after_its_end_until_many_others_started() {
    let mut teller = teller();
    let recent = Recent::default();
    teller.recent = recent.clone();
    assert!(recent.is_empty());
    let start = |teller: &mut Teller, pid: u32, path: &str| {
        let mut record = started(path, &[]);
        record.pid = pid;
        teller.event(record, Instant::now());
    };
    start(&mut teller, 7, "/usr/bin/bash");
    // The same process, another program.
    start(&mut teller, 7, "/usr/bin/openssl");
    let was = recent.get(7).unwrap();
    assert_eq!((was.exe.as_str(), was.uid), ("/usr/bin/openssl", 1000));
    assert_eq!((was.pid, was.ppid), (7, Some(u32::MAX)));
    assert_eq!(recent.get(8), None);
    // Told or not: what repeats is remembered all the same.
    for pid in 0..u32::try_from(MAX_RECENT).unwrap() {
        start(&mut teller, 100 + pid, "/usr/bin/true");
    }
    assert_eq!(recent.get(7), None);
    assert!(recent.get(100).is_some());
    assert_eq!(recent.lock().programs.len(), MAX_RECENT);
}

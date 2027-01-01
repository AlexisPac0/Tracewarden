use std::cell::RefCell;
use std::path::PathBuf;

use tw_schema::Process;

use super::*;
use crate::client::{Client, ClientConfig};

/// A teller, and the programs that it is given: what ran, and whether its start was not told.
#[cfg(unix)]
pub(crate) fn heard() -> (Teller, impl FnMut() -> Option<(String, bool)>) {
    let (tell, heard) = sync_channel(MAX_WAITING);
    let next = move || {
        let Ran { worker, untold, .. } = heard.try_recv().ok()?;
        Some((worker.exe.as_str().to_owned(), untold.is_some()))
    };
    (Teller(tell), next)
}

/// A file: what marks it, when it came, whether it was downloaded, and who signed it.
type File = (Mark, i64, Option<Origin>, Option<String>);

/// A disk made of a few files.
#[derive(Default)]
struct Fake(RefCell<HashMap<PathBuf, File>>);

impl Fake {
    fn put(&self, path: &str, size: u64, came: i64, origin: Option<Option<&str>>) {
        let mark = Mark { size, written: 1 };
        let origin = origin.map(|address| address.map(str::to_owned));
        let mut files = self.0.borrow_mut();
        files.insert(path.into(), (mark, came, origin, None));
    }
}

impl Look for Fake {
    fn mark(&self, path: &Path) -> Option<(Mark, i64)> {
        let files = self.0.borrow();
        files
            .get(path)
            .map(|(mark, came, ..)| (mark.clone(), *came))
    }

    fn origin(&self, path: &Path) -> Option<Origin> {
        self.0.borrow().get(path)?.2.clone()
    }

    fn signer(&self, path: &Path) -> Option<String> {
        self.0.borrow().get(path)?.3.clone()
    }
}

struct Bench {
    dir: tempfile::TempDir,
    client: Client,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        // Nobody listens there.
        let client = Client::start(ClientConfig::new(dir.path().join("none.sock"))).unwrap();
        Self { dir, client }
    }

    fn looker(&self) -> Looker<Fake> {
        let store = Store::open(&self.dir.path().join("state")).unwrap();
        Looker {
            host: Hostname::new("pc").unwrap(),
            source: Source::new(SOURCE).unwrap(),
            action: Action::new(ACTION).unwrap(),
            known: load(&store),
            store,
            sender: self.client.sender(),
            look: Fake::default(),
            minute: (Instant::now(), 0),
        }
    }
}

fn ran(exe: &str, script: Option<&str>) -> Ran {
    let path = |path: &str| FilePath::new(path).unwrap();
    Ran {
        worker: Worker {
            actor: Process {
                pid: 42,
                ppid: Some(41),
                uid: 1000,
                exe: path("/usr/bin/bash"),
            },
            exe: path(exe),
            argv: vec!["x".to_owned()],
            script: script.map(path),
            own_network: false,
        },
        is_old: false,
        untold: None,
    }
}

/// The address and who signed, if it is told.
fn told(looker: &mut Looker<Fake>, ran: Ran) -> Option<(String, Option<String>)> {
    let event = looker.event(ran)?;
    let Some(Target::Process(target)) = event.target() else {
        panic!("{event:?}");
    };
    let text = |text: &RawText| text.as_str().unwrap().to_owned();
    Some((
        target.start.downloaded_from.as_ref().map(text).unwrap(),
        target.start.signed_by.as_ref().map(text),
    ))
}

const LATER: i64 = i64::MAX;
const FROM: Option<Option<&str>> = Some(Some("https://a.example/x"));

#[test]
fn the_first_run_is_told_once_for_each_version_even_after_a_restart() {
    let bench = Bench::new();
    let mut looker = bench.looker();
    let path = "/home/al/x.AppImage";
    looker.look.put(path, 10, LATER, FROM);
    let expected = Some(("https://a.example/x".to_owned(), None));
    assert_eq!(told(&mut looker, ran(path, None)), expected);
    assert_eq!(told(&mut looker, ran(path, None)), None);
    let mut again = bench.looker();
    again.look.put(path, 10, LATER, FROM);
    assert_eq!(told(&mut again, ran(path, None)), None);
    again.look.put(path, 11, LATER, FROM);
    assert_eq!(told(&mut again, ran(path, None)), expected);
}

#[test]
fn a_script_is_what_was_downloaded_and_not_its_interpreter() {
    let bench = Bench::new();
    let mut looker = bench.looker();
    looker.look.put("/home/al/install.sh", 10, LATER, FROM);
    let started = ran("/usr/bin/bash", Some("/home/al/install.sh"));
    assert!(told(&mut looker, started).is_some());
}

#[test]
fn what_nobody_wrote_the_address_of_is_told_if_it_is_in_the_folder_of_the_downloads() {
    let bench = Bench::new();
    let mut looker = bench.looker();
    for (path, is_told) in [
        ("/home/al/Téléchargements/tool", true),
        ("/home/al/bin/tool", false),
        ("/usr/bin/tool", false),
    ] {
        looker.look.put(path, 10, LATER, None);
        let expected = is_told.then(|| (UNKNOWN_ADDRESS.to_owned(), None));
        assert_eq!(told(&mut looker, ran(path, None)), expected, "{path}");
    }
}

#[test]
fn what_was_there_before_us_is_no_news() {
    let bench = Bench::new();
    let mut looker = bench.looker();
    looker.look.put("/home/al/old", 10, 5, FROM);
    assert_eq!(told(&mut looker, ran("/home/al/old", None)), None);
    looker.look.put("/home/al/running", 10, LATER, FROM);
    let running = Ran {
        is_old: true,
        ..ran("/home/al/running", None)
    };
    assert_eq!(told(&mut looker, running), None);
    assert_eq!(told(&mut looker, ran("/home/al/running", None)), None);
}

#[test]
fn who_signed_it_is_told_with_it_and_a_flood_is_cut() {
    let bench = Bench::new();
    let mut looker = bench.looker();
    let path = r"C:\Users\al\Downloads\setup.exe";
    looker.look.put(path, 10, LATER, FROM);
    let by = Some("Example, Inc.".to_owned());
    if let Some(file) = looker.look.0.borrow_mut().get_mut(Path::new(path)) {
        file.3.clone_from(&by);
    }
    assert_eq!(told(&mut looker, ran(path, None)).unwrap().1, by);
    let all = (0..50).filter(|number| {
        let path = format!("/home/al/x{number}");
        looker.look.put(&path, 10, LATER, FROM);
        told(&mut looker, ran(&path, None)).is_some()
    });
    assert_eq!(all.count(), 19);
}

/// `bash` starts `exe`.
#[cfg(unix)]
fn start(exe: &str) -> Event {
    let Worker {
        actor, exe, argv, ..
    } = ran(exe, None).worker;
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new("ebpf.exec").unwrap(),
        action: Action::new("exec").unwrap(),
        body: Body::Act {
            actor,
            target: Target::Process(ProcessTarget {
                exe,
                argv: Argv::truncating(argv),
                start: Start::default(),
            }),
        },
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

#[cfg(unix)]
#[test]
fn a_start_that_repeats_is_told_only_if_its_file_is_new() {
    let bench = Bench::new();
    let mut looker = bench.looker();
    let (tell, heard) = sync_channel(8);
    let teller = Teller(tell);
    let path = "/home/al/Downloads/x";
    let mut actions = |size: u64, is_told: bool| -> Vec<String> {
        looker.look.put(path, size, LATER, None);
        let start = start(path);
        if is_told {
            teller.started(start);
        } else {
            teller.repeats(start);
        }
        let events = looker.events(heard.try_recv().unwrap());
        events.map(|event| event.action.to_string()).collect()
    };
    assert_eq!(actions(10, true), [ACTION]);
    assert!(actions(10, false).is_empty());
    // Another file took its place: who started it was not told.
    assert_eq!(actions(11, false), ["exec", ACTION]);
    assert!(actions(11, false).is_empty());

    teller.repeats(start("/usr/bin/x"));
    assert!(heard.try_recv().is_err());
}

#[test]
fn a_damaged_file_starts_again_from_now() {
    let bench = Bench::new();
    let looker = bench.looker();
    looker.store.replace(FILE, b"{}").unwrap();
    let before = nanos(SystemTime::now());
    assert!(bench.looker().known.since >= before);
}

#[test]
fn a_program_that_starts_is_looked_at_from_another_thread() {
    let bench = Bench::new();
    let store = Store::open(&bench.dir.path().join("other")).unwrap();
    let look = Fake::default();
    look.put("/home/al/x", 10, LATER, FROM);
    let teller = Teller::with(store.clone(), bench.client.sender(), look).unwrap();
    teller.starts(ran("/home/al/x", None).worker, false);
    teller.starts(ran("/usr/bin/x", None).worker, false);
    drop(teller);
    for _ in 0..200 {
        if load(&store).files.contains_key("/home/al/x") {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("nothing was looked at");
}

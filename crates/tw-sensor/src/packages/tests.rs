#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::io::{BufReader, Read as _};
use std::sync::mpsc;

use tw_schema::framing;

use super::*;
use crate::client::{Client, ClientConfig};

/// A home, and what reaches the other end.
struct Bench {
    dir: tempfile::TempDir,
    _client: Client,
    looker: Looker,
    got: mpsc::Receiver<(String, String)>,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sock");
        let listener = tw_os::net::UnixListener::bind(&socket).unwrap();
        let (tell, got) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut stream = BufReader::new(stream);
            framing::read_preamble(&mut stream).unwrap();
            while let Ok(Some(event)) = framing::read_frame(&mut stream) {
                let said = match &event.body {
                    Body::Log(log) => String::from_utf8_lossy(log.record().as_bytes()).into_owned(),
                    _ => String::new(),
                };
                let _ = tell.send((event.action.as_str().to_owned(), said));
            }
            let _ = stream.read(&mut []);
        });
        let client = Client::start(ClientConfig::new(socket)).unwrap();
        while client.stats().connects == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        let homes = vec![(dir.path().join("home"), 1000)];
        let looker = Looker::new(homes, client.sender()).unwrap();
        Self {
            dir,
            _client: client,
            looker,
            got,
        }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join("home").join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }

    /// What is sent once the file at `path` was written: the names of the files, then `end`. Nothing if nothing is.
    fn look(&mut self, path: &Path) -> Vec<String> {
        let now = Instant::now();
        let heard = || Heard {
            path: path.to_owned(),
            actor: Process {
                pid: 42,
                ppid: None,
                uid: 1000,
                exe: FilePath::new("/usr/bin/node").unwrap(),
            },
            script: None,
        };
        self.looker.hear(heard(), now);
        // Some write it twice.
        self.looker.hear(heard(), now);
        assert!(self.looker.next(now).is_none(), "it still comes");
        let heard = self.looker.next(now + DELAY).unwrap();
        assert!(self.looker.next(now + DELAY).is_none());
        self.looker.look(&heard, &AtomicBool::new(false));
        self.names()
    }

    fn names(&self) -> Vec<String> {
        let mut names = Vec::new();
        while let Ok((action, said)) = self.got.recv_timeout(Duration::from_millis(200)) {
            match &*action {
                "file" => names.push(said),
                "more" => {}
                _ => names.push(format!("<{action}>")),
            }
        }
        names
    }
}

const PLAIN: &str = r#"{"name":"x","version":"1.0.0"}"#;
const RUNS: &str =
    r#"{"name":"x","main":"lib/main.js","scripts":{"postinstall":"node scripts/setup"}}"#;

#[test]
fn without_a_list_only_what_runs_is_sent() {
    let mut bench = Bench::new();
    let plain = bench.write("app/node_modules/plain/package.json", PLAIN);
    assert_eq!(bench.look(&plain), [""; 0]);
    let python = bench.write("v/site-packages/a-1.0.dist-info/METADATA", "x");
    assert_eq!(bench.look(&python), [""; 0]);

    let runs = bench.write("app/node_modules/runs/package.json", RUNS);
    bench.write("app/node_modules/runs/scripts/setup.js", "hello");
    bench.write("app/node_modules/runs/scripts/other.js", "hello");
    bench.write("app/node_modules/runs/README.md", "hello");
    assert_eq!(
        bench.look(&runs),
        ["<install>", "package.json", "scripts/setup.js", "<end>"]
    );

    let builds = bench.write("app/node_modules/builds/package.json", PLAIN);
    bench.write("app/node_modules/builds/binding.gyp", "<!(node index.js)");
    bench.write("app/node_modules/builds/index.js", "hello");
    assert_eq!(
        bench.look(&builds),
        [
            "<install>",
            "package.json",
            "index.js",
            "binding.gyp",
            "<end>"
        ]
    );

    let startup = bench.write("v/site-packages/a_init.pth", "import a");
    assert_eq!(bench.look(&startup), ["<install>", "a_init.pth", "<end>"]);
    // Gone before it was looked at.
    fs::remove_file(&runs).unwrap();
    assert_eq!(bench.look(&runs), [""; 0]);
}

#[test]
fn a_list_is_sent_once_and_again_when_it_changes() {
    let mut bench = Bench::new();
    let stop = AtomicBool::new(false);
    let mut now = Instant::now();
    bench.looker.look_for_lists(now, &stop);
    assert_eq!(bench.names(), [""; 0]);
    let list = bench.write(LIST, "one");
    bench.looker.look_for_lists(now, &stop);
    assert_eq!(bench.names(), [""; 0], "not each second");
    now += LISTS_EVERY;
    bench.looker.look_for_lists(now, &stop);
    let sent = ["<list>", "malicious-packages.txt", "<end>"];
    assert_eq!(bench.names(), sent);
    now += LISTS_EVERY;
    bench.looker.look_for_lists(now, &stop);
    assert_eq!(bench.names(), [""; 0]);
    fs::write(&list, "another one").unwrap();
    now += LISTS_EVERY;
    bench.looker.look_for_lists(now, &stop);
    assert_eq!(bench.names(), sent);

    // Now each package is sent, as its name may be on it.
    let plain = bench.write("app/node_modules/plain/package.json", PLAIN);
    assert_eq!(bench.look(&plain), ["<install>", "package.json", "<end>"]);
    let python = bench.write("v/site-packages/a-1.0.dist-info/METADATA", "x");
    assert_eq!(bench.look(&python), ["<install>", "<end>"]);

    // tw-core started again, and has nothing any more.
    bench.looker.connects = 0;
    bench.looker.look_for_lists(now, &stop);
    assert_eq!(bench.names(), sent);
    fs::remove_file(&list).unwrap();
    now += LISTS_EVERY;
    bench.looker.look_for_lists(now, &stop);
    assert_eq!(bench.names(), sent, "an empty one says that it was removed");
    assert!(bench.looker.lists.is_empty());
}

#[test]
fn only_files_that_say_what_a_package_is_are_wanted() {
    for (path, expected) in [
        ("/home/al/app/node_modules/x/package.json", true),
        ("/home/al/app/package.json", false),
        (
            "/home/al/v/lib/python3.14/site-packages/x-1.dist-info/METADATA",
            true,
        ),
        ("/home/al/model.pth", false),
        ("/home/al/app/node_modules/x/index.js", false),
    ] {
        assert_eq!(Teller::wants(Path::new(path)), expected, "{path}");
    }
}

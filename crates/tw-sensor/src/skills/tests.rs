#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_schema::RawText;

use super::*;
use crate::client::{Client, ClientConfig};

/// A home, and someone who takes all that is sent.
struct Bench {
    dir: tempfile::TempDir,
    client: Client,
    looker: Looker,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sock");
        let listener = tw_os::net::UnixListener::bind(&socket).unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            io::copy(&mut stream, &mut io::sink())
        });
        let client = Client::start(ClientConfig::new(socket)).unwrap();
        let looker = Looker::new(client.sender()).unwrap();
        Self {
            dir,
            client,
            looker,
        }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }

    fn hear(&mut self, why: Why, path: &Path, now: Instant) {
        let heard = Heard {
            why,
            path: path.to_owned(),
            actor: node(),
            script: None,
        };
        self.looker.hear(heard, now);
    }

    /// Looks at all that is due at `now`: how many skills are sent.
    fn look(&mut self, now: Instant) -> usize {
        let stop = AtomicBool::new(false);
        let mut sent = 0;
        while let Some(waiting) = self.looker.next(now) {
            let before = self.client.stats().enqueued;
            self.looker.look(waiting, &stop);
            sent += usize::from(self.client.stats().enqueued > before);
        }
        sent
    }
}

fn node() -> Process {
    Process {
        pid: 42,
        ppid: Some(41),
        uid: 1000,
        exe: FilePath::new("/usr/bin/node").unwrap(),
    }
}

#[test]
fn a_skill_that_arrives_is_looked_at_once_it_is_whole() {
    let mut bench = Bench::new();
    let text = bench.write(".claude/skills/audit/SKILL.md", "text");
    let now = Instant::now();
    bench.hear(Why::Arrives, &text, now);
    bench.hear(Why::Arrives, &text, now + Duration::from_secs(1));
    assert_eq!(
        bench.look(now + Duration::from_secs(2)),
        0,
        "it still comes"
    );
    assert_eq!(bench.look(now + Duration::from_secs(3)), 1);
    // A file that came late is seen at the second look, and nothing is sent again if none did.
    let later = Instant::now() + DELAYS[1];
    bench.write(".claude/skills/audit/run.mjs", "late");
    assert_eq!(bench.look(later), 1);
    assert_eq!(bench.look(later + DELAYS[1] * 2), 0);

    bench.hear(Why::Arrives, &text, now);
    assert_eq!(bench.look(now + DELAYS[0]), 1);
    assert_eq!(bench.look(Instant::now() + DELAYS[1]), 0);

    // Gone before it was looked at.
    bench.hear(Why::Arrives, &text, now);
    fs::remove_dir_all(text.parent().unwrap()).unwrap();
    assert_eq!(bench.look(now + DELAYS[0]), 0);
}

#[test]
fn a_script_has_its_skill_looked_at_when_something_changed() {
    let mut bench = Bench::new();
    bench.write("skills/audit/SKILL.md", "text");
    let script = bench.write("skills/audit/scripts/run.mjs", "a");
    let other = bench.write("other/run.mjs", "a");
    let now = Instant::now();
    let mut runs = |path: &Path, now: Instant| {
        bench.hear(Why::Runs, path, now);
        bench.look(now)
    };
    assert_eq!(runs(&other, now), 0);
    assert_eq!(runs(&script, now), 1);
    assert_eq!(runs(&script, now + Duration::from_secs(60)), 0);
    fs::write(&script, "another one").unwrap();
    assert_eq!(runs(&script, now + Duration::from_secs(60)), 1);
    assert_eq!(runs(&script, now + Duration::from_secs(61) + QUIET), 1);
}

#[test]
fn the_skills_that_were_there_are_looked_at_one_after_the_other() {
    let mut bench = Bench::new();
    bench.write(".claude/skills/a/SKILL.md", "text");
    bench.write(".agents/skills/b/SKILL.md", "text");
    bench.write("dev/app/.claude/skills/c/SKILL.md", "text");
    let now = Instant::now();
    let homes = [(bench.dir.path().to_owned(), 1000)];
    bench.looker.find(&homes, now);
    assert_eq!(bench.look(now), 0);
    assert_eq!(bench.look(now + FIRST), 1);
    assert_eq!(bench.look(now + FIRST + BETWEEN), 1);
    assert!(bench.looker.waiting.is_empty());
}

#[test]
fn what_is_sent_says_who_it_is_about_and_holds_each_file() {
    let large = "x".repeat(RawText::MAX_LEN + 10);
    let piece = |name: &str, text: &str| Piece {
        name: name.to_owned(),
        start: text.as_bytes().to_vec(),
    };
    let pieces = [
        piece("SKILL.md", "text"),
        piece("GUP.exe", "MZ"),
        piece("run.mjs", &large),
        piece("empty.sh", ""),
    ];
    let folder = Path::new("/home/al/.claude/skills/audit");
    let waiting = Waiting {
        folder: folder.to_owned(),
        due: Instant::now(),
        why: Why::Runs,
        actor: node(),
        script: FilePath::new("/home/al/x.js").ok(),
        looks: 0,
        shape: None,
    };
    let all = bodies(&waiting, &pieces).unwrap();
    let Body::Act {
        actor,
        target: Target::File(file),
    } = &all[0].1
    else {
        panic!("{:?}", all[0]);
    };
    assert_eq!(
        (Path::new(file.path.as_str()), actor, &file.script),
        (folder.join("SKILL.md").as_path(), &node(), &waiting.script)
    );
    let rest: Vec<(&str, String)> = all
        .iter()
        .skip(1)
        .map(|(action, body)| {
            let Body::Log(log) = body else {
                panic!("{body:?}");
            };
            (
                *action,
                String::from_utf8(log.record().as_bytes().to_vec()).unwrap(),
            )
        })
        .collect();
    let rest: Vec<(&str, &str)> = rest
        .iter()
        .map(|(action, text)| (*action, text.as_str()))
        .collect();
    assert_eq!(
        (all[0].0, rest),
        (
            "run",
            vec![
                ("list", "4d5a GUP.exe\n"),
                ("file", "SKILL.md"),
                ("more", "text"),
                ("file", "run.mjs"),
                ("more", &large[..RawText::MAX_LEN]),
                ("more", "xxxxxxxxxx"),
                ("file", "empty.sh"),
                ("end", "end"),
            ]
        )
    );
}

#[test]
fn only_names_that_count_are_given() {
    let (tell, heard) = sync_channel(8);
    let teller = Teller(tell);
    for (path, is_one) in [
        ("/home/al/.claude/skills/x/SKILL.md", true),
        ("/home/al/dev/x/skill.md", true),
        ("/home/al/.cache/x/SKILL.md", false),
        ("/home/al/dev/x/README.md", false),
    ] {
        assert_eq!(Teller::wants(Path::new(path)), is_one, "{path}");
    }
    let run = |path: &str| {
        teller.runs(node(), &FilePath::new(path).unwrap());
        heard.try_recv().ok().map(|heard| heard.why)
    };
    assert_eq!(run("/home/al/dev/x/run.js"), None);
    assert_eq!(run("/home/al/.claude/skills/x/run.js"), Some(Why::Runs));
}

#[test]
fn no_link_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a");
    fs::write(&file, "secret").unwrap();
    assert_eq!(start_of(&file, 3), Some(b"sec".to_vec()));
    assert_eq!(start_of(dir.path(), 3), None);
    #[cfg(unix)]
    {
        let link = dir.path().join("b");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(start_of(&link, 3), None);
    }
}

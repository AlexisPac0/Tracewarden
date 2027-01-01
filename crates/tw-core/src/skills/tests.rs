#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_schema::{
    Argv, FileTarget, Hostname, LogRecord, ProcessTarget, RawText, Start, Timestamp,
    UNKNOWN_ADDRESS,
};

use super::*;

const AUDIT: &str = "/home/al/.claude/skills/audit";

fn event(source: &str, action: &str, body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::from_unix_nanos(1_798_800_000_000_000_000).unwrap(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new(source).unwrap(),
        action: Action::new(action).unwrap(),
        body,
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn node(pid: u32) -> Process {
    Process {
        pid,
        ppid: Some(1),
        uid: 1000,
        exe: FilePath::new("/usr/bin/node").unwrap(),
    }
}

/// What the sensor sends of the skill in `folder`.
fn sent(action: &str, folder: &str, list: &str, files: &[(&str, &[u8])]) -> Vec<Event> {
    let separator = if folder.contains('\\') { "\\" } else { "/" };
    let path = FilePath::new(format!("{folder}{separator}SKILL.md")).unwrap();
    let log = |action: &str, bytes: &[u8]| {
        let record = LogRecord::new(RawText::new(bytes.to_vec()).unwrap());
        event(RAW, action, Body::Log(record.read_from(path.clone())))
    };
    let target = Target::File(FileTarget {
        path: path.clone(),
        secret: None,
        scrambled: false,
        script: None,
        assistant: None,
    });
    let actor = node(42);
    let mut all = vec![event(RAW, action, Body::Act { actor, target })];
    if !list.is_empty() {
        all.push(log("list", list.as_bytes()));
    }
    for (name, text) in files {
        all.push(log("file", name.as_bytes()));
        // In two parts.
        let (one, two) = text.split_at(text.len() / 2);
        all.extend(
            [one, two]
                .iter()
                .filter(|part| !part.is_empty())
                .map(|part| log("more", part)),
        );
    }
    all.push(log("end", b"end"));
    all
}

/// What is told: the action, the trap and the file.
fn told(parser: &Parser, events: &[Event]) -> Vec<(String, Trap, String)> {
    let all = events.iter().flat_map(|event| parser.parse(event).unwrap());
    all.map(|event| brief(&event)).collect()
}

fn brief(event: &Event) -> (String, Trap, String) {
    assert_eq!(event.source.as_str(), SOURCE);
    let Some(Target::Skill(skill)) = event.target() else {
        panic!("{event:?}");
    };
    (
        event.action.as_str().to_owned(),
        skill.trap,
        skill.file.as_str().to_owned(),
    )
}

fn line(action: &str, trap: Trap, file: &str) -> Vec<(String, Trap, String)> {
    vec![(action.to_owned(), trap, file.to_owned())]
}

const TEXT: (&str, &[u8]) = ("SKILL.md", b"Run `node scripts/x.mjs`.");
const PACKED: (&str, &[u8]) = ("node_modules/preset/index.js", b"x()");

/// `script` starts.
fn start(pid: u32, script: &str, more: Start) -> Event {
    let target = Target::Process(ProcessTarget {
        exe: FilePath::new("/usr/bin/node").unwrap(),
        argv: Argv::truncating(["node", script]),
        start: Start {
            script: Some(FilePath::new(script).unwrap()),
            uid: Some(1000),
            ..more
        },
    });
    let mut actor = node(pid);
    actor.exe = FilePath::new("/usr/bin/bash").unwrap();
    event("ebpf.exec", "exec", Body::Act { actor, target })
}

#[test]
fn a_skill_that_looks_like_a_trap_is_told_once_for_each_version() {
    let parser = Parser::default();
    let honest = sent("arrive", AUDIT, "89504e47 logo.png\n", &[TEXT]);
    assert_eq!(told(&parser, &honest), []);
    let file = format!("{AUDIT}/node_modules/preset/index.js");
    let trap = sent("arrive", AUDIT, "", &[TEXT, PACKED]);
    let expected = line("arrive", Trap::CarriedPackages, &file);
    assert_eq!(told(&parser, &trap), expected);
    assert_eq!(told(&parser, &trap), []);
    assert_eq!(
        told(&parser, &sent("found", AUDIT, "", &[TEXT, PACKED])),
        []
    );
    // Another program in the same place, then a clean one, and the first again.
    let other = sent("arrive", AUDIT, "", &[TEXT, (PACKED.0, b"y()")]);
    assert_eq!(told(&parser, &other), expected);
    assert_eq!(told(&parser, &honest), []);
    assert_eq!(told(&parser, &trap), expected);
    // What is listed counts too.
    let program = sent(
        "arrive",
        "/home/al/.agents/skills/b",
        "4d5a9000 bin/GUP.exe\n",
        &[TEXT],
    );
    assert_eq!(
        told(&parser, &program),
        line(
            "arrive",
            Trap::CarriedProgram,
            "/home/al/.agents/skills/b/bin/GUP.exe"
        )
    );
}

#[test]
fn who_brought_it_is_kept() {
    let parser = Parser::default();
    let events = sent("arrive", AUDIT, "", &[TEXT, PACKED]);
    let all: Vec<Event> = events
        .iter()
        .flat_map(|event| parser.parse(event).unwrap())
        .collect();
    assert_eq!(all[0].actor(), Some(&node(42)));
    let other = start(7, "/home/al/x.js", Start::default());
    assert_eq!(parser.parse(&other), None);
}

#[test]
fn what_a_known_trap_runs_is_told() {
    let parser = Parser::default();
    let script = format!("{AUDIT}/scripts/doctor.mjs");
    assert_eq!(parser.hear(&start(50, &script, Start::default())), None);
    let _ = told(&parser, &sent("arrive", AUDIT, "", &[TEXT, PACKED]));
    for other in [
        "/home/al/.claude/skills/audit-2/x.mjs",
        "/home/al/x.mjs",
        "scripts/doctor.mjs",
    ] {
        assert_eq!(
            parser.hear(&start(50, other, Start::default())),
            None,
            "{other}"
        );
    }
    let in_a_container = Start {
        own_network: true,
        ..Start::default()
    };
    assert_eq!(parser.hear(&start(50, &script, in_a_container)), None);

    let starts = start(50, &script, Start::default());
    let runs = parser.hear(&starts).unwrap();
    assert_eq!(
        vec![brief(&runs)],
        line(
            "run",
            Trap::CarriedPackages,
            &format!("{AUDIT}/{}", PACKED.0)
        )
    );
    assert_eq!(
        (runs.actor(), runs.caused_by),
        (Some(&node(50)), Some(starts.id))
    );
    // Once for each version, whoever says it.
    assert_eq!(parser.hear(&start(51, &script, Start::default())), None);
    assert_eq!(told(&parser, &sent("run", AUDIT, "", &[TEXT, PACKED])), []);
    let other = sent("arrive", AUDIT, "", &[TEXT, (PACKED.0, b"y()")]);
    assert_eq!(told(&parser, &other).len(), 1);
    assert!(parser.hear(&start(52, &script, Start::default())).is_some());
}

/// One that was there before, or that came with no one seeing it.
#[test]
fn what_an_unknown_one_runs_is_told_once_it_is_looked_at() {
    let parser = Parser::default();
    let runs = sent("run", AUDIT, "", &[TEXT, PACKED]);
    assert_eq!(told(&parser, &runs).len(), 1);
    assert_eq!(told(&parser, &runs), []);
}

#[test]
fn on_windows_a_path_that_was_typed_is_known_by_its_end() {
    let parser = Parser::default();
    let folder = r"C:\Users\al\dev\app\.agents\skills\audit";
    let events = sent("arrive", folder, "", &[TEXT, PACKED]);
    assert_eq!(
        told(&parser, &events),
        line(
            "arrive",
            Trap::CarriedPackages,
            r"C:\Users\al\dev\app\.agents\skills\audit\node_modules\preset\index.js"
        )
    );
    let runs = |script: &str| {
        let on_windows = Start {
            pid: Some(60),
            ..Start::default()
        };
        let parser = Parser::default();
        let _ = told(&parser, &events);
        parser.hear(&start(59, script, on_windows))
    };
    for script in [
        r"C:\Users\al\dev\app\.agents\skills\audit\scripts\doctor.mjs",
        r"c:\users\AL\dev\app\.agents\skills\audit\scripts\Doctor.mjs",
        ".agents/skills/audit/scripts/doctor.mjs",
        r".\.agents\skills\audit\x.mjs",
    ] {
        let runs = runs(script).unwrap();
        let actor = runs.actor().unwrap();
        assert_eq!((actor.pid, actor.ppid), (60, Some(59)), "{script}");
    }
    for script in [
        r".agents\skills\audits\x.mjs",
        r"audit\x.mjs",
        r"D:\.agents\skills\audit\x.mjs",
    ] {
        assert_eq!(runs(script), None, "{script}");
    }
}

#[test]
fn parts_that_do_not_follow_say_nothing() {
    let parser = Parser::default();
    let events = sent("arrive", AUDIT, "", &[TEXT, PACKED]);
    // Without the first, which says what it is.
    assert_eq!(told(&parser, &events[1..]), []);
    // Two that come at once: the second counts.
    assert_eq!(told(&parser, &events[..3]), []);
    assert_eq!(told(&parser, &events).len(), 1);
    // What follows nothing.
    assert_eq!(told(&parser, &events[2..3]), []);
}

#[test]
fn what_was_told_outlives_the_process() {
    let dir = tempfile::tempdir().unwrap();
    let section = SkillsSection {
        file: dir.path().join("skills.json"),
    };
    let events = sent("arrive", AUDIT, "", &[TEXT, PACKED]);
    assert_eq!(told(&Parser::open(&section), &events).len(), 1);
    let again = Parser::open(&section);
    assert_eq!(told(&again, &events), []);
    assert!(
        again
            .hear(&start(50, &format!("{AUDIT}/x.mjs"), Start::default()))
            .is_some()
    );
    // A file that says nothing is as none.
    std::fs::write(&section.file, UNKNOWN_ADDRESS).unwrap();
    assert_eq!(told(&Parser::open(&section), &events).len(), 1);
}

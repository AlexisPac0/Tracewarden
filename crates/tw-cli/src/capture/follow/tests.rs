//! Following PipeWire: who is told, and when.

use std::fs;

use super::super::Judge;
use super::super::linux::tests::script;
use super::*;
use tw_schema::alert::Severity;

fn spotter() -> Spotter {
    let rule = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../rules/devices/TW-PHY-006.toml"
    );
    let judge = Judge::load(Path::new(rule), Path::new("/nonexistent")).unwrap();
    Spotter::new(Finder::new(judge))
}

/// This very process takes a picture, as object 3; `link` says whether the link is in use.
fn film(link: &str) -> String {
    let pid = std::process::id();
    format!(
        r#"[{{"id":1,"type":"PipeWire:Interface:Node","info":{{"props":{{"media.class":"Video/Source","media.role":"Camera"}}}}}},
            {{"id":2,"type":"PipeWire:Interface:Node","info":{{"props":{{"client.id":3}}}}}},
            {{"id":3,"type":"PipeWire:Interface:Client","info":{{"props":{{"pipewire.sec.pid":{pid}}}}}}},
            {{"id":4,"type":"PipeWire:Interface:Link","info":{{"output-node-id":1,"input-node-id":2,"state":"{link}"}}}}]"#
    )
}

fn graph(json: &str) -> Graph {
    let mut graph = Graph::default();
    graph.update(serde_json::from_str(json).unwrap());
    graph
}

#[test]
fn a_program_is_told_when_it_starts_and_not_again_for_ten_minutes() {
    let mut spotter = spotter();
    let start = Instant::now();
    let at = |secs| start + Duration::from_secs(secs);
    let (on, off) = (graph(&film("active")), graph(&film("paused")));
    let told = spotter.look(&on, at(0));
    assert_eq!(told.len(), 1);
    let ours = fs::read_link("/proc/self/exe").unwrap();
    assert_eq!(told[0].user.program, ours.to_str().unwrap());
    assert_eq!(
        (told[0].feature.as_str(), told[0].severity),
        ("TW-PHY-006", Severity::Medium)
    );
    assert!(spotter.look(&off, at(1)).is_empty());
    assert!(spotter.look(&on, at(2)).is_empty(), "again too soon");
    assert!(spotter.look(&on, at(700)).is_empty(), "it never stopped");
    assert!(spotter.look(&off, at(701)).is_empty());
    assert_eq!(spotter.look(&on, at(702)).len(), 1);
}

#[test]
fn an_expected_program_is_not_told() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let ours = fs::read_link("/proc/self/exe").unwrap();
    fs::write(&config, format!("[capture]\nallow = [{ours:?}]\n")).unwrap();
    let rule = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/devices/TW-PHY-006.toml");
    let mut spotter = Spotter::new(Finder::new(Judge::load(&rule, &config).unwrap()));
    let told = spotter.look(&graph(&film("active")), Instant::now());
    assert!(told.is_empty(), "{told:?}");
}

/// Runs `text` as PipeWire's tool, until `count` things were heard or two seconds passed.
fn hear(text: &str, count: usize) -> Vec<Heard> {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("pw-dump");
    script(&program, &format!("cd '{}'\n{text}", dir.path().display()));
    fs::write(dir.path().join("off"), film("paused")).unwrap();
    fs::write(dir.path().join("on"), film("active")).unwrap();
    let (send, heard) = mpsc::sync_channel(MAX_WAITING);
    let spotter = spotter();
    thread::spawn(move || follow(&program, spotter, &send, Duration::from_millis(20)));
    let end = Instant::now() + Duration::from_secs(2);
    let mut found = Vec::new();
    while found.len() < count {
        match heard.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(one) => found.push(one),
            Err(_) => break,
        }
    }
    found
}

#[test]
fn pipewire_is_followed_as_it_changes_and_after_it_restarts() {
    let follows = r#"[ "$1" = --monitor ] || exit 1; cat off; sleep 0.1; cat on; exec sleep 60"#;
    let heard = hear(follows, 1);
    assert!(matches!(heard[..], [Heard::Spotted(_)]), "{heard:?}");
    // It leaves in the middle of a word, and comes back: nothing to say.
    let restarts =
        r#"if [ -e again ]; then cat on; exec sleep 60; fi; touch again; cat off; printf '[{"id"'"#;
    let heard = hear(restarts, 1);
    assert!(matches!(heard[..], [Heard::Spotted(_)]), "{heard:?}");
}

#[test]
fn a_silence_that_lasts_is_told_once() {
    // Answers, and is stopped in the middle of a word, again and again: that is not silence.
    let heard = hear(r#"cat off; printf '[{"id"'"#, 1);
    assert!(heard.is_empty(), "{heard:?}");
    let heard = hear(
        "echo x >> tries; [ $(wc -l < tries) -ge 3 ] || exit 1; exit 1",
        2,
    );
    let [Heard::Deaf(reason)] = &heard[..] else {
        panic!("{heard:?}");
    };
    assert!(reason.contains("does not answer"), "{reason}");
    let (send, heard) = mpsc::sync_channel(MAX_WAITING);
    let spotter = spotter();
    let program = PathBuf::from("/nonexistent/pw-dump");
    thread::spawn(move || follow(&program, spotter, &send, Duration::from_millis(20)));
    thread::sleep(Duration::from_millis(300));
    let heard: Vec<Heard> = heard.try_iter().collect();
    let [Heard::Deaf(reason)] = &heard[..] else {
        panic!("{heard:?}");
    };
    assert!(reason.contains("is missing"), "{reason}");
}

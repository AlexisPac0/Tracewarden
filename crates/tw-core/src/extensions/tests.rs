#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::json;
use tw_schema::{Hostname, LogRecord, RawText, Timestamp};

use super::*;

const FILE: &str = "/home/al/.config/google-chrome/Default/Preferences";

fn piece(path: &str, action: &str, text: &str) -> Event {
    let record = LogRecord::new(RawText::new(text).unwrap());
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new(RAW).unwrap(),
        action: Action::new(action).unwrap(),
        body: Body::Log(record.read_from(FilePath::new(path).unwrap())),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

/// A file of Chrome with these: a number, where it comes from, and its folder.
fn chrome(all: &[(&str, u64, &str)]) -> String {
    let settings: serde_json::Map<String, serde_json::Value> = all
        .iter()
        .map(|(id, location, path)| {
            let one =
                json!({ "location": location, "from_webstore": *location != 4, "path": path });
            ((*id).to_owned(), one)
        })
        .collect();
    json!({ "extensions": { "settings": settings } }).to_string()
}

/// What is told of a file: what happened, the number, and where it comes from.
fn told(parser: &Parser, text: &str) -> Vec<(String, String, Origin)> {
    let events = parser.parse(&piece(FILE, "whole", text)).unwrap();
    let brief = |event: Event| {
        assert_eq!(event.source.as_str(), SOURCE);
        let Body::Extension(extension) = event.body else {
            panic!("{event:?}");
        };
        (
            event.action.as_str().to_owned(),
            extension.id.as_str().to_owned(),
            extension.origin,
        )
    };
    events.into_iter().map(brief).collect()
}

fn add(id: &str, origin: Origin) -> (String, String, Origin) {
    ("add".to_owned(), id.to_owned(), origin)
}

#[test]
fn what_was_there_is_known_and_the_rest_is_told_once() {
    let parser = Parser::default();
    let first = [("aaaa", 1, "aaaa/1"), ("bbbb", 4, "/home/al/mine")];
    assert_eq!(told(&parser, &chrome(&first)), []);
    let more = [first[0], first[1], ("cccc", 4, "/tmp/x"), ("dddd", 7, "d")];
    let expected = [add("cccc", Origin::Folder), add("dddd", Origin::Policy)];
    assert_eq!(told(&parser, &chrome(&more)), expected);
    assert_eq!(told(&parser, &chrome(&more)), []);
    // Taken away, then back from the same place.
    assert_eq!(told(&parser, &chrome(&first)), []);
    assert_eq!(told(&parser, &chrome(&more)), []);
}

#[test]
fn one_that_takes_the_place_of_another_is_told() {
    let parser = Parser::default();
    let _ = told(&parser, &chrome(&[("aaaa", 1, "aaaa/1")]));
    // An update is no news.
    assert_eq!(told(&parser, &chrome(&[("aaaa", 1, "aaaa/2")])), []);
    let moved = |origin| ("move".to_owned(), "aaaa".to_owned(), origin);
    let other = chrome(&[("aaaa", 4, "/tmp/x")]);
    assert_eq!(told(&parser, &other), [moved(Origin::Folder)]);
    let elsewhere = chrome(&[("aaaa", 4, "/tmp/y")]);
    assert_eq!(told(&parser, &elsewhere), [moved(Origin::Folder)]);
}

#[test]
fn a_file_comes_in_pieces_and_a_lost_one_makes_no_noise() {
    let parser = Parser::default();
    let _ = told(&parser, &chrome(&[]));
    let text = chrome(&[("aaaa", 4, "/tmp/x")]);
    let (start, rest) = text.split_at(10);
    let (more, end) = rest.split_at(10);
    let gives = |action, text| {
        parser
            .parse(&piece(FILE, action, text))
            .map(|events| events.len())
    };
    // The start is lost, then the middle: what is left is not a file.
    assert_eq!(gives("end", end), Some(0));
    assert_eq!(gives("start", start), Some(0));
    assert_eq!(gives("end", end), Some(0));
    for (action, text, expected) in [("start", start, 0), ("more", more, 0), ("end", end, 1)] {
        assert_eq!(gives(action, text), Some(expected), "{action}");
    }
}

#[test]
fn other_records_are_for_others() {
    let parser = Parser::default();
    let mut web = piece("/var/log/nginx/access.log", "lines", "x");
    web.source = Source::new("logs.web").unwrap();
    assert_eq!(parser.parse(&web), None);
    // One that no browser writes.
    let odd = piece("/home/al/x", "whole", "{}");
    assert_eq!(parser.parse(&odd), Some(Vec::new()));
}

#[test]
fn a_new_profile_only_tells_what_runs_from_a_folder() {
    let dir = tempfile::tempdir().unwrap();
    let section = ExtensionsSection {
        file: dir.path().join("extensions.json"),
    };
    let all = chrome(&[
        ("aaaa", 1, "aaaa/1"),
        ("bbbb", 4, "/tmp/x"),
        ("cccc", 7, "c"),
    ]);
    let new = |parser: &Parser, name: &str, later: i128| {
        let mut event = piece(&FILE.replace("Default", name), "whole", &all);
        let time = event.time.as_unix_nanos() + later * 1_000_000_000;
        event.time = Timestamp::from_unix_nanos(time).unwrap();
        parser.parse(&event).unwrap().len()
    };
    let parser = Parser::open(&section);
    // Those that were there before come one after the other.
    assert_eq!(new(&parser, "Default", 0), 0);
    assert_eq!(new(&parser, "Profile 1", 300), 0);
    assert_eq!(new(&parser, "Profile 2", 700), 1);
    // The next time, it is no longer new.
    assert_eq!(new(&Parser::open(&section), "Profile 3", 0), 1);
}

#[test]
fn it_is_remembered_from_one_run_to_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let section = ExtensionsSection {
        file: dir.path().join("extensions.json"),
    };
    let first = chrome(&[("aaaa", 4, "/home/al/mine")]);
    assert_eq!(told(&Parser::open(&section), &first), []);
    let parser = Parser::open(&section);
    let more = chrome(&[("aaaa", 4, "/home/al/mine"), ("bbbb", 6, "b")]);
    assert_eq!(told(&parser, &more), [add("bbbb", Origin::Program)]);
    assert_eq!(told(&Parser::open(&section), &more), []);
    // A damaged file: as at the first run.
    std::fs::write(&section.file, "{").unwrap();
    assert_eq!(told(&Parser::open(&section), &more), []);
}

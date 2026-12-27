//! Blocks of lines through the whole reader.

use std::time::Instant;

use tw_schema::{Category, Hostname, LogRecord, Sign, Timestamp};

use super::*;

const LOG: &str = "/var/log/nginx/access.log";

fn block(lines: impl Into<Vec<u8>>) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new("scan.web").unwrap(),
        action: Action::new("lines").unwrap(),
        body: Body::Log(LogRecord::truncating(lines).read_from(FilePath::new(LOG).unwrap())),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn line(ip: &str, second: u32, uri: &str, status: u16) -> String {
    format!(
        "{ip} - - [23/Dec/2026:09:55:{second:02} +0000] \"GET {uri} HTTP/1.1\" {status} 5 \"-\" \"x\"\n"
    )
}

#[test]
fn only_what_matters_becomes_an_event() {
    let parser = Parser::default();
    let lines = [
        line("203.0.113.7", 1, "/", 200),
        line("203.0.113.7", 2, "/missing", 404),
        line("203.0.113.8", 3, "/.env", 200),
        "not a line\n\n".to_owned(),
        line("203.0.113.8", 4, "/", 304),
        line("203.0.113.8", 5, "/", 502),
    ]
    .concat();
    let events = parser.parse(&block(lines)).unwrap();
    let seen: Vec<_> = events
        .iter()
        .map(|event| match &event.body {
            Body::WebRequest(web) => (
                web.source.ip().to_string(),
                web.status,
                web.sign,
                event.time.to_string(),
            ),
            other => panic!("{other:?}"),
        })
        .collect();
    let expected = [
        ("203.0.113.7", 404, None, "2026-12-23T09:55:02Z"),
        (
            "203.0.113.8",
            200,
            Some(Sign::SecretFile),
            "2026-12-23T09:55:03Z",
        ),
        ("203.0.113.8", 502, None, "2026-12-23T09:55:05Z"),
    ];
    assert_eq!(
        seen,
        expected.map(|(ip, status, sign, time)| (ip.to_owned(), status, sign, time.to_owned()))
    );
    for event in &events {
        assert_eq!(event.category(), Category::WebRequest);
        assert_eq!(event.source.as_str(), SOURCE);
        assert_eq!(event.caused_by, None);
        assert_eq!(event.host.as_str(), "srv-01");
        // What is built can be read back.
        let json = event.to_json().unwrap();
        assert_eq!(&Event::from_json(json.as_bytes()).unwrap(), event);
    }
    let counts = parser.counts();
    assert_eq!(
        (
            counts.requests,
            counts.events,
            counts.held_back,
            counts.unreadable
        ),
        (5, 3, 0, 1)
    );
}

#[test]
fn a_flood_is_held_back_and_does_not_hide_what_was_served() {
    let parser = Parser::default();
    let flood: String = (0..400)
        .map(|_| line("203.0.113.7", 1, "/x", 404))
        .collect();
    let told = parser.parse(&block(flood)).unwrap().len();
    assert_eq!(told, 120);
    assert_eq!(parser.counts().held_back, 280);
    let after = line("203.0.113.7", 2, "/.env", 200);
    // Clones count together.
    assert_eq!(parser.clone().parse(&block(after)).unwrap().len(), 1);
    assert_eq!(parser.counts().events, 121);
}

#[test]
fn a_site_that_answers_anything_with_its_home_page_serves_no_secret() {
    let parser = Parser::default();
    let sized = |uri: &str, size: u32| {
        line("203.0.113.7", 1, uri, 200).replace("200 5", &format!("200 {size}"))
    };
    let lines = [
        sized("/", 1500),
        sized("/.env", 1500),
        sized("/.git/config", 90),
        // Refused: nothing was served, whatever its length.
        line("203.0.113.7", 1, "/backup.sql", 404).replace("404 5", "404 1500"),
    ]
    .concat();
    let events = parser.parse(&block(lines)).unwrap();
    let fallbacks: Vec<_> = events
        .iter()
        .map(|event| match &event.body {
            Body::WebRequest(web) => (web.size, web.is_fallback),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        fallbacks,
        [(Some(1500), true), (Some(90), false), (Some(1500), false)]
    );
}

#[test]
fn a_record_of_journald_is_not_for_this_module() {
    let mut event = block(line("203.0.113.7", 1, "/.env", 200));
    event.body = Body::Log(LogRecord::truncating(line("203.0.113.7", 1, "/.env", 200)));
    assert_eq!(Parser::default().parse(&event), None);
}

#[test]
fn hostile_bytes_are_read_without_harm() {
    let parser = Parser::default();
    let mut lines: Vec<u8> = (0..=255).collect();
    lines.extend(b"\n1.1.1.1 - - [23/Dec/2026:09:55:01 +0000] \"\\\"\\x\\\" 400 0 \"\\\n");
    lines.extend(b"1.1.1.1 - - [23/Dec/2026:09:55:01 +0000] \"\\xff\\x00%\" 400 0 \"%");
    let events = parser.parse(&block(lines)).unwrap();
    assert_eq!((events.len(), parser.counts().unreadable), (1, 3));
}

/// Not a test of speed on a slow machine: only that no line costs far more than another.
#[test]
fn the_longest_line_is_read_in_no_time() {
    let parser = Parser::default();
    for piece in ["%25", "/..", "/*", "../", ";", "\\x25", "${", "%u00", " "] {
        let uri = piece.repeat(60_000 / piece.len());
        let start = Instant::now();
        let events = parser
            .parse(&block(line("203.0.113.7", 1, &uri, 400)))
            .unwrap();
        assert_eq!(events.len(), 1, "{piece}");
        assert!(
            start.elapsed().as_millis() < 1000,
            "{piece}: {:?}",
            start.elapsed()
        );
    }
}

#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_schema::{Argv, FilePath, Hostname, Process, Start, Timestamp};

use super::*;

fn event(source: &str, body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new(source).unwrap(),
        action: Action::new("x").unwrap(),
        body,
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn start(by: &str, command: &str, uid: u32) -> Event {
    let argv: Vec<&str> = command.split(' ').collect();
    let body = Body::Act {
        actor: Process {
            pid: 7,
            ppid: Some(1),
            uid,
            exe: FilePath::new(by).unwrap(),
        },
        target: Target::Process(ProcessTarget {
            exe: FilePath::new("/usr/bin/systemctl").unwrap(),
            argv: Argv::truncating(argv),
            start: Start {
                uid: Some(uid),
                ..Start::default()
            },
        }),
    };
    event(STARTS, body)
}

/// What the sensor sees, whoever did it.
fn off() -> Event {
    let body = Body::System(SystemChange {
        what: Trace::FirewallOff,
        name: Some(SystemName::truncating("firewalld")),
        exe: None,
        pid: None,
        command: None,
        user: None,
        is_suspicious: true,
    });
    event(SEEN, body)
}

fn command(event: &Event) -> Option<String> {
    let Body::System(change) = &event.body else {
        panic!("{event:?}");
    };
    let command = change.command.as_ref()?;
    Some(String::from_utf8(command.text().as_bytes().to_vec()).unwrap())
}

const STOP: &str = "systemctl stop firewalld";

#[test]
fn the_command_is_told_and_what_the_sensor_sees_after_it_is_not() {
    let parser = Parser::default();
    let now = Instant::now();
    let started = start("/usr/bin/bash", STOP, 0);
    let mut told = parser.parse(&started, now).unwrap();
    assert_eq!(told.caused_by, Some(started.id));
    assert_eq!(command(&told).as_deref(), Some(STOP));
    assert!(parser.settle(&mut told, now));
    assert!(!parser.settle(&mut off(), now + Duration::from_secs(40)));
    // Another time.
    let mut later = off();
    assert!(parser.settle(&mut later, now + Duration::from_secs(400)));
    assert_eq!(command(&later), None);
}

#[test]
fn one_who_has_to_ask_is_only_told_once_it_is_off() {
    let parser = Parser::default();
    let now = Instant::now();
    let started = start("/usr/bin/bash", STOP, 1000);
    assert_eq!(parser.parse(&started, now), None);
    let mut seen = off();
    assert!(parser.settle(&mut seen, now + Duration::from_secs(40)));
    assert_eq!(command(&seen).as_deref(), Some(STOP));
    assert_eq!(seen.caused_by, Some(started.id));
}

#[test]
fn what_systemd_runs_and_what_a_container_does_say_nothing() {
    let parser = Parser::default();
    let now = Instant::now();
    let by_systemd = start("/usr/lib/systemd/systemd-executor", "nft flush ruleset", 0);
    assert_eq!(parser.parse(&by_systemd, now), None);
    let mut inside = start("/usr/bin/bash", "iptables -F", 0);
    let Body::Act {
        target: Target::Process(started),
        ..
    } = &mut inside.body
    else {
        panic!("{inside:?}");
    };
    started.start.own_network = true;
    assert_eq!(parser.parse(&inside, now), None);
}

#[test]
fn the_rest_goes_through() {
    let parser = Parser::default();
    let now = Instant::now();
    let mut started = start("/usr/bin/bash", "ls", 0);
    assert_eq!(parser.parse(&started, now), None);
    assert!(parser.settle(&mut started, now) && parser.settle(&mut started, now));
}

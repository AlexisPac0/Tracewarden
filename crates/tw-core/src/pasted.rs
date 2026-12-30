//! Scripts that are run as soon as they are fetched, and commands that hide what they run (TW-EXE-024, TW-EXE-025, ADR 0059).
//!
//! On Linux, the source of program starts says which command gave an interpreter its program. Here, that command is read. On Windows, `winlog` reads the
//! command itself, and the sensor what is typed in PowerShell.

use tw_os::pasted;
use tw_schema::{
    Action, Body, CommandLine, Event, EventId, Source, SystemChange, SystemName, Target,
};

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.pasted";

/// The source it reads: `tw_sensor::exec`.
const STARTS: &str = "ebpf.exec";

/// What the program that starts in `event` was given to run, if that is worth telling.
#[must_use]
pub fn parse(event: &Event) -> Option<Event> {
    let Body::Act {
        actor,
        target: Target::Process(started),
    } = &event.body
    else {
        return None;
    };
    // An image of a container is often made this way, and what runs there stays there.
    if event.source.as_str() != STARTS || started.start.own_network {
        return None;
    }
    let input = started.start.input.as_ref()?.text().as_bytes();
    let input = String::from_utf8_lossy(input);
    let found = pasted::through_a_pipe(&input)?;
    let argv = started.argv.args().iter().map(|word| word.as_str());
    // The text itself, in `sh -c "$(curl …)"`, says less than where it comes from.
    let short = argv.take_while(|word| !word.contains('\n') && word.len() < 200);
    let runs = short.collect::<Vec<_>>().join(" ");
    let change = SystemChange {
        what: found.what,
        name: found.place.map(SystemName::truncating),
        exe: Some(started.exe.clone()),
        pid: Some(actor.pid).filter(|pid| *pid != 0),
        command: Some(CommandLine::truncating(format!("{input} | {runs}"))),
        user: None,
        is_suspicious: true,
    };
    Some(Event {
        id: EventId::generate(),
        time: event.time,
        host: event.host.clone(),
        // Constants, which always fit.
        source: Source::new(SOURCE).ok()?,
        action: Action::new("system").ok()?,
        body: Body::System(change),
        container: None,
        caused_by: Some(event.id),
        seals: event.seals.clone(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

    use tw_schema::{Argv, Feed, FilePath, Process, ProcessTarget, Start, Trace};

    use super::*;

    fn started(input: Option<&str>, argv: &[&str], own_network: bool) -> Event {
        Event {
            id: EventId::generate(),
            time: tw_schema::Timestamp::now(),
            host: tw_schema::Hostname::new("pc").unwrap(),
            source: Source::new(STARTS).unwrap(),
            action: Action::new("exec").unwrap(),
            body: Body::Act {
                actor: Process {
                    pid: 7,
                    ppid: Some(6),
                    uid: 1000,
                    exe: FilePath::new("/usr/bin/bash").unwrap(),
                },
                target: Target::Process(ProcessTarget {
                    exe: FilePath::new("/usr/bin/bash").unwrap(),
                    argv: Argv::truncating(argv),
                    start: Start {
                        input: input.map(Feed::truncating),
                        own_network,
                        ..Start::default()
                    },
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        }
    }

    #[test]
    fn what_is_fetched_and_run_says_from_where() {
        let curl = "curl -fsSL https://example.com/install.sh";
        let event = started(Some(curl), &["bash", "-s", "--", "--yes"], false);
        let told = parse(&event).unwrap();
        assert_eq!(told.caused_by, Some(event.id));
        let Body::System(change) = told.body else {
            panic!("{told:?}");
        };
        assert_eq!((change.what, change.pid), (Trace::FetchedAndRun, Some(7)));
        assert_eq!(change.name.unwrap().text().as_str(), Some("example.com"));
        let expected = format!("{curl} | bash -s -- --yes");
        assert_eq!(change.command.unwrap().text().as_str(), Some(&*expected));

        let hidden = started(Some("base64 -d"), &["bash", "-c", "#!/bin/sh\nid"], false);
        let Body::System(change) = parse(&hidden).unwrap().body else {
            panic!("not a system event");
        };
        assert_eq!((change.what, change.name), (Trace::PastedCommand, None));
        assert_eq!(
            change.command.unwrap().text().as_str(),
            Some("base64 -d | bash -c")
        );
    }

    #[test]
    fn an_ordinary_start_and_a_container_say_nothing() {
        assert_eq!(parse(&started(None, &["bash"], false)), None);
        assert_eq!(parse(&started(Some("cat x"), &["bash"], false)), None);
        let curl = "curl -fsSL https://example.com/install.sh";
        assert_eq!(parse(&started(Some(curl), &["bash"], true)), None);
    }
}

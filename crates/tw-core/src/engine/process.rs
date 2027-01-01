//! The process that an event is about, which the owner can have stopped from its alert (ADR 0061).

use tw_api::ProcessStatus;
use tw_schema::escape::is_printable;
use tw_schema::{Body, Event, FilePath, Target};

/// Longest path that goes with an alert, in bytes: it would take the place of others in an answer.
const LONGEST: usize = 256;

/// The process that did what `event` says; `None` if it is not known, or if it is no program of the owner that did it.
pub(super) fn of(event: &Event) -> Option<ProcessStatus> {
    let (pid, program) = match &event.body {
        // Who opens sessions did as it was asked.
        Body::Act {
            target: Target::Authentication(_),
            ..
        } => return None,
        Body::Act {
            actor,
            target: Target::Process(process),
        } => {
            // The log of Windows gives the number of both, and does not say who started the first. Elsewhere, the actor has the number of what starts.
            let own = actor.ppid.map(|_| actor.pid);
            (process.start.pid.or(own)?, &process.exe)
        }
        Body::Act { actor, .. } => (actor.pid, &actor.exe),
        Body::System(change) => (change.pid?, change.exe.as_ref()?),
        _ => return None,
    };
    let is_short = |path: &&FilePath| {
        path.as_str().len() <= LONGEST && path.as_str().chars().all(is_printable)
    };
    (pid > 1).then(|| ProcessStatus {
        pid,
        seen: event.time,
        program: Some(program).filter(is_short).cloned(),
    })
}

#[cfg(test)]
mod tests {
    use tw_schema::{
        Action, Argv, AuthenticationTarget, EventId, FileTarget, Hostname, Keyword, Outcome,
        Process, ProcessTarget, Source, Start, SystemChange, Timestamp, Trace, UserName,
    };

    use super::*;

    fn path(path: &str) -> FilePath {
        FilePath::new(path).unwrap()
    }

    fn event(body: Body) -> Event {
        Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: Hostname::new("pc").unwrap(),
            source: Source::new("test").unwrap(),
            action: Action::new("test").unwrap(),
            body,
            container: None,
            caused_by: None,
            seals: Vec::new(),
        }
    }

    fn act(ppid: Option<u32>, target: Target) -> Event {
        let actor = Process {
            pid: 42,
            ppid,
            uid: 1000,
            exe: path("/usr/bin/bash"),
        };
        event(Body::Act { actor, target })
    }

    fn starts(ppid: Option<u32>, pid: Option<u32>) -> Event {
        let start = Start {
            pid,
            ..Start::default()
        };
        let target = ProcessTarget {
            exe: path("/tmp/x"),
            argv: Argv::truncating(["x"]),
            start,
        };
        act(ppid, Target::Process(target))
    }

    fn found(event: &Event) -> Option<(u32, String)> {
        let process = of(event)?;
        assert_eq!(process.seen, event.time);
        Some((process.pid, process.program?.as_str().to_owned()))
    }

    #[test]
    fn what_starts_is_told_apart_from_what_started_it() {
        let x = |pid| Some((pid, "/tmp/x".to_owned()));
        assert_eq!(found(&starts(Some(41), None)), x(42), "Linux");
        assert_eq!(found(&starts(None, Some(43))), x(43), "the log of Windows");
        // Stopping the desktop, that started it, would be a mistake.
        assert_eq!(found(&starts(None, None)), None);
    }

    #[test]
    fn who_did_it_is_known_or_nobody_is() {
        let file = |path: FilePath| {
            Target::File(FileTarget {
                path,
                secret: None,
                scrambled: true,
                script: None,
                assistant: None,
            })
        };
        let opened = act(None, file(path("/home/a/x.jpg")));
        assert_eq!(found(&opened), Some((42, "/usr/bin/bash".to_owned())));
        let mut nobody = opened;
        if let Body::Act { actor, .. } = &mut nobody.body {
            actor.pid = 0;
        }
        assert_eq!(of(&nobody), None);
        let login = Target::Authentication(AuthenticationTarget {
            service: Keyword::new("sshd").unwrap(),
            outcome: Outcome::Failure,
            user: UserName::truncating("al"),
            method: None,
            source: None,
        });
        assert_eq!(of(&act(None, login)), None);
        let change = |pid| {
            event(Body::System(SystemChange {
                what: Trace::PastedCommand,
                name: None,
                exe: Some(path("/usr/bin/bash")),
                pid,
                command: None,
                user: None,
                is_suspicious: true,
            }))
        };
        assert_eq!(
            found(&change(Some(44))),
            Some((44, "/usr/bin/bash".to_owned()))
        );
        assert_eq!(of(&change(None)), None);
    }

    #[test]
    fn a_path_that_cannot_be_shown_is_left_out() {
        for odd in [format!("/{}", "x".repeat(300)), "/tmp/\u{202e}x".to_owned()] {
            let mut event = starts(Some(41), None);
            if let Body::Act {
                target: Target::Process(process),
                ..
            } = &mut event.body
            {
                process.exe = path(&odd);
            }
            let process = of(&event).unwrap();
            assert_eq!((process.pid, process.program), (42, None));
        }
    }
}

//! What `tw-core` has to know before an event, for the story of an alert (ADR 0062): the program that did it, and those that started it.
//!
//! What repeats is not told ([`super`]), and what was there before the sensor was never seen to start. Here, each is told once, right before the first thing that it
//! or one of its children does, as a start that is no news: no rule looks at it.

use std::fs;

use tw_program::readable;
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, KNOWN_START, Process, ProcessTarget,
    Source, Start, Target, Timestamp,
};

use super::{Recent, SOURCE, UNKNOWN};
use crate::client::Before;

/// How far up it goes.
const MAX_ABOVE: usize = 12;

/// Longest command kept of a process, in bytes: enough to recognise it.
pub(super) const MAX_COMMAND: usize = 160;

/// A process, as it is remembered.
#[derive(Debug, Clone)]
pub(super) struct Entry {
    pub(super) process: Process,
    pub(super) script: Option<FilePath>,
    /// What it was asked: the first arguments.
    pub(super) args: Vec<String>,
    pub(super) at: Timestamp,
    /// With which connection to `tw-core` it was told.
    pub(super) told: Option<u64>,
}

/// The first of `args`, as long as they are short together.
pub(super) fn cut(args: &[String]) -> Vec<String> {
    let mut left = MAX_COMMAND;
    let kept = args.iter().map_while(|arg| {
        if left == 0 {
            return None;
        }
        let end = (0..=arg.len().min(left))
            .rev()
            .find(|end| arg.is_char_boundary(*end))?;
        left = if end < arg.len() { 0 } else { left - end };
        Some(arg[..end].to_owned())
    });
    kept.collect()
}

/// Tells who did what an event says, before it.
#[derive(Debug)]
pub struct Tale {
    recent: Recent,
    host: Hostname,
    source: Source,
    action: Action,
}

impl Tale {
    /// From what `recent` remembers.
    ///
    /// # Errors
    ///
    /// Fails if the machine has no name.
    pub fn new(recent: Recent) -> std::io::Result<Self> {
        let failed = std::io::Error::other;
        Ok(Self {
            recent,
            host: crate::host::this_host().map_err(failed)?,
            source: Source::new(SOURCE).map_err(failed)?,
            action: Action::new(KNOWN_START).map_err(failed)?,
        })
    }

    fn event(&self, entry: &Entry, above: Option<&Entry>) -> Option<Event> {
        let exe = above.map_or_else(
            || FilePath::new(UNKNOWN).ok(),
            |above| Some(above.process.exe.clone()),
        );
        Some(Event {
            id: EventId::generate(),
            time: entry.at,
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor: Process {
                    exe: exe?,
                    ..entry.process.clone()
                },
                target: Target::Process(ProcessTarget {
                    exe: entry.process.exe.clone(),
                    argv: Argv::truncating(&entry.args),
                    start: Start {
                        uid: Some(entry.process.uid),
                        script: entry.script.clone(),
                        ..Start::default()
                    },
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        })
    }
}

impl Before for Tale {
    fn before(&self, event: &Event, connection: u64) -> Vec<Event> {
        let Some(actor) = event.actor().filter(|actor| actor.pid > 1) else {
            return Vec::new();
        };
        let is_a_start =
            matches!(event.target(), Some(Target::Process(_))) && event.source == self.source;
        let mut known = self.recent.lock();
        let mut pid = Some(actor.pid);
        if is_a_start {
            // It is told by the event itself.
            if let Some(entry) = known.programs.get_mut(&actor.pid) {
                entry.told = Some(connection);
            }
            pid = actor.ppid;
        }
        // Those to tell, from the nearest up, then the one above them all, which was told before.
        let mut fresh: Vec<Entry> = Vec::new();
        let mut last = None;
        while let Some(next) = pid.filter(|pid| *pid > 1 && fresh.len() < MAX_ABOVE) {
            if !known.programs.contains_key(&next) {
                match read(next) {
                    Some(entry) => known.add(entry),
                    None => break,
                }
            }
            let Some(entry) = known.programs.get_mut(&next) else {
                break;
            };
            if entry.told == Some(connection) {
                last = Some(entry.clone());
                break;
            }
            entry.told = Some(connection);
            pid = entry.process.ppid;
            fresh.push(entry.clone());
        }
        drop(known);
        let above = fresh.iter().skip(1).map(Some).chain([last.as_ref()]);
        let told = fresh.iter().zip(above);
        let mut events: Vec<Event> = told
            .filter_map(|(entry, above)| self.event(entry, above))
            .collect();
        events.reverse();
        events
    }
}

/// A process that was there before anyone looked, as `/proc` has it.
fn read(pid: u32) -> Option<Entry> {
    let folder = format!("/proc/{pid}");
    let exe = fs::read_link(format!("{folder}/exe")).ok()?;
    let exe = readable(exe.as_os_str());
    let line = fs::read(format!("{folder}/cmdline")).unwrap_or_default();
    let args = line.split(|byte| *byte == 0).filter(|arg| !arg.is_empty());
    let args: Vec<String> = args
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    let status = fs::read_to_string(format!("{folder}/status")).ok()?;
    let uid = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    let at = tw_os::family::started(pid).and_then(|at| Timestamp::from_unix_nanos(at).ok());
    Some(Entry {
        process: Process {
            pid,
            ppid: tw_os::family::parent(pid),
            uid: uid.split_whitespace().next()?.parse().ok()?,
            exe: FilePath::new(exe.strip_suffix(" (deleted)").unwrap_or(&exe)).ok()?,
        },
        script: None,
        args: cut(&args),
        at: at.unwrap_or_else(Timestamp::now),
        told: None,
    })
}

#[cfg(test)]
mod tests {
    use tw_schema::{FileTarget, Secret};

    use super::*;

    fn process(ppid: u32, pid: u32, exe: &str) -> Process {
        Process {
            pid,
            ppid: Some(ppid),
            uid: 1000,
            exe: FilePath::new(exe).unwrap(),
        }
    }

    fn event(tale: &Tale, action: &str, actor: Process, target: Target) -> Event {
        Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: tale.host.clone(),
            source: tale.source.clone(),
            action: Action::new(action).unwrap(),
            body: Body::Act { actor, target },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        }
    }

    fn reads(tale: &Tale, actor: Process) -> Event {
        let target = FileTarget {
            path: FilePath::new("/home/al/.npmrc").unwrap(),
            secret: Some(Secret::PackageToken),
            scrambled: false,
            script: None,
            assistant: None,
        };
        event(tale, "open", actor, Target::File(target))
    }

    /// `pid program < what the parent ran`.
    fn told(events: &[Event]) -> Vec<String> {
        let shown = |event: &Event| {
            assert_eq!(event.action.as_str(), KNOWN_START);
            let (Some(actor), Some(Target::Process(target))) = (event.actor(), event.target())
            else {
                panic!("{event:?}");
            };
            format!(
                "{} {} < {}",
                actor.pid,
                target.exe.as_str(),
                actor.exe.as_str()
            )
        };
        events.iter().map(shown).collect()
    }

    /// Numbers that no process of this machine has: they are above the most that the kernel gives.
    const FAR: u32 = 1 << 30;

    fn known() -> Tale {
        let tale = Tale::new(Recent::default()).unwrap();
        let args = ["x".to_owned(), "y".repeat(500)];
        tale.recent
            .add(process(1, FAR, "/usr/bin/ptyxis"), None, &args);
        tale.recent
            .add(process(FAR, FAR + 1, "/usr/bin/bash"), None, &args);
        tale.recent
            .add(process(FAR + 1, FAR + 2, "/usr/bin/node"), None, &args);
        tale
    }

    #[test]
    fn who_did_it_and_who_started_that_one_are_told_once() {
        let tale = known();
        let opening = reads(&tale, process(FAR + 1, FAR + 2, "/usr/bin/node"));
        let first = tale.before(&opening, 1);
        assert_eq!(
            told(&first),
            [
                format!("{FAR} /usr/bin/ptyxis < unknown"),
                format!("{} /usr/bin/bash < /usr/bin/ptyxis", FAR + 1),
                format!("{} /usr/bin/node < /usr/bin/bash", FAR + 2),
            ]
        );
        assert_eq!(told(&tale.before(&opening, 1)), [""; 0]);
        // Another child, of which only the last is news.
        tale.recent
            .add(process(FAR + 1, FAR + 3, "/usr/bin/curl"), None, &[]);
        let other = reads(&tale, process(FAR + 1, FAR + 3, "/usr/bin/curl"));
        assert_eq!(
            told(&tale.before(&other, 1)),
            [format!("{} /usr/bin/curl < /usr/bin/bash", FAR + 3)]
        );
        // `tw-core` started again: it knows nothing.
        assert_eq!(tale.before(&opening, 2).len(), 3);
    }

    #[test]
    fn a_start_is_not_told_before_itself() {
        let tale = known();
        let Some(Event {
            body: Body::Act { target, .. },
            ..
        }) = tale
            .before(&reads(&tale, process(FAR + 1, FAR + 2, "/usr/bin/node")), 1)
            .pop()
        else {
            panic!();
        };
        tale.recent
            .add(process(FAR + 2, FAR + 4, "/tmp/x"), None, &[]);
        let start = event(
            &tale,
            "exec",
            process(FAR + 2, FAR + 4, "/usr/bin/node"),
            target,
        );
        assert_eq!(told(&tale.before(&start, 2)).len(), 3, "those above it");
        let opening = reads(&tale, process(FAR + 2, FAR + 4, "/tmp/x"));
        assert_eq!(told(&tale.before(&opening, 2)), [""; 0], "it told itself");
    }

    #[test]
    fn what_ran_before_the_sensor_is_read_where_the_kernel_says_it() {
        let tale = Tale::new(Recent::default()).unwrap();
        let me = std::process::id();
        let opening = reads(&tale, process(1, me, "/x"));
        let told = tale.before(&opening, 1);
        let last = told.last().unwrap();
        assert_eq!(last.actor().unwrap().pid, me);
        assert!(last.time <= Timestamp::now());
        let Some(Target::Process(target)) = last.target() else {
            panic!();
        };
        assert_eq!(
            target.exe.as_str(),
            std::env::current_exe().unwrap().to_str().unwrap()
        );
        assert!(
            tale.before(&reads(&tale, process(1, FAR + 9, "/x")), 1)
                .is_empty(),
            "gone"
        );
    }

    #[test]
    fn a_long_command_is_cut_between_two_letters() {
        let args = ["a".to_owned(), "é".repeat(100), "b".to_owned()];
        let cut = cut(&args);
        assert_eq!(cut.len(), 2);
        assert!(cut.iter().map(String::len).sum::<usize>() <= MAX_COMMAND);
        assert!(cut[1].chars().all(|c| c == 'é'));
    }
}

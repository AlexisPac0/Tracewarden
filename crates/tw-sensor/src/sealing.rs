//! Puts in each event the seals of the files that it names, for those that the owner approved with one (ADR 0049).
//!
//! It does not say whether a seal is the right one: `tw-core` does. Nothing is read of the other files, so this costs nothing as long as nothing was approved.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use tw_os::approvals::Followed;
use tw_os::seal::Seals;
use tw_schema::alert::Sha256;
use tw_schema::approval::Seal;
use tw_schema::{Body, Event, FilePath, Target};

/// Knows which files were approved, and seals them.
#[derive(Debug)]
pub(crate) struct Sealing {
    approvals: Followed,
    seals: Seals,
}

impl Sealing {
    /// With the approvals of the file at `path`.
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            approvals: Followed::new(path),
            seals: Seals::default(),
        }
    }

    /// The seals that `event` lacks. A file that cannot be read has none, and so is not the one that was approved.
    pub(crate) fn of(&mut self, event: &Event, now: Instant) -> Vec<Seal> {
        if self.approvals.look(now) {
            match self.approvals.trouble() {
                Some(why) => tracing::error!(why, "what was approved cannot be read"),
                None => tracing::info!(
                    approvals = self.approvals.kept().0.len(),
                    "what was approved was read"
                ),
            }
        }
        let mut found: Vec<Seal> = Vec::new();
        for path in self.approvals.kept().sealed() {
            let is_known = found.iter().any(|seal| is_same(&seal.path, path.as_str()));
            if is_known || found.len() == Seal::MOST || !names(event, path) {
                continue;
            }
            if let Ok(sha256) = seal(&mut self.seals, path.as_str()) {
                found.push(Seal {
                    path: path.clone(),
                    sha256,
                });
            }
        }
        found
    }
}

/// The seal of the file at `path`, as everyone else sees it: systemd gives this service a `/tmp` of its own.
#[cfg(unix)]
fn seal(seals: &mut Seals, path: &str) -> io::Result<Sha256> {
    let of_all = Path::new("/proc/1/root").join(path.trim_start_matches('/'));
    // Without the right to look at the first process, there is only what is seen from here.
    seals.of(&of_all).or_else(|_| seals.of(Path::new(path)))
}

#[cfg(windows)]
fn seal(seals: &mut Seals, path: &str) -> io::Result<Sha256> {
    seals.of(Path::new(path))
}

/// Whether `event` names the program or the script at `path`.
fn names(event: &Event, path: &FilePath) -> bool {
    let is_it = |file: &FilePath| is_same(file, path.as_str());
    match &event.body {
        Body::Act { actor, target } => {
            is_it(&actor.exe)
                || match target {
                    Target::Process(process) => {
                        is_it(&process.exe) || process.start.script.as_ref().is_some_and(is_it)
                    }
                    Target::File(file) => file.script.as_ref().is_some_and(is_it),
                    Target::Connection(connection) => is_it(&connection.program),
                    _ => false,
                }
        }
        // The records of Windows are in XML, and `tw-core` reads them.
        Body::Log(log) if cfg!(windows) => {
            let written = path.as_str().replace('&', "&amp;").to_ascii_lowercase();
            let record = String::from_utf8_lossy(log.record().as_bytes()).to_ascii_lowercase();
            record.contains(&written)
        }
        _ => false,
    }
}

/// Capitals do not count on Windows.
fn is_same(file: &FilePath, path: &str) -> bool {
    if cfg!(windows) {
        file.as_str().eq_ignore_ascii_case(path)
    } else {
        file.as_str() == path
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use tw_os::{approvals, seal};
    use tw_schema::approval::{Approval, Approvals, Approved, Right};
    use tw_schema::{Action, EventId, FileTarget, Hostname, Process, Source, Timestamp};

    use super::*;

    fn event(exe: &str, script: Option<&str>) -> Event {
        Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: Hostname::new("pc").unwrap(),
            source: Source::new("test").unwrap(),
            action: Action::new("open").unwrap(),
            body: Body::Act {
                actor: Process {
                    pid: 2,
                    ppid: Some(1),
                    uid: 1000,
                    exe: FilePath::new(exe).unwrap(),
                },
                target: Target::File(FileTarget {
                    path: FilePath::new("/dev/input/event3").unwrap(),
                    secret: None,
                    scrambled: false,
                    script: script.map(|path| FilePath::new(path).unwrap()),
                    assistant: None,
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        }
    }

    #[test]
    fn only_what_was_approved_is_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let (list, script) = (
            dir.path().join("approvals.json"),
            dir.path().join("keys.py"),
        );
        fs::write(&script, "abc").unwrap();
        let script = script.to_str().unwrap();
        let python = "/usr/bin/python3.14";
        let approve = |sha256| {
            let approval = Approval {
                id: EventId::generate(),
                right: Right::Input,
                program: Approved {
                    path: FilePath::new(python).unwrap(),
                    sha256: None,
                },
                script: Some(Approved {
                    path: FilePath::new(script).unwrap(),
                    sha256,
                }),
                tool: None,
                at: Timestamp::now(),
            };
            approvals::save(&list, &Approvals(vec![approval])).unwrap();
        };
        let start = Instant::now();
        let mut sealing = Sealing::new(list.clone());
        let mut seals = |event: &Event, secs| sealing.of(event, start + Duration::from_secs(secs));
        let listens = event(python, Some(script));
        assert_eq!(seals(&listens, 0), []);
        let was = seal::of(Path::new(script)).unwrap();
        approve(Some(was));
        let found = seals(&listens, 1);
        assert_eq!((found.len(), found[0].sha256), (1, was));
        assert_eq!(seals(&event(python, None), 1), []);
        // What is there now, whatever was approved.
        fs::write(script, "abcd").unwrap();
        assert_ne!(seals(&listens, 2)[0].sha256, was);
        fs::remove_file(script).unwrap();
        assert_eq!(seals(&listens, 3), []);
        // One that only root can change needs none.
        fs::write(script, "abc").unwrap();
        approve(None);
        assert_eq!(seals(&listens, 4), []);
    }
}

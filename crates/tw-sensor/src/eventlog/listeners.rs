//! Who listens to the keyboard, records the screen or reads all that is copied (TW-PHY-015 to 018, ADR 0048).
//!
//! The script follows what Windows says of it, which holds no key and nothing that is copied. Here, a paste is told from a program that waits for each
//! copy, and the same program is not told again for a while. Which programs are honest is for the rules.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use tw_os::tools;
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Secret, Source, Target,
    Timestamp,
};

use crate::client::EventSender;

/// The `source` of every event of this module.
const SOURCE: &str = "etw.listeners";

/// The `action` of every event of this module.
const ACTION: &str = "open";

/// How long the same program and user are not told again.
const QUIET: Duration = Duration::from_secs(600);

/// How many copies a program reads at once within [`QUIET`] before it is one that waits for them.
const COPIES: usize = 5;

/// Most programs remembered.
const MOST: usize = 1024;

/// The files where Windows writes, without what tells one from the other.
pub(super) const TRACE: &str = "trace";

/// What the script calls the two traces. Windows keeps one that nobody ends, until it starts again.
const NAMES: [&str; 2] = ["TracewardenTrace0", "TracewardenTrace1"];

/// Ends both, and removes what they wrote in `files`, the path that the script was given.
pub(super) fn end_traces(files: &Path) {
    for (number, name) in NAMES.iter().enumerate() {
        // Each fails when there is none, as usual.
        let _ = tools::run(tools::command("logman").args(["stop", name, "-ets"]));
        let _ = fs::remove_file(format!("{}-{number}.etl", files.display()));
    }
}

/// A program, and who runs it.
type Who = (String, u32);

/// Tells who listens.
pub(super) struct Teller {
    host: Hostname,
    source: Source,
    action: Action,
    sender: EventSender,
    /// When each was told.
    told: HashMap<(Who, Secret), Instant>,
    /// The last copies that each read, and when.
    copies: HashMap<Who, Vec<(u64, Instant)>>,
}

impl Teller {
    pub(super) fn new(sender: EventSender) -> io::Result<Self> {
        Ok(Self {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new(ACTION).map_err(io::Error::other)?,
            sender,
            told: HashMap::new(),
            copies: HashMap::new(),
        })
    }

    /// Tells that `actor`, with the script that it runs, listens; `copy` is the number of what it read in the clipboard.
    pub(super) fn tell(
        &mut self,
        kind: Secret,
        copy: u64,
        (actor, script): (Process, Option<FilePath>),
        now: Instant,
    ) {
        let runs = script.as_ref().unwrap_or(&actor.exe);
        let who = (runs.as_str().to_ascii_lowercase(), actor.uid);
        if kind == Secret::Clipboard && !waits(&mut self.copies, &who, copy, now) {
            return;
        }
        let who = (who, kind);
        let is_recent = |last: &Instant| now.duration_since(*last) < QUIET;
        if self.told.get(&who).is_some_and(is_recent) {
            return;
        }
        // Neither has a place on the disk.
        let Ok(path) = FilePath::new(kind.as_str()) else {
            return;
        };
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor,
                target: Target::File(FileTarget {
                    path,
                    secret: Some(kind),
                    scrambled: false,
                    script,
                    assistant: None,
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        // If the queue is full, it is dropped and counted, and told the next time.
        if self.sender.send(&event) {
            if self.told.len() >= MOST {
                self.told.retain(|_, last| is_recent(last));
            }
            if self.told.len() < MOST {
                self.told.insert(who, now);
            }
        }
    }
}

/// Whether this is one more copy that the program read at once, and enough of them for one that waits for each.
fn waits(
    copies: &mut HashMap<Who, Vec<(u64, Instant)>>,
    who: &Who,
    copy: u64,
    now: Instant,
) -> bool {
    let is_recent = |(_, at): &(u64, Instant)| now.duration_since(*at) < QUIET;
    if copies.len() >= MOST {
        copies.retain(|_, read| read.iter().any(is_recent));
    }
    if copies.len() >= MOST && !copies.contains_key(who) {
        return false;
    }
    let read = copies.entry(who.clone()).or_default();
    read.retain(is_recent);
    // It reads the same one again, in another form.
    if read.iter().all(|(one, _)| *one != copy) {
        read.push((copy, now));
    }
    if read.len() < COPIES {
        return false;
    }
    read.drain(..read.len() - COPIES);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_reads_each_copy_is_told_from_one_that_pastes() {
        let start = Instant::now();
        let mut copies = HashMap::new();
        let mut read = |name: &str, copy, secs| {
            let at = start + Duration::from_secs(secs);
            waits(&mut copies, &(name.to_owned(), 1001), copy, at)
        };
        let told = |copy| (1..=4).contains(&copy);
        for copy in 1..=7 {
            // Twice, as text and as a page.
            assert_eq!(read("spy", copy, copy), !told(copy), "{copy}");
            assert_eq!(read("spy", copy, copy), !told(copy), "{copy}");
        }
        // The same copy again and again is one.
        for _ in 0..9 {
            assert!(!read("other", 3, 8));
        }
        // Now and then, never five in ten minutes.
        for copy in 0..9 {
            assert!(!read("pastes", copy, 200 * copy));
        }
    }
}

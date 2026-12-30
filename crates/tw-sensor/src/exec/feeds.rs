//! Which command gives an interpreter its program, as in `curl … | sh` (TW-EXE-024, TW-EXE-025, ADR 0059).
//!
//! The programs of one line start within a moment, in any order. The kernel says which pipes each has: the output of one is the input of the next. In
//! `sh -c "$(curl …)"` nothing links the two but the shell that started both, a moment apart.
//!
//! Only programs that fetch, decode or pass on are remembered, for two minutes. What they said is not looked at here: `tw-core` does.

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use tw_os::pasted::{self, Part};
use tw_os::script::{self, Fed};
use tw_schema::{Event, Feed};

/// How long after one that fetches started its text can be run: it has to come whole first.
const PATIENCE: Duration = Duration::from_secs(120);

/// How long those of one line take to start.
const TOGETHER: Duration = Duration::from_secs(5);

/// Most that are remembered.
const MOST: usize = 256;

/// Most interpreters that wait for whoever will write to them.
const MOST_WAITING: usize = 64;

/// Longest line that is followed.
const MOST_PARTS: usize = 6;

/// The longest text of one that is not a script: `sh -c 'a; b'` with two lines is.
const SHORT: usize = 200;

/// Those that start others for someone else: whoever started them started those.
const THROUGH: &[&str] = &["sudo", "sudo-rs", "doas", "run0", "pkexec"];

/// What a start says that matters here.
#[derive(Debug, Clone, Copy)]
pub(super) struct Seen<'a> {
    pub(super) pid: u32,
    pub(super) ppid: u32,
    pub(super) exe: &'a str,
    pub(super) args: &'a [String],
    /// The pipes that are its input and its output.
    pub(super) pipes: [Option<NonZeroU32>; 2],
}

/// One that fetches, decodes or passes on.
#[derive(Debug)]
struct Feeder {
    /// Who started it, and who started that one if it is still there: a shell makes a copy of itself first.
    above: [Option<u32>; 2],
    pipes: [Option<NonZeroU32>; 2],
    part: Part,
    command: String,
    at: Instant,
}

/// An interpreter whose program comes from who is not known yet.
#[derive(Debug)]
struct Waiting {
    pipe: NonZeroU32,
    event: Event,
    at: Instant,
}

/// What was seen lately.
#[derive(Debug, Default)]
pub(super) struct Feeds {
    feeders: VecDeque<Feeder>,
    /// The number of each that starts others for someone else, and who started it.
    through: VecDeque<(u32, u32)>,
    waiting: VecDeque<Waiting>,
}

/// What is known of an interpreter that takes its program from elsewhere than a file.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum From {
    /// These commands gave it.
    Known(Feed),
    /// Whoever writes in this pipe will: tell it to [`Feeds::wait`].
    Pipe(NonZeroU32),
}

impl Feeds {
    /// Remembers a start if it can feed another one. `above` says who started a process, `None` once it is gone.
    pub(super) fn note(
        &mut self,
        seen: Seen<'_>,
        above: impl Fn(u32) -> Option<u32>,
        now: Instant,
    ) {
        let name = seen.exe.rsplit('/').next().unwrap_or(seen.exe);
        if THROUGH.contains(&name) {
            if self.through.len() >= MOST {
                self.through.pop_front();
            }
            self.through.push_back((seen.pid, seen.ppid));
        }
        let Some(part) = pasted::part(seen.exe, seen.args) else {
            return;
        };
        while self.feeders.len() >= MOST
            || self
                .feeders
                .front()
                .is_some_and(|first| now.duration_since(first.at) > PATIENCE)
        {
            self.feeders.pop_front();
        }
        self.feeders.push_back(Feeder {
            above: [Some(seen.ppid), above(seen.ppid)],
            pipes: seen.pipes,
            part,
            command: seen.args.join(" "),
            at: now,
        });
    }

    /// Where an interpreter takes its program from, if a command gives it. `open` says which pipe is the file that a process has under a number.
    pub(super) fn of(
        &self,
        seen: Seen<'_>,
        open: impl Fn(u32) -> Option<NonZeroU32>,
        now: Instant,
    ) -> Option<From> {
        match script::fed(seen.exe, seen.args)? {
            Fed::Input => {
                let pipe = seen.pipes[0]?;
                Some(self.known(pipe).unwrap_or(From::Pipe(pipe)))
            }
            Fed::Open(number) => match open(number) {
                Some(pipe) => Some(self.known(pipe).unwrap_or(From::Pipe(pipe))),
                // It read it all already.
                None => self.beside(seen.ppid, TOGETHER, now).map(From::Known),
            },
            // One that was fetched has several lines, or says what reads it.
            Fed::Text(text) => {
                let is_script = text.starts_with("#!") || text.len() > SHORT && text.contains('\n');
                let found = is_script.then(|| self.beside(seen.ppid, PATIENCE, now));
                found.flatten().map(From::Known)
            }
        }
    }

    /// Keeps the event of an interpreter until someone writes in its pipe.
    pub(super) fn wait(&mut self, pipe: NonZeroU32, event: Event, at: Instant) {
        if self.waiting.len() >= MOST_WAITING {
            self.waiting.pop_front();
        }
        self.waiting.push_back(Waiting { pipe, event, at });
    }

    /// Those that waited, and whose program is known to come from somewhere since the last call.
    pub(super) fn ready(&mut self, now: Instant) -> Vec<(Event, Feed)> {
        let mut ready = Vec::new();
        for waiting in std::mem::take(&mut self.waiting) {
            match self.known(waiting.pipe) {
                Some(From::Known(feed)) => ready.push((waiting.event, feed)),
                _ if now.duration_since(waiting.at) <= TOGETHER => self.waiting.push_back(waiting),
                _ => {}
            }
        }
        ready
    }

    /// The commands that write in this pipe, from the first one, if one of them fetches or decodes.
    fn known(&self, pipe: NonZeroU32) -> Option<From> {
        let mut commands = Vec::new();
        let mut next = Some(pipe);
        let mut is_one = false;
        while let Some(pipe) = next.filter(|_| commands.len() < MOST_PARTS) {
            let mut lately = self.feeders.iter().rev();
            let Some(feeder) = lately.find(|feeder| feeder.pipes[1] == Some(pipe)) else {
                break;
            };
            is_one |= feeder.part != Part::Passes;
            commands.push(feeder.command.as_str());
            next = feeder.pipes[0];
        }
        commands.reverse();
        is_one.then(|| From::Known(Feed::truncating(commands.join(" | "))))
    }

    /// The last command that fetched or decoded something for the shell `ppid`.
    fn beside(&self, ppid: u32, within: Duration, now: Instant) -> Option<Feed> {
        let through = |pid: u32| {
            let mut lately = self.through.iter().rev();
            lately.find(|(one, _)| *one == pid).map(|(_, ppid)| *ppid)
        };
        // `sudo` starts another `sudo`, which starts the program.
        let mut shell = ppid;
        for _ in 0..3 {
            shell = through(shell).unwrap_or(shell);
        }
        let mut lately = self.feeders.iter().rev();
        let feeder = lately.find(|feeder| {
            feeder.part != Part::Passes
                && feeder.above.contains(&Some(shell))
                && now.duration_since(feeder.at) <= within
        })?;
        // What it was decoded from, if that is known.
        let whole = feeder.pipes[1].and_then(|pipe| self.known(pipe));
        match whole {
            Some(From::Known(feed)) => Some(feed),
            _ => Some(Feed::truncating(feeder.command.as_str())),
        }
    }
}

#[cfg(test)]
mod tests;

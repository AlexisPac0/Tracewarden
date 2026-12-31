//! Whom to stop when passwords are taken away (ADR 0050).
//!
//! The rules find them, and say which processes did it. On Linux, that is once a program read a secret and goes out. On Windows, who goes out is known too
//! late: a program that reads the passwords of a browser, and is not one, is stopped at once.

use std::collections::VecDeque;
use std::time::Duration;

use tw_engine::Did;
use tw_schema::act::Role;
use tw_schema::alert::FeatureId;
use tw_schema::{FilePath, Timestamp};

use super::{NOT_THERE, PauseMode, Pauses, Waiting, before, show, status};

/// A program that read passwords went to the Internet.
const LEFT: &str = "TW-NET-024";

/// A program that is not a browser read the passwords of one.
const READ: &str = "TW-FIL-004";

/// Most processes remembered, and for how long.
const MAX_ASKED: usize = 256;
const KEPT: Duration = Duration::from_secs(3600);

/// The processes that were asked for.
#[derive(Debug)]
pub(super) struct Thieves {
    mode: PauseMode,
    /// Whether reading is enough.
    at_reading: bool,
    asked: VecDeque<Asked>,
}

/// One of them. Asked once: if its owner has it go on, it is left alone.
#[derive(Debug)]
struct Asked {
    pid: u32,
    /// Windows gives the number of a process that ended to another, sometimes within seconds.
    exe: FilePath,
    role: Role,
    at: Timestamp,
    state: State,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// `tw-act` was not there: said once, tried each time.
    Missed,
    Asked,
    /// Stopped, or it would have been: nothing more is to be done, whatever else it is found to be.
    Stopped,
}

impl Thieves {
    pub(super) fn new(mode: PauseMode) -> Self {
        Self {
            mode,
            at_reading: cfg!(windows),
            asked: VecDeque::new(),
        }
    }

    pub(super) fn mode(&self) -> PauseMode {
        self.mode
    }

    /// Whoever was asked for before is asked for again. Returns the mode that it had.
    pub(super) fn set_mode(&mut self, mode: PauseMode) -> PauseMode {
        if mode != self.mode {
            self.asked.clear();
        }
        std::mem::replace(&mut self.mode, mode)
    }

    /// The process `pid` was stopped, or would have been.
    pub(super) fn stopped(&mut self, pid: u32) {
        for asked in self.asked.iter_mut().filter(|asked| asked.pid == pid) {
            asked.state = State::Stopped;
        }
    }

    fn forget(&mut self, now: Timestamp) {
        let oldest = before(now, KEPT);
        self.asked.retain(|asked| asked.at >= oldest);
    }

    /// Those to stop, each with what it did, when `rule` fired about `who`.
    fn culprits<'d>(&self, rule: &FeatureId, who: &'d [Did]) -> Vec<(&'d Did, Role)> {
        let first = match rule.as_str() {
            LEFT => Role::Sender,
            READ if self.at_reading => Role::Reader,
            _ => return Vec::new(),
        };
        let roles = std::iter::once(first).chain(std::iter::repeat(Role::Reader));
        who.iter()
            .zip(roles)
            // Without a number, it is not known who it was (ADR 0034).
            .filter(|(did, _)| did.process.pid != 0)
            .collect()
    }

    /// Whether it has to be asked for: not yet, or in vain.
    fn is_wanted(&self, did: &Did, role: Role) -> bool {
        !self.asked.iter().any(|asked| {
            asked.is_about(did)
                && (asked.state == State::Stopped
                    || (asked.state == State::Asked && asked.role == role))
        })
    }

    /// Remembers what became of a request; returns whether it is the first time that nobody was there.
    fn note(&mut self, did: &Did, role: Role, left: bool, now: Timestamp) -> bool {
        let is_same = |asked: &Asked| asked.is_about(did) && asked.role == role;
        let is_first = !self.asked.iter().any(is_same);
        self.asked.retain(|asked| !is_same(asked));
        if self.asked.len() >= MAX_ASKED {
            self.asked.pop_front();
        }
        self.asked.push_back(Asked {
            pid: did.process.pid,
            exe: did.process.exe.clone(),
            role,
            at: now,
            state: if left { State::Asked } else { State::Missed },
        });
        !left && is_first
    }
}

impl Asked {
    fn is_about(&self, did: &Did) -> bool {
        self.pid == did.process.pid && self.exe == did.process.exe
    }
}

impl Pauses {
    /// Asks for those of `who` that `rule` found taking passwords away, and that were not asked for yet.
    pub(super) fn stop_thieves(&mut self, rule: &FeatureId, who: &[Did], now: Timestamp) {
        let mode = self.thieves.mode;
        if mode == PauseMode::Off {
            return;
        }
        self.thieves.forget(now);
        for (did, role) in self.thieves.culprits(rule, who) {
            if !self.thieves.is_wanted(did, role) {
                continue;
            }
            let waiting = Waiting {
                pid: did.process.pid,
                uid: did.process.uid,
                role,
                rule: rule.clone(),
                tool: None,
                start: None,
            };
            let shown = status(&waiting, now, Some(&did.process.exe), NOT_THERE);
            let left = self.send(waiting, did.time, mode.simulates());
            if self.thieves.note(did, role, left, now) {
                tracing::error!(
                    pid = did.process.pid,
                    "tw-act is not there: this process goes on with the passwords that it read"
                );
                show(&mut self.latest, shown);
            }
        }
    }
}

#[cfg(test)]
mod tests;

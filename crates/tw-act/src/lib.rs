//! `tw-act`: the process that acts, as root (ADR 0002, ADR 0030).
//!
//! It does one thing: it pauses a process, when `tw-core` asks and if its own checks agree. It listens to nobody: it connects to the
//! socket of `tw-core`, once it knows who holds it ([`link`]). For each request, [`Actor`] holds the process, looks at it,
//! decides, and sends the signal or says that it would have.
//!
//! It must stay small enough to be read line by line.

pub mod link;
mod look;
mod verdict;

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use tw_program::Programs;
use tw_schema::act::{Answer, Ask, Outcome};

/// Most processes paused in [`MINUTE`], simulated ones included: a mistake must have an end.
const MOST: usize = 16;

const MINUTE: Duration = Duration::from_secs(60);

/// Where the control groups of the sessions of users are.
const SESSIONS: &str = "/user.slice/";

/// Answers the requests of `tw-core`.
#[derive(Debug)]
pub struct Actor {
    programs: Programs,
    /// When the last ones were paused.
    paused: VecDeque<Instant>,
    sessions: String,
}

impl Default for Actor {
    fn default() -> Self {
        Self::for_sessions(SESSIONS)
    }
}

impl Actor {
    /// For another place than `/user.slice/`: the processes of a test are in none of them.
    #[doc(hidden)]
    #[must_use]
    pub fn for_sessions(sessions: &str) -> Self {
        Self {
            programs: Programs::default(),
            paused: VecDeque::new(),
            sessions: sessions.to_owned(),
        }
    }

    /// Does what is asked, if nothing speaks against it.
    pub fn answer(&mut self, ask: &Ask) -> Answer {
        let answer = |outcome, process| Answer {
            id: ask.id,
            outcome,
            process,
        };
        if ask.pid <= 1 {
            return answer(Outcome::Vital, None);
        }
        let pid = i32::try_from(ask.pid).ok().and_then(Pid::from_raw);
        // Held first: from here on, this is the same process or none.
        let Some(held) = pid.and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok()) else {
            return answer(Outcome::Gone, None);
        };
        let Some(facts) = look::look(ask.pid, &mut self.programs) else {
            return answer(Outcome::Gone, None);
        };
        let outcome = match verdict::spares(&facts, ask, &self.sessions) {
            Some(why) => why,
            None if !self.has_room() => Outcome::TooMany,
            None if ask.simulate => Outcome::WouldPause,
            None => match pidfd_send_signal(&held, Signal::STOP) {
                Ok(()) => Outcome::Paused,
                Err(Errno::SRCH) => Outcome::Gone,
                Err(error) => {
                    tracing::error!(pid = ask.pid, %error, "cannot pause this process");
                    Outcome::Failed
                }
            },
        };
        if matches!(outcome, Outcome::Paused | Outcome::WouldPause) {
            self.paused.push_back(Instant::now());
        }
        tracing::warn!(
            pid = ask.pid,
            uid = facts.process.uid,
            exe = %facts.process.exe.as_str().escape_debug(),
            role = ask.role.as_str(),
            outcome = outcome.reason(),
            "asked to pause a process"
        );
        answer(outcome, Some(facts.process))
    }

    fn has_room(&mut self) -> bool {
        while self.paused.front().is_some_and(|at| at.elapsed() >= MINUTE) {
            self.paused.pop_front();
        }
        self.paused.len() < MOST
    }
}

//! `tw-act`: the process that acts, with the rights of the system (ADR 0002, ADR 0030, ADR 0035).
//!
//! It does one thing: it pauses a process, or ends it on Windows, which cannot pause, when `tw-core` asks and if its own checks agree. It listens to
//! nobody: it connects to the socket of `tw-core`, once it knows who holds it ([`link`]). For each request, [`Actor`] holds the process, looks at it,
//! decides, and acts or says that it would have.
//!
//! It must stay small enough to be read line by line.

pub mod link;

#[cfg_attr(unix, path = "linux.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod system;

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use tw_schema::act::{Answer, Ask, Outcome};

use system::{Found, System};

/// Most processes stopped in [`MINUTE`], simulated ones included: a mistake must have an end.
const MOST: usize = 16;

const MINUTE: Duration = Duration::from_secs(60);

/// Answers the requests of `tw-core`.
#[derive(Debug, Default)]
pub struct Actor {
    system: System,
    /// When the last ones were stopped.
    stopped: VecDeque<Instant>,
}

impl Actor {
    /// For another place than the sessions of users: the processes of a test may be in none of them.
    #[doc(hidden)]
    #[must_use]
    pub fn for_sessions(sessions: &str) -> Self {
        Self {
            system: System::for_sessions(sessions),
            stopped: VecDeque::new(),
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
        // Held first: from here on, this is the same process or none.
        let held = match self.system.hold(ask.pid) {
            Found::Held(held) => held,
            Found::Gone => return answer(Outcome::Gone, None),
            Found::Refused => return answer(Outcome::Failed, None),
        };
        let process = held.process().clone();
        let outcome = match self.system.spares(&held, ask) {
            Some(why) => why,
            None if !self.has_room() => Outcome::TooMany,
            None if ask.simulate => System::WOULD,
            None => held.stop(),
        };
        if outcome == System::DONE || outcome == System::WOULD {
            self.stopped.push_back(Instant::now());
        }
        tracing::warn!(
            pid = ask.pid,
            uid = process.uid,
            exe = %process.exe.as_str().escape_debug(),
            role = ask.role.as_str(),
            outcome = outcome.reason(),
            "asked to stop a process"
        );
        answer(outcome, Some(process))
    }

    fn has_room(&mut self) -> bool {
        while self
            .stopped
            .front()
            .is_some_and(|at| at.elapsed() >= MINUTE)
        {
            self.stopped.pop_front();
        }
        self.stopped.len() < MOST
    }
}

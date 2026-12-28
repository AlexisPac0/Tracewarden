//! `tw-act`: the process that acts, with the rights of the system (ADR 0002, ADR 0030, ADR 0035).
//!
//! It pauses a process, or ends it on Windows, which cannot pause, when `tw-core` asks and if its own checks agree. It listens to
//! nobody: it connects to the socket of `tw-core`, once it knows who holds it ([`link`]). For each request, [`Actor`] holds the process, looks at it,
//! decides, and acts or says that it would have. The connections of a thief of passwords are closed too (ADR 0050).
//!
//! It also cuts the network of this machine, when `tw-core` asks (ADR 0051). It does not give it back.
//!
//! It must stay small enough to be read line by line.

pub mod link;

#[cfg_attr(unix, path = "linux.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod system;

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::time::{Duration, Instant};

use tw_os::network;
use tw_schema::act::{Answer, AnswerNetwork, Ask, Network, Outcome, Reply, Request};

use system::{Found, System};

/// Most processes stopped in [`MINUTE`], simulated ones included: a mistake must have an end.
const MOST: usize = 16;

const MINUTE: Duration = Duration::from_secs(60);

/// What was done to a process, or would have been.
#[derive(Debug, Clone, Copy)]
struct Stopped {
    outcome: Outcome,
    /// How many of its connections were closed.
    closed: u32,
    /// Whether its program was shut out of the network.
    shut_out: bool,
}

impl Stopped {
    /// Nothing but this.
    fn only(outcome: Outcome) -> Self {
        Self {
            outcome,
            closed: 0,
            shut_out: false,
        }
    }
}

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

    /// Answers a request.
    pub fn reply(&mut self, request: &Request) -> Reply {
        match request {
            Request::Stop(ask) => Reply::Stop(self.answer(ask)),
            Request::Network(ask) => Reply::Network(AnswerNetwork {
                id: ask.id,
                network: network(ask.cut),
            }),
        }
    }

    /// Does what is asked about a process, if nothing speaks against it.
    pub fn answer(&mut self, ask: &Ask) -> Answer {
        let answer = |done: Stopped, process| Answer {
            id: ask.id,
            outcome: done.outcome,
            process,
            closed: done.closed,
            shut_out: done.shut_out,
        };
        let none = |outcome| answer(Stopped::only(outcome), None);
        if ask.pid <= 1 {
            return none(Outcome::Vital);
        }
        // Held first: from here on, this is the same process or none.
        let held = match self.system.hold(ask.pid) {
            Found::Held(held) => held,
            Found::Gone => return none(Outcome::Gone),
            Found::Refused => return none(Outcome::Failed),
        };
        let process = held.process().clone();
        let is_theft = ask.role.is_theft();
        let done = match self.system.spares(&held, ask) {
            Some(why) => Stopped::only(why),
            None if !self.has_room() => Stopped::only(Outcome::TooMany),
            None if ask.simulate => held.would(is_theft),
            None => held.stop(is_theft),
        };
        if matches!(
            done.outcome,
            Outcome::Paused | Outcome::WouldPause | Outcome::Ended | Outcome::WouldEnd
        ) {
            self.stopped.push_back(Instant::now());
        }
        tracing::warn!(
            pid = ask.pid,
            uid = process.uid,
            exe = %process.exe.as_str().escape_debug(),
            role = ask.role.as_str(),
            outcome = done.outcome.reason(),
            closed = done.closed,
            shut_out = done.shut_out,
            "asked to stop a process"
        );
        answer(done, Some(process))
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

/// Cuts the network of this machine if asked to, then says how it is (ADR 0051). Nothing here gives it back.
fn network(cut: bool) -> Network {
    let done = if cut {
        tracing::warn!("asked to cut the network");
        network::cut()
    } else {
        Ok(())
    };
    match done.and_then(|()| network::is_cut()) {
        Ok(true) => Network::Cut,
        Ok(false) => Network::Open,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            // Looked at each time that we connect: only worth a line when someone wanted it.
            if cut {
                tracing::error!(%error, "cannot cut the network");
            }
            Network::NoFirewall
        }
        Err(error) => {
            tracing::error!(%error, cut, "cannot cut the network, or see how it is");
            Network::Failed
        }
    }
}

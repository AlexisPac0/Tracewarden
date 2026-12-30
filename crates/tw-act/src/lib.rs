//! `tw-act`: the process that acts, with the rights of the system (ADR 0002, ADR 0030, ADR 0035).
//!
//! It pauses a process, or ends it on Windows, which cannot pause, when `tw-core` asks and if its own checks agree. It listens to
//! nobody: it connects to the socket of `tw-core`, once it knows who holds it ([`link`]). For each request, [`Actor`] holds the process, looks at it,
//! decides, and acts or says that it would have. The connections of a thief of passwords are closed too (ADR 0050), and those of a tool that lets someone
//! elsewhere control this machine (ADR 0052).
//!
//! A person can have the process of an alert stopped: what it started is stopped with it (ADR 0061).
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
use tw_schema::act::{
    Answer, AnswerNamed, AnswerNetwork, Ask, AskNamed, Network, Outcome, Reply, Request, Role, Seen,
};

use system::{Found, System};

/// Most processes stopped in [`MINUTE`], simulated ones included: a mistake must have an end. As many can be named by people, each with what it started.
const MOST: usize = 16;

/// Most processes stopped with the one that was named.
const MOST_OTHERS: u32 = 64;

const MINUTE: Duration = Duration::from_secs(60);

/// What was done to a process, or would have been.
#[derive(Debug, Clone, Copy)]
struct Stopped {
    outcome: Outcome,
    /// How many of its connections were closed.
    closed: u32,
    /// Whether its program was shut out of the network.
    shut_out: bool,
    /// How many of those that it started were stopped too, and how many are of someone else than who asks: for one that was named.
    others: u32,
    left: u32,
}

impl Stopped {
    /// Nothing but this.
    fn only(outcome: Outcome) -> Self {
        Self {
            outcome,
            closed: 0,
            shut_out: false,
            others: 0,
            left: 0,
        }
    }
}

/// Answers the requests of `tw-core`.
#[derive(Debug, Default)]
pub struct Actor {
    system: System,
    /// When the last ones were stopped.
    stopped: VecDeque<Instant>,
    /// The same for those that people named: a ransomware must not use up their clicks.
    named: VecDeque<Instant>,
}

impl Actor {
    /// For another place than the sessions of users: the processes of a test may be in none of them.
    #[doc(hidden)]
    #[must_use]
    pub fn for_sessions(sessions: &str) -> Self {
        Self {
            system: System::for_sessions(sessions),
            ..Self::default()
        }
    }

    /// Answers a request.
    pub fn reply(&mut self, request: &Request) -> Reply {
        match request {
            Request::Stop(ask) => Reply::Stop(self.answer(ask)),
            Request::Named(ask) => Reply::Named(self.answer_named(ask)),
            Request::Network(ask) => Reply::Network(AnswerNetwork {
                id: ask.id,
                network: network(ask.cut),
            }),
        }
    }

    /// Does what is asked about a process, if nothing speaks against it.
    pub fn answer(&mut self, ask: &Ask) -> Answer {
        let (done, process) = self.stop(ask, &|_| true);
        Answer {
            id: ask.id,
            outcome: done.outcome,
            process,
            closed: done.closed,
            shut_out: done.shut_out,
        }
    }

    /// Stops a process because a person asked for it, and what it started, if nothing speaks against it (ADR 0061).
    pub fn answer_named(&mut self, named: &AskNamed) -> AnswerNamed {
        let ask = Ask {
            id: named.id,
            pid: named.pid,
            seen: named.seen,
            role: Role::Named,
            simulate: false,
        };
        let (done, process) = self.stop(&ask, &|process| may_stop(named.asker, process.uid));
        AnswerNamed {
            id: named.id,
            outcome: done.outcome,
            process,
            others: done.others,
            left: done.left,
            closed: done.closed,
            shut_out: done.shut_out,
        }
    }

    /// Looks at the process, and stops it unless something speaks against it, `may` included.
    fn stop(&mut self, ask: &Ask, may: &dyn Fn(&Seen) -> bool) -> (Stopped, Option<Seen>) {
        let none = |outcome| (Stopped::only(outcome), None);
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
        let is_named = ask.role == Role::Named;
        let done = match self.system.spares(&held, ask) {
            Some(why) => Stopped::only(why),
            None if !may(&process) => Stopped::only(Outcome::NotYours),
            None if !has_room(self.last(is_named)) => Stopped::only(Outcome::TooMany),
            None if ask.simulate => held.would(ask.role),
            None if is_named => held.stop_with_all(&mut self.system, may),
            None => held.stop(ask.role),
        };
        if done.outcome.is_done() {
            self.last(is_named).push_back(Instant::now());
        }
        tracing::warn!(
            pid = ask.pid,
            uid = process.uid,
            exe = %process.exe.as_str().escape_debug(),
            role = ask.role.as_str(),
            outcome = done.outcome.reason(),
            closed = done.closed,
            shut_out = done.shut_out,
            others = done.others,
            "asked to stop a process"
        );
        (done, Some(process))
    }

    fn last(&mut self, is_named: bool) -> &mut VecDeque<Instant> {
        if is_named {
            &mut self.named
        } else {
            &mut self.stopped
        }
    }
}

/// Whether one more can be stopped after the `last` ones.
fn has_room(last: &mut VecDeque<Instant>) -> bool {
    while last.front().is_some_and(|at| at.elapsed() >= MINUTE) {
        last.pop_front();
    }
    last.len() < MOST
}

/// Whether `asker` may have a process of `owner` stopped: root may, and so may its owner. Windows does not say who asks: whoever is let in there is at the screen, or
/// an administrator (ADR 0031).
fn may_stop(asker: Option<u32>, owner: u32) -> bool {
    match asker {
        Some(asker) => asker == 0 || asker == owner,
        None => cfg!(windows),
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

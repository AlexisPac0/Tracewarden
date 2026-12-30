//! Pausing a process on Linux: a `pidfd` holds it, and `SIGSTOP` pauses it. The connections of a thief, of a tool that controls this machine, and of what its owner names are
//! closed too ([`sockets`]).

#[path = "linux/look.rs"]
mod look;
#[path = "linux/sockets.rs"]
mod sockets;
#[path = "linux/verdict.rs"]
mod verdict;

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerCredentials;
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use tw_os::family;
use tw_os::net::UnixStream;
use tw_program::Programs;
use tw_schema::Timestamp;
use tw_schema::act::{Ask, Outcome, Role, Seen};

use crate::{MOST_OTHERS, Stopped};
use look::Facts;

/// Where the control groups of the sessions of users are.
const SESSIONS: &str = "/user.slice/";

/// How many times we look for what a process started. Once is nearly always enough: it is paused by then.
const LOOKS: usize = 8;

/// What finds and judges the processes.
#[derive(Debug)]
pub(crate) struct System {
    programs: Programs,
    sessions: String,
}

impl Default for System {
    fn default() -> Self {
        Self::for_sessions(SESSIONS)
    }
}

/// What became of a process that was looked for.
pub(crate) enum Found {
    Held(Held),
    Gone,
    /// The system does not let us near it.
    #[expect(dead_code, reason = "root is let near everything")]
    Refused,
}

/// A process that is held: its number cannot go to another one unseen.
pub(crate) struct Held {
    pid: u32,
    file: OwnedFd,
    facts: Facts,
}

impl System {
    pub(crate) fn for_sessions(sessions: &str) -> Self {
        Self {
            programs: Programs::default(),
            sessions: sessions.to_owned(),
        }
    }

    pub(crate) fn hold(&mut self, pid: u32) -> Found {
        let number = i32::try_from(pid).ok().and_then(Pid::from_raw);
        let file = number.and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok());
        let held = file.and_then(|file| {
            let facts = look::look(pid, &mut self.programs)?;
            Some(Held { pid, file, facts })
        });
        held.map_or(Found::Gone, Found::Held)
    }

    /// Why this process is not to be stopped; `None` if it may be.
    pub(crate) fn spares(&self, held: &Held, ask: &Ask) -> Option<Outcome> {
        verdict::spares(&held.facts, ask, &self.sessions)
    }
}

impl Held {
    pub(crate) fn process(&self) -> &Seen {
        &self.facts.process
    }

    /// What a simulation says.
    pub(crate) fn would(&self, role: Role) -> Stopped {
        let connections = role.is_cut_off().then(|| sockets::of(self.pid));
        Stopped {
            closed: connections.map_or(0, |found| u32::try_from(found.len()).unwrap_or(0)),
            ..Stopped::only(Outcome::WouldPause)
        }
    }

    /// Pauses it, then closes its connections if it has to be cut off: paused first, it opens no other one meanwhile.
    pub(crate) fn stop(self, role: Role) -> Stopped {
        let outcome = match pidfd_send_signal(&self.file, Signal::STOP) {
            Ok(()) => Outcome::Paused,
            Err(Errno::SRCH) => Outcome::Gone,
            Err(error) => {
                tracing::error!(pid = self.pid, %error, "cannot pause this process");
                Outcome::Failed
            }
        };
        let closed = match outcome {
            Outcome::Paused if role.is_cut_off() => sockets::close(&sockets::of(self.pid)),
            _ => 0,
        };
        Stopped {
            closed,
            ..Stopped::only(outcome)
        }
    }

    /// Pauses it, then what it started and `may` be stopped, each looked at as if it were alone (ADR 0061). It goes first: paused, it starts nothing more.
    pub(crate) fn stop_with_all(self, system: &mut System, may: &dyn Fn(&Seen) -> bool) -> Stopped {
        let top = self.pid;
        let mut done = self.stop(Role::Named);
        if done.outcome != Outcome::Paused {
            return done;
        }
        let mut known = HashSet::from([top]);
        for _ in 0..LOOKS {
            let new: Vec<u32> = family::below(top)
                .into_iter()
                .filter(|pid| !known.contains(pid))
                .collect();
            if new.is_empty() {
                return done;
            }
            for pid in new {
                if done.others >= MOST_OTHERS {
                    tracing::warn!(top, "it started too many others: some go on");
                    return done;
                }
                known.insert(pid);
                let Found::Held(held) = system.hold(pid) else {
                    continue;
                };
                // Read once it is held: before, its number could have been given to another.
                let is_below = family::parent(pid).is_some_and(|parent| known.contains(&parent));
                let ask = Ask {
                    id: 0,
                    pid,
                    // It may have started since the alert.
                    seen: Timestamp::now(),
                    role: Role::Named,
                    simulate: false,
                };
                if !is_below || system.spares(&held, &ask).is_some() {
                    continue;
                }
                if !may(held.process()) {
                    done.left += 1;
                    continue;
                }
                let one = held.stop(Role::Named);
                done.others += u32::from(one.outcome == Outcome::Paused);
                done.closed = done.closed.saturating_add(one.closed);
            }
        }
        done
    }
}

/// Connects to the socket if it is held by the owner of its folder, and if nobody else can write there.
pub(crate) fn connect(socket: &Path) -> io::Result<UnixStream> {
    let refused = |why| Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
    let folder = socket.parent().unwrap_or(Path::new("/"));
    let folder = fs::symlink_metadata(folder)?;
    if !folder.is_dir() || folder.mode() & 0o022 != 0 {
        return refused("others than its owner can write in the folder of the socket");
    }
    let stream = UnixStream::connect(socket)?;
    let peer = getsockopt(&stream, PeerCredentials)?;
    if peer.uid() != folder.uid() {
        return refused("the socket is held by another user than the owner of its folder");
    }
    Ok(stream)
}

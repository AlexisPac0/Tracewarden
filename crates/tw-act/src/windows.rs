//! Ending a process on Windows (ADR 0035). Windows has no way to pause one that we can call.
//!
//! One `powershell.exe` for each request holds the process, says what it is, and waits. We decide here, and it ends the process that it holds, or lets it
//! go. The program of a thief is then shut out of the network, by the same script (ADR 0050).

#[path = "windows/verdict.rs"]
mod verdict;

use std::io::{self, BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

use tw_os::net::UnixStream;
use tw_os::{access, accounts, network, tools};
use tw_schema::FilePath;
use tw_schema::act::{Ask, Outcome, Seen};

use crate::Stopped;
use verdict::Facts;

const SCRIPT: &str = include_str!("windows/hold.ps1");

/// The service that may ask us, besides Windows and the administrators.
const CORE: &str = "TracewardenCore";

/// Longest wait for a line of the script: PowerShell can take seconds to start on a machine that is busy encrypting.
const PATIENCE: Duration = Duration::from_secs(20);

/// What finds and judges the processes.
#[derive(Debug, Default)]
pub(crate) struct System {
    /// Whether a process of the system is one like the others, for a test that runs as a service.
    any_session: bool,
}

/// What became of a process that was looked for.
pub(crate) enum Found {
    Held(Held),
    Gone,
    /// The system does not let us near it.
    Refused,
}

/// A process that is held: its number cannot go to another one.
pub(crate) struct Held {
    script: Script,
    facts: Facts,
}

impl System {
    pub(crate) fn for_sessions(_: &str) -> Self {
        Self { any_session: true }
    }

    #[expect(clippy::unused_self, reason = "Linux remembers the programs")]
    pub(crate) fn hold(&mut self, pid: u32) -> Found {
        let script = match Script::start(pid) {
            Ok(script) => script,
            Err(error) => {
                tracing::error!(%error, "cannot start PowerShell");
                return Found::Refused;
            }
        };
        match script.line().as_deref() {
            Some("gone") => Found::Gone,
            Some(line) => match facts(line) {
                Some(facts) => Found::Held(Held { script, facts }),
                None => Found::Refused,
            },
            None => Found::Refused,
        }
    }

    /// Why this process is not to be stopped; `None` if it may be.
    pub(crate) fn spares(&self, held: &Held, ask: &Ask) -> Option<Outcome> {
        verdict::spares(&held.facts, ask, self.any_session)
    }
}

impl Held {
    pub(crate) fn process(&self) -> &Seen {
        &self.facts.process
    }

    /// What a simulation says.
    #[expect(clippy::unused_self, reason = "Linux looks at its connections")]
    pub(crate) fn would(&self, is_theft: bool) -> Stopped {
        Stopped {
            shut_out: is_theft,
            ..Stopped::only(Outcome::WouldEnd)
        }
    }

    /// Ends it, then shuts its program out of the network if `is_theft`, even if it was over before.
    pub(crate) fn stop(mut self, is_theft: bool) -> Stopped {
        let order: &[u8] = if is_theft { b"end out\n" } else { b"end\n" };
        if let Err(error) = self.script.input.write_all(order) {
            tracing::error!(%error, "PowerShell does not listen");
            return Stopped::only(Outcome::Failed);
        }
        let outcome = match self.script.line().as_deref() {
            Some("ended") => Outcome::Ended,
            Some("gone") => Outcome::Gone,
            _ => {
                tracing::error!("cannot end this process");
                Outcome::Failed
            }
        };
        let shut_out = is_theft && self.script.line().as_deref() == Some("out");
        if is_theft && !shut_out {
            tracing::error!("cannot shut this program out of the network");
        }
        Stopped {
            shut_out,
            ..Stopped::only(outcome)
        }
    }
}

/// `1 1797000000000000000 S-1-5-21-…-1001 C:\x.exe`
fn facts(line: &str) -> Option<Facts> {
    let mut parts = line.splitn(4, ' ');
    Some(Facts {
        session: parts.next()?.parse().ok()?,
        started: parts.next()?.parse().ok()?,
        process: Seen {
            uid: accounts::number(parts.next()?)?,
            exe: FilePath::new(parts.next()?).ok()?,
        },
    })
}

/// The running script. Dropping it ends the script, and lets go of the process.
struct Script {
    child: Child,
    input: ChildStdin,
    lines: Receiver<String>,
}

impl Script {
    fn start(pid: u32) -> io::Result<Self> {
        let script = SCRIPT.replace("NUMBER", &pid.to_string());
        let mut child = tools::powershell(&script.replace("FIREWALL", network::FUNCTIONS))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return Err(io::Error::other("the script has no input or no output"));
        };
        let (sender, lines) = channel();
        // Read beside, as it could say nothing and stay. It ends with the script.
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    return;
                }
            }
        });
        Ok(Self {
            child,
            input,
            lines,
        })
    }

    fn line(&self) -> Option<String> {
        self.lines.recv_timeout(PATIENCE).ok()
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        // Fails only if it already exited.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Connects to the socket if nobody could have put it there but `tw-core`, Windows, an administrator, or us.
pub(crate) fn connect(socket: &Path) -> io::Result<UnixStream> {
    let refused = |why| Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
    let Some(folder) = socket.parent() else {
        return refused("the socket is in no folder");
    };
    // Without that service, as for a test, only the others.
    let core = access::service_sid(CORE).ok();
    if access::stranger_who_writes_but(folder, core.as_deref())?.is_some() {
        return refused("others than tw-core can write in the folder of the socket");
    }
    UnixStream::connect(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_can_be_given_as_an_argument() {
        assert!(!SCRIPT.contains('"') && SCRIPT.is_ascii());
        assert_eq!(SCRIPT.matches("FIREWALL").count(), 1);
    }

    #[test]
    fn a_line_of_the_script_is_read() {
        let sid = "S-1-5-21-1326781838-1725453237-3268527573-1001";
        let found = facts(&format!(r"1 1797000000000000000 {sid} C:\My files\x.exe")).unwrap();
        assert_eq!((found.session, found.process.uid), (1, 1001));
        assert_eq!(found.process.exe.as_str(), r"C:\My files\x.exe");
        for bad in ["", "refused", "1 2 3 4", "1 x S-1-5-18 C:\\x"] {
            assert!(facts(bad).is_none(), "{bad}");
        }
    }
}

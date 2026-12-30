//! Ending a process on Windows (ADR 0035). Windows has no way to pause one that we can call.
//!
//! One `powershell.exe` for each request holds the process, says what it is, and waits. We decide here, and it ends the process that it holds, or lets it
//! go. The program of a thief is then shut out of the network, by the same script (ADR 0050), and so is a tool that lets someone elsewhere control this machine
//! (ADR 0052): one that is a service is shut out only, since Windows would start it again. What a person names is ended with all that it started (ADR 0061).

#[path = "windows/verdict.rs"]
mod verdict;

use std::io::{self, BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

use tw_os::net::UnixStream;
use tw_os::{access, accounts, control, network, script, tools};
use tw_schema::act::{Ask, Outcome, Role, Seen};
use tw_schema::{FilePath, Timestamp};

use crate::{MOST_OTHERS, Stopped};
use verdict::Facts;

const SCRIPT: &str = include_str!("windows/hold.ps1");

/// The service that may ask us, besides Windows and the administrators.
const CORE: &str = "TracewardenCore";

/// Longest wait for a line of the script: PowerShell can take seconds to start on a machine that is busy encrypting.
const PATIENCE: Duration = Duration::from_secs(20);

/// How many times what a process started is asked for. Twice is nearly always enough: it is ended by then.
const LOOKS: usize = 8;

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
            Some(line) => match facts(line, &script.line().unwrap_or_default()) {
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
    pub(crate) fn would(&self, role: Role) -> Stopped {
        let outcome = if self.is_left(role) {
            Outcome::WouldShutOut
        } else {
            Outcome::WouldEnd
        };
        Stopped {
            shut_out: role.is_cut_off(),
            ..Stopped::only(outcome)
        }
    }

    /// Whether it goes on, without the network.
    fn is_left(&self, role: Role) -> bool {
        let can_be = matches!(role, Role::Controller | Role::Named);
        can_be && self.facts.tool.is_some() && self.facts.is_service()
    }

    /// Ends it, then shuts its program out of the network if it has to be cut off, even if it was over before.
    pub(crate) fn stop(mut self, role: Role) -> Stopped {
        let is_left = self.is_left(role);
        let end = if is_left { "" } else { "end" };
        let out = if role.is_cut_off() { " out" } else { "" };
        // Whoever looks at the rules of the firewall sees why there is one.
        let tool = self.facts.tool.as_ref().filter(|_| !role.is_theft());
        let tool = tool.map_or("", |tool| tool.as_str());
        if !self.script.say(&format!("{end}{out} {tool}")) {
            return Stopped::only(Outcome::Failed);
        }
        let ended = (!is_left).then(|| self.script.ended());
        let shut_out = role.is_cut_off() && self.script.is_out();
        let outcome = ended.unwrap_or(if shut_out {
            Outcome::ShutOut
        } else {
            Outcome::Failed
        });
        Stopped {
            shut_out,
            ..Stopped::only(outcome)
        }
    }

    /// Ends it, then what it started and `may` be stopped, each looked at as if it were alone, then shuts out of the network those programs that are nothing else than
    /// themselves (ADR 0061).
    pub(crate) fn stop_with_all(
        mut self,
        system: &mut System,
        may: &dyn Fn(&Seen) -> bool,
    ) -> Stopped {
        // Ended, Windows would start it again.
        if self.is_left(Role::Named) {
            return self.stop(Role::Named);
        }
        if !self.script.say("all") {
            return Stopped::only(Outcome::Failed);
        }
        let mut done = Stopped::only(self.script.ended());
        if done.outcome == Outcome::Failed {
            return done;
        }
        let mut all = vec![Some(self.facts)];
        let mut ended = vec![0];
        let mut looks = 0;
        while let Some(found) = self.script.found() {
            looks += 1;
            let is_enough = looks > LOOKS || done.others >= MOST_OTHERS;
            if found.is_empty() || is_enough {
                if is_enough {
                    tracing::warn!("it started too many others: some go on");
                    self.script.say("enough");
                }
                break;
            }
            let first = all.len();
            all.extend(found);
            let mut places = Vec::new();
            for (place, facts) in all.iter().enumerate().skip(first) {
                let Some(facts) = facts.as_ref().filter(|facts| !facts.is_window()) else {
                    continue;
                };
                if verdict::spares(facts, &from_now_on(), system.any_session).is_some() {
                    continue;
                }
                if may(&facts.process) {
                    places.push(place);
                } else {
                    done.left += 1;
                }
            }
            if !self.script.say(&line_of(&places)) {
                return done;
            }
            for place in places {
                if self.script.ended() == Outcome::Ended {
                    done.others += 1;
                    ended.push(place);
                }
            }
        }
        // It was over by itself, and what it started was not.
        if done.outcome == Outcome::Gone && done.others > 0 {
            done.outcome = Outcome::Ended;
        }
        ended.retain(|place| {
            let facts = all.get(*place).and_then(Option::as_ref);
            facts.is_some_and(|facts| {
                facts.tool.is_some() || is_only_itself(facts.process.exe.as_str())
            })
        });
        done.shut_out =
            self.script.say(&line_of(&ended)) && !ended.is_empty() && self.script.is_out();
        done
    }
}

/// What a process that was started by the one of an alert is judged by: it may have started since.
fn from_now_on() -> Ask {
    Ask {
        id: 0,
        pid: 0,
        seen: Timestamp::now(),
        role: Role::Named,
        simulate: false,
    }
}

/// `0 2 5`.
fn line_of(places: &[usize]) -> String {
    let places: Vec<String> = places.iter().map(usize::to_string).collect();
    places.join(" ")
}

/// Folders whose programs others count on.
const SHARED: [&str; 3] = [
    r"c:\windows\",
    r"c:\program files\",
    r"c:\program files (x86)\",
];

/// Whether a program without the network is missed by nobody else: not a part of Windows, not what was installed for all, and not what runs the scripts of others.
fn is_only_itself(exe: &str) -> bool {
    let exe = exe.to_ascii_lowercase();
    !SHARED.iter().any(|folder| exe.starts_with(folder)) && !script::is_interpreter(&exe)
}

/// `1 1797000000000000000 S-1-5-21-…-1001 C:\x.exe`, then what is written in the program: its first name and its product, `x.exe|X`.
fn facts(line: &str, written: &str) -> Option<Facts> {
    let mut parts = line.splitn(4, ' ');
    let session = parts.next()?.parse().ok()?;
    let started = parts.next()?.parse().ok()?;
    let uid = accounts::number(parts.next()?)?;
    let exe = parts.next()?;
    let written: Vec<&str> = written.split('|').collect();
    Some(Facts {
        session,
        started,
        tool: control::tool_of(exe, &written),
        process: Seen {
            uid,
            exe: FilePath::new(exe).ok()?,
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

    /// Whether it could be told.
    fn say(&mut self, line: &str) -> bool {
        writeln!(self.input, "{line}")
            .inspect_err(|error| tracing::error!(%error, "PowerShell does not listen"))
            .is_ok()
    }

    /// What became of a process that it was to end.
    fn ended(&self) -> Outcome {
        match self.line().as_deref() {
            Some("ended") => Outcome::Ended,
            Some("gone") => Outcome::Gone,
            said => {
                tracing::error!(said, "cannot end this process");
                Outcome::Failed
            }
        }
    }

    /// Whether the programs are out of the network.
    fn is_out(&self) -> bool {
        match self.line().as_deref() {
            Some("out") => true,
            said => {
                tracing::error!(said, "cannot shut this program out of the network");
                false
            }
        }
    }

    /// The processes that it found this time, those that cannot be read included: they have a place too. `None` if it stopped talking.
    fn found(&self) -> Option<Vec<Option<Facts>>> {
        let mut found = Vec::new();
        loop {
            match self.line().as_deref() {
                Some("and" | "no more") => return Some(found),
                Some(line) => found.push(facts(line, "")),
                None => {
                    tracing::error!("PowerShell does not say what this process started");
                    return None;
                }
            }
        }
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
    fn what_others_count_on_keeps_the_network() {
        for shared in [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            r"C:\Program Files (x86)\Steam\steam.exe",
            r"C:\Users\al\AppData\Local\Programs\Python\Python314\python.exe",
            r"D:\tools\node.exe",
        ] {
            assert!(!is_only_itself(shared), "{shared}");
        }
        for alone in [r"C:\Users\al\AppData\Roaming\x.exe", r"D:\x\miner.exe"] {
            assert!(is_only_itself(alone), "{alone}");
        }
        assert_eq!(line_of(&[0, 2, 5]), "0 2 5");
        assert_eq!(line_of(&[]), "");
    }

    #[test]
    fn a_line_of_the_script_is_read() {
        let sid = "S-1-5-21-1326781838-1725453237-3268527573-1001";
        let line = format!(r"1 1797000000000000000 {sid} C:\My files\x.exe");
        let found = facts(&line, "|").unwrap();
        assert_eq!((found.session, found.process.uid), (1, 1001));
        assert_eq!(found.process.exe.as_str(), r"C:\My files\x.exe");
        assert_eq!(found.tool, None);
        let tool = facts(&line, "|AnyDesk").unwrap().tool.unwrap();
        assert_eq!(tool.as_str(), "AnyDesk");
        for bad in ["", "refused", "1 2 3 4", "1 x S-1-5-18 C:\\x"] {
            assert!(facts(bad, "").is_none(), "{bad}");
        }
    }
}

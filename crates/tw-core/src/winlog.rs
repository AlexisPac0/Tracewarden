//! What the event log of Windows says (TW-WIN-004), read from the records that the sensor forwards unread (ADR 0032).
//!
//! 1. `xml` reads a record: which log and which program wrote it, its number, and its fields. A field can hold anything, but not end itself:
//!    Windows writes `<` as `&lt;`.
//! 2. The number says what it is about, and only if it is in the log where Windows writes it: any program can write to some of them.
//! 3. `command` says what a command looks like.
//!
//! A program that started gives a `process` event, a login an `authentication` event, and the rest a `system` event. What is not kept is
//! counted, never an error.

mod command;
mod xml;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tw_os::accounts;
use tw_schema::{
    Action, Argv, AuthenticationTarget, Body, CommandLine, Event, EventId, FilePath, Keyword,
    Outcome, Process, ProcessTarget, Remote, Source, Start, SystemChange, SystemName, Target,
    Trace, UserName, ValidationError,
};

use xml::Record;

/// The source of the events that the sensor forwards.
pub const FORWARDED: &str = "tw-sensor.eventlog";

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.windows";

/// The logs, and who writes in them what is read here.
const SECURITY: (&str, &str) = ("Security", "Microsoft-Windows-Security-Auditing");
const SECURITY_ITSELF: (&str, &str) = ("Security", "Microsoft-Windows-Eventlog");
const SYSTEM: (&str, &str) = ("System", "Microsoft-Windows-Eventlog");
const DEFENDER: (&str, &str) = (
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-Windows Defender",
);

/// The administrators of the machine, whatever their name is in its language.
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// The account of nobody.
const NOBODY: &str = "S-1-0-0";

/// What the parser did with the records it was given, since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WinlogCounts {
    /// Events built.
    pub events: u64,
    /// Records that are about nothing that is watched.
    pub ignored: u64,
    /// Records that are not what Windows writes.
    pub malformed: u64,
}

/// Turns the records of Windows into events. Clones share their counters.
#[derive(Debug, Clone, Default)]
pub struct Parser(Arc<Counters>);

#[derive(Debug, Default)]
struct Counters {
    events: AtomicU64,
    ignored: AtomicU64,
    malformed: AtomicU64,
}

impl Parser {
    /// The counters so far.
    #[must_use]
    pub fn counts(&self) -> WinlogCounts {
        // Relaxed: statistics, exact but not ordered with other memory.
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        WinlogCounts {
            events: read(&self.0.events),
            ignored: read(&self.0.ignored),
            malformed: read(&self.0.malformed),
        }
    }

    /// The events of `event`, if it is a record of Windows: `None` if it is not.
    #[must_use]
    pub fn parse(&self, event: &Event) -> Option<Vec<Event>> {
        let Body::Log(log) = &event.body else {
            return None;
        };
        if event.source.as_ref() != FORWARDED {
            return None;
        }
        let Some(record) = Record::read(log.record().as_bytes()) else {
            self.0.malformed.fetch_add(1, Ordering::Relaxed);
            return Some(Vec::new());
        };
        // Values that the schema refuses are not what Windows writes.
        let Ok(bodies) = bodies(&record) else {
            self.0.malformed.fetch_add(1, Ordering::Relaxed);
            return Some(Vec::new());
        };
        if bodies.is_empty() {
            self.0.ignored.fetch_add(1, Ordering::Relaxed);
        }
        let mut events: Vec<Event> = Vec::new();
        for (action, body) in bodies {
            // Both are constants: they always fit their types.
            let (Ok(source), Ok(action)) = (Source::new(SOURCE), Action::new(action)) else {
                continue;
            };
            events.push(Event {
                id: EventId::generate(),
                time: record.time.unwrap_or(event.time),
                host: event.host.clone(),
                source,
                action,
                body,
                container: None,
                // What a command looks like comes from the program that started.
                caused_by: events.first().map(|first| first.id),
            });
        }
        self.0
            .events
            .fetch_add(events.len() as u64, Ordering::Relaxed);
        Some(events)
    }
}

type Built = Result<Vec<(&'static str, Body)>, ValidationError>;

/// What a record says, as the bodies of the events to publish, each with its action.
fn bodies(record: &Record) -> Built {
    let from = (record.log.as_str(), record.provider.as_str());
    match (from, record.number) {
        (SECURITY, 4688) => started(record),
        (SECURITY, 4624) => login(record, Outcome::Success),
        (SECURITY, 4625) => login(record, Outcome::Failure),
        (SECURITY, 4697) => service(record),
        (SECURITY, 4698) => task(record),
        (SECURITY, 4720) => Ok(account(record)),
        (SECURITY, 4732) => Ok(member(record)),
        (SECURITY_ITSELF, 1102) => Ok(cleared(record, "Security")),
        (SYSTEM, 104) => {
            let log = record.get("Channel").unwrap_or("?").to_owned();
            Ok(cleared(record, &log))
        }
        (DEFENDER, 5001 | 5010 | 5012) => Ok(vec![system(simple(Trace::AntivirusOff))]),
        (DEFENDER, 1116) => malware(record),
        _ => Ok(Vec::new()),
    }
}

fn system(change: SystemChange) -> (&'static str, Body) {
    ("system", Body::System(change))
}

/// Something suspicious of which nothing else is known.
fn simple(what: Trace) -> SystemChange {
    SystemChange {
        what,
        name: None,
        exe: None,
        command: None,
        user: None,
        is_suspicious: true,
    }
}

/// A program that Windows names `-` is not known.
fn path(text: Option<&str>) -> Result<Option<FilePath>, ValidationError> {
    text.filter(|text| !matches!(*text, "" | "-"))
        .map(FilePath::new)
        .transpose()
}

/// Who asked: `al`, never the machine itself, whose name ends with `$`.
fn who(record: &Record) -> Option<UserName> {
    let name = record.get("SubjectUserName")?;
    (!matches!(name, "" | "-") && !name.ends_with('$')).then(|| UserName::truncating(name))
}

/// A program that started, and what its command looks like.
fn started(record: &Record) -> Built {
    let Some(exe) = path(record.get("NewProcessName"))? else {
        return Ok(Vec::new());
    };
    let parent = path(record.get("ParentProcessName"))?;
    let line = record.get("CommandLine").unwrap_or_default();
    let uid = record
        .get("SubjectUserSid")
        .and_then(accounts::number)
        .unwrap_or(u32::MAX);
    // Started for somebody else, as a service does when a session opens.
    let target = record
        .get("TargetUserSid")
        .filter(|sid| *sid != NOBODY)
        .and_then(accounts::number);
    let mut found = Vec::new();
    if let Some(parent_exe) = &parent {
        let process = Body::Act {
            actor: Process {
                pid: hex(record.get("ProcessId")),
                ppid: None,
                uid,
                exe: parent_exe.clone(),
            },
            target: Target::Process(ProcessTarget {
                exe: exe.clone(),
                argv: Argv::truncating(command::split(line)),
                start: Start {
                    uid: Some(target.unwrap_or(uid)),
                    ..Start::default()
                },
            }),
        };
        found.push(("exec", process));
    }
    let parent_name = parent.as_ref().map(FilePath::as_str);
    if let Some(seen) = command::look(exe.as_str(), line, parent_name) {
        found.push(system(SystemChange {
            what: seen.what,
            name: parent_name.map(|parent| SystemName::truncating(command::base(parent))),
            exe: Some(exe),
            command: Some(CommandLine::truncating(seen.command)),
            user: who(record),
            is_suspicious: true,
        }));
    }
    Ok(found)
}

/// `0x1a2c`, as Windows writes the number of a process; 0 if it is not one.
fn hex(text: Option<&str>) -> u32 {
    text.and_then(|text| text.strip_prefix("0x"))
        .and_then(|digits| u32::from_str_radix(digits, 16).ok())
        .unwrap_or(0)
}

/// Someone who opened a session, or tried to.
fn login(record: &Record, outcome: Outcome) -> Built {
    let service = match record.get("LogonType") {
        // At the keyboard, when it is unlocked, and without the network that knows the account.
        Some("2" | "7" | "11") => "console",
        // Shared files, and Remote Desktop while it checks who it is.
        Some("3") => "network",
        Some("10") => "rdp",
        // Services and tasks.
        _ => return Ok(Vec::new()),
    };
    let user = record.get("TargetUserName").unwrap_or_default();
    // Machines, and the accounts that Windows makes for each screen.
    let is_person = !matches!(user, "" | "-" | "ANONYMOUS LOGON")
        && !user.ends_with('$')
        && !["DWM-", "UMFD-"]
            .iter()
            .any(|start| user.starts_with(start));
    // Refused with the name of nobody: it is still a try.
    if !is_person && outcome == Outcome::Success {
        return Ok(Vec::new());
    }
    let ip = record
        .get("IpAddress")
        .and_then(|ip| ip.parse().ok())
        .filter(|ip: &std::net::IpAddr| !ip.is_loopback() && !ip.is_unspecified());
    let port = record
        .get("IpPort")
        .and_then(|port| port.parse().ok())
        .filter(|port| *port != 0);
    // An open session that talks to its own machine says nothing.
    if service == "network" && ip.is_none() {
        return Ok(Vec::new());
    }
    let actor = Process {
        pid: hex(record.get("ProcessId")),
        ppid: None,
        uid: 0,
        exe: path(record.get("ProcessName"))?
            .map_or_else(|| FilePath::new(r"C:\Windows\System32\lsass.exe"), Ok)?,
    };
    let target = Target::Authentication(AuthenticationTarget {
        service: Keyword::new(service)?,
        outcome,
        user: UserName::truncating(user),
        method: Some(Keyword::new("password")?),
        source: ip.map(|ip| Remote::new(ip, port)),
    });
    Ok(vec![("login", Body::Act { actor, target })])
}

/// Services of each session, which Windows makes again each time from a model: `WpnUserService_dbf5b`.
const OF_A_SESSION: u32 = 0x80;

fn service(record: &Record) -> Built {
    if hex(record.get("ServiceType")) & OF_A_SESSION != 0 {
        return Ok(Vec::new());
    }
    let command = record.get("ServiceFileName").unwrap_or_default();
    Ok(vec![system(starts_later(
        Trace::ServiceInstalled,
        record.get("ServiceName"),
        command,
        who(record),
    )?)])
}

fn task(record: &Record) -> Built {
    // What the task is, in XML again.
    let content = record.get("TaskContent").unwrap_or_default();
    let command = match (
        xml::inside(content, "Command"),
        xml::inside(content, "Arguments"),
    ) {
        (Some(command), Some(arguments)) => format!("{command} {arguments}"),
        (Some(command), None) => command,
        // It calls a part of Windows.
        _ => return Ok(Vec::new()),
    };
    Ok(vec![system(starts_later(
        Trace::TaskCreated,
        record.get("TaskName"),
        &command,
        who(record),
    )?)])
}

/// A service or a task, which is suspicious if what it runs is.
fn starts_later(
    what: Trace,
    name: Option<&str>,
    command: &str,
    user: Option<UserName>,
) -> Result<SystemChange, ValidationError> {
    let program = command::program(command);
    Ok(SystemChange {
        what,
        name: name.map(SystemName::truncating),
        is_suspicious: command::is_odd_to_start_by_itself(program, command),
        exe: path(Some(program))?,
        command: Some(CommandLine::truncating(command)),
        user,
    })
}

fn account(record: &Record) -> Vec<(&'static str, Body)> {
    vec![system(SystemChange {
        name: record.get("TargetUserName").map(SystemName::truncating),
        user: who(record),
        is_suspicious: false,
        ..simple(Trace::AccountCreated)
    })]
}

fn member(record: &Record) -> Vec<(&'static str, Body)> {
    if record.get("TargetSid") != Some(ADMINISTRATORS) {
        return Vec::new();
    }
    // Windows only gives the name of an account of a domain.
    let named = record.get("MemberName").filter(|name| *name != "-");
    vec![system(SystemChange {
        name: named
            .or(record.get("MemberSid"))
            .map(SystemName::truncating),
        user: who(record),
        is_suspicious: false,
        ..simple(Trace::AdministratorAdded)
    })]
}

fn cleared(record: &Record, log: &str) -> Vec<(&'static str, Body)> {
    vec![system(SystemChange {
        name: Some(SystemName::truncating(log)),
        user: who(record),
        ..simple(Trace::LogCleared)
    })]
}

fn malware(record: &Record) -> Built {
    // `file:_C:\Users\al\Downloads\x.exe; …`
    let place = record.get("Path").unwrap_or_default();
    let first = place.split(';').next().unwrap_or_default();
    let file = first.strip_prefix("file:_").unwrap_or(first).trim();
    Ok(vec![system(SystemChange {
        name: record.get("Threat Name").map(SystemName::truncating),
        exe: path(Some(file))?,
        ..simple(Trace::MalwareFound)
    })])
}

#[cfg(test)]
mod tests;

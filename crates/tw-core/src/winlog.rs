//! What the event log of Windows says (TW-WIN-004), read from the records that the sensor forwards unread (ADR 0032).
//!
//! 1. `xml` reads a record: which log and which program wrote it, its number, and its fields. A field can hold anything, but not end itself:
//!    Windows writes `<` as `&lt;`.
//! 2. The number says what it is about, and only if it is in the log where Windows writes it: any program can write to some of them.
//! 3. [`odd`] says what a command looks like.
//!
//! A program that started gives a `process` event, a login an `authentication` event, and the rest a `system` event. What is not kept is
//! counted, never an error.

mod assistants;
mod openings;
mod scripts;
mod writers;
mod xml;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tw_os::command::{odd, words};
use tw_os::pairs::Pairs;
use tw_os::{accounts, mining, script, secrets};
use tw_schema::approval::Seal;
use tw_schema::{
    Action, Argv, AuthenticationTarget, Body, CommandLine, Event, EventId, FilePath, FileTarget,
    Keyword, Outcome, Process, ProcessTarget, RawText, Remote, Source, Start, SystemChange,
    SystemName, Target, ToolName, Trace, UserName, ValidationError,
};

use assistants::Assistants;
use openings::Openings;
use scripts::Scripts;
use writers::Writers;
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
const FIREWALL: (&str, &str) = (
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-Windows Firewall With Advanced Security",
);

/// How long after its command an exclusion is still the same one.
const SAME_EXCLUSION: Duration = Duration::from_secs(60);

/// The path of a program that is not known, as the sensor writes it.
const UNKNOWN: &str = "unknown";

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
pub struct Parser {
    counters: Arc<Counters>,
    writers: Arc<Mutex<Writers>>,
    openings: Arc<Mutex<Openings>>,
    /// What the interpreters run, that the record of a file does not say.
    scripts: Arc<Mutex<Scripts>>,
    /// The processes that work for a coding assistant.
    assistants: Arc<Mutex<Assistants>>,
    /// The processes that opened a secret, and those that went to the Internet.
    pairs: Pairs,
    /// The last command that told the antivirus to look away, in small letters, and when it was read.
    weakened: Arc<Mutex<Option<(String, Instant)>>>,
}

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
            events: read(&self.counters.events),
            ignored: read(&self.counters.ignored),
            malformed: read(&self.counters.malformed),
        }
    }

    /// Tells the openings of files that come next, even if they were told a moment ago: something is done about them from now on.
    pub fn tell_again(&self) {
        let mut openings = self.openings.lock().unwrap_or_else(PoisonError::into_inner);
        openings.forget();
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
            self.counters.malformed.fetch_add(1, Ordering::Relaxed);
            return Some(Vec::new());
        };
        self.remember(&record, &event.seals);
        let is_known = self.is_known(&record);
        // Values that the schema refuses are not what Windows writes.
        let Ok(mut bodies) = bodies(&record) else {
            self.counters.malformed.fetch_add(1, Ordering::Relaxed);
            return Some(Vec::new());
        };
        bodies.retain(|(_, body)| !self.is_the_command_again(body, Instant::now()));
        let mut seals = event.seals.clone();
        for (_, body) in &mut bodies {
            seals.extend(self.name_script(body));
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
                seals: seals.clone(),
            });
        }
        let told = if is_opening(&record) {
            self.follow_openings(events, is_known)
        } else {
            events
        };
        let counter = if told.is_empty() {
            &self.counters.ignored
        } else {
            &self.counters.events
        };
        counter.fetch_add(told.len().max(1) as u64, Ordering::Relaxed);
        Some(told)
    }

    /// What is to be told of the openings of a file. What `is_known` was told a moment ago: it is kept until its process goes to the Internet (ADR 0047).
    fn follow_openings(&self, events: Vec<Event>, is_known: bool) -> Vec<Event> {
        let mut told = Vec::new();
        for event in events {
            let Body::Act {
                actor,
                target: Target::File(file),
            } = &event.body
            else {
                // What starts with a session.
                told.extend((!is_known).then_some(event));
                continue;
            };
            let (actor, path) = (actor.clone(), file.path.clone());
            let untold = is_known.then(|| event.clone());
            told.extend((!is_known).then_some(event));
            told.extend(
                self.pairs
                    .opened(&actor, path.as_str(), untold, Instant::now()),
            );
        }
        told
    }

    /// The openings of secrets that were not told, and that are worth it since `event` says that their process went to the Internet.
    #[must_use]
    pub fn openings_behind(&self, event: &Event) -> Vec<Event> {
        let Body::Act {
            actor,
            target: Target::Connection(to),
        } = &event.body
        else {
            return Vec::new();
        };
        let told = self.pairs.gone(actor, to.ip, None, Instant::now());
        let count = told.len() as u64;
        self.counters.events.fetch_add(count, Ordering::Relaxed);
        told
    }
}

/// `text` in small letters: Windows makes no difference.
fn small(text: &RawText) -> String {
    String::from_utf8_lossy(text.as_bytes()).to_lowercase()
}

/// Whether `command` names `what`, and not something that only begins or ends like it: `C:\Games` does not name `C:\`.
fn names(command: &str, what: &str) -> bool {
    /// What is around a word: `-ExclusionPath:'C:\x',"C:\y"`.
    const AROUND: [char; 9] = [' ', '\'', '"', ',', ';', '(', ')', '=', ':'];
    command.match_indices(what).any(|(at, found)| {
        let before = command[..at].chars().next_back();
        let after = command[at + found.len()..].chars().next();
        [before, after]
            .iter()
            .all(|next| next.is_none_or(|next| AROUND.contains(&next)))
    })
}

/// Whether `record` tells of a file that was opened.
fn is_opening(record: &Record) -> bool {
    (record.log.as_str(), record.provider.as_str()) == SECURITY && record.number == 4663
}

impl Parser {
    /// Whether the same program opened the same file a moment ago: Windows tells it each time.
    fn is_known(&self, record: &Record) -> bool {
        let (Some(program), Some(file)) = (record.get("ProcessName"), record.get("ObjectName"))
        else {
            return false;
        };
        // Whether it reads or writes: one says nothing of the other.
        let writes = hex(record.get("AccessMask")) & READ == 0;
        is_opening(record) && {
            // One script says nothing of another.
            let scripts = self.scripts.lock().unwrap_or_else(PoisonError::into_inner);
            let pid = hex(record.get("ProcessId"));
            let runs = scripts.of(pid, program);
            let runs = runs.map_or(program, |runs| runs.script.as_str());
            // What someone did a moment ago says nothing of what their assistant does.
            let runs = match self.assistant(pid, program) {
                Some(name) => format!("{runs} for {name}"),
                None => runs.to_owned(),
            };
            let mut openings = self.openings.lock().unwrap_or_else(PoisonError::into_inner);
            openings.is_known(&runs, file, writes, Instant::now())
        }
    }

    /// Whether `body` is an exclusion that Defender wrote down, and whose command was told a moment ago: the command says more.
    fn is_the_command_again(&self, body: &Body, now: Instant) -> bool {
        let Body::System(change) = body else {
            return false;
        };
        if change.what != Trace::AntivirusWeakened {
            return false;
        }
        let mut weakened = self.weakened.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(command) = &change.command {
            *weakened = Some((small(command.text()), now));
            return false;
        }
        let excluded = change.name.as_ref().map(|name| small(name.text()));
        weakened
            .as_ref()
            .zip(excluded)
            .is_some_and(|((command, at), excluded)| {
                now.duration_since(*at) < SAME_EXCLUSION && names(command, &excluded)
            })
    }

    /// The coding assistant for which the process `pid` of `exe` works.
    fn assistant(&self, pid: u32, exe: &str) -> Option<ToolName> {
        let known = self
            .assistants
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        known.of(pid, exe)
    }

    /// Says which script opened the file that `body` is about, if its process is an interpreter, and for which assistant. Returns the seal of the script.
    fn name_script(&self, body: &mut Body) -> Option<Seal> {
        let Body::Act {
            actor,
            target: Target::File(file),
        } = body
        else {
            return None;
        };
        file.assistant = self.assistant(actor.pid, actor.exe.as_str());
        let scripts = self.scripts.lock().unwrap_or_else(PoisonError::into_inner);
        let runs = scripts.of(actor.pid, actor.exe.as_str())?;
        file.script = Some(runs.script.clone());
        runs.seal.clone()
    }

    /// Keeps who changed a file, for [`Self::name_writer`], and what an interpreter that starts runs, for [`Self::name_script`].
    fn remember(&self, record: &Record, seals: &[Seal]) {
        if (record.log.as_str(), record.provider.as_str()) == SECURITY && record.number == 4688 {
            if let Some(exe) = record.get("NewProcessName") {
                let line = record.get("CommandLine").unwrap_or_default();
                let mut scripts = self.scripts.lock().unwrap_or_else(PoisonError::into_inner);
                let pid = hex(record.get("NewProcessId"));
                scripts.started(pid, exe, line, seals);
                let mut known = self
                    .assistants
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                known.started(pid, hex(record.get("ProcessId")), exe, line);
            }
            return;
        }
        if !is_opening(record) || hex(record.get("AccessMask")) & CHANGE == 0 {
            return;
        }
        if let (Some(path), Ok(Some(process))) = (record.get("ObjectName"), opener(record)) {
            let mut writers = self.writers.lock().unwrap_or_else(PoisonError::into_inner);
            writers.add(path, process, Instant::now());
        }
    }

    /// Says who wrote a file that the sensor found turned to noise, when it does not know: the event log does (ADR 0034).
    pub fn name_writer(&self, event: &mut Event) {
        let Body::Act {
            actor,
            target: Target::File(file),
        } = &mut event.body
        else {
            return;
        };
        if !file.scrambled || actor.exe.as_str() != UNKNOWN {
            return;
        }
        let writers = self.writers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((found, certain)) = writers.of(file.path.as_str(), Instant::now()) {
            // The user stays the one whose files they are: this is what the rule counts by. The number is what a program is ended by (ADR 0035), so
            // it is left out when this is only the most likely one.
            *actor = Process {
                uid: actor.uid,
                pid: if certain { found.pid } else { actor.pid },
                ..found.clone()
            };
        }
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
        (SECURITY, 4657) => registry(record),
        (SECURITY, 4663) => file(record),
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
        (DEFENDER, 5007) => Ok(excluded(record)),
        (DEFENDER, 1116) => malware(record),
        // Windows 11 has numbers of its own.
        (FIREWALL, 2003 | 2082) => setting_of_the_firewall(record),
        (FIREWALL, 2004 | 2005 | 2097 | 2099) => way_in(record),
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
        pid: None,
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
    let args = words(line);
    // As it was typed: nothing says from which folder.
    let script = script::typed_on_windows(exe.as_str(), &args);
    let script = script.and_then(|path| FilePath::new(path).ok());
    let work = mining::look(exe.as_str(), args.iter().map(String::as_str));
    let pid = Some(hex(record.get("NewProcessId"))).filter(|pid| *pid != 0);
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
                argv: Argv::truncating(args),
                start: Start {
                    uid: Some(target.unwrap_or(uid)),
                    pid,
                    script,
                    work,
                    ..Start::default()
                },
            }),
        };
        found.push(("exec", process));
    }
    let parent_name = parent.as_ref().map(FilePath::as_str);
    if let Some(seen) = odd::look(exe.as_str(), line, parent_name) {
        found.push(system(SystemChange {
            what: seen.what,
            name: parent_name.map(|parent| SystemName::truncating(odd::base(parent))),
            exe: Some(exe),
            pid,
            command: Some(CommandLine::truncating(seen.command)),
            user: who(record),
            is_suspicious: true,
        }));
    }
    Ok(found)
}

/// The process that opened something.
fn opener(record: &Record) -> Result<Option<Process>, ValidationError> {
    Ok(path(record.get("ProcessName"))?.map(|exe| Process {
        pid: hex(record.get("ProcessId")),
        ppid: None,
        uid: record
            .get("SubjectUserSid")
            .and_then(accounts::number)
            .unwrap_or(u32::MAX),
        exe,
    }))
}

/// The rights that let someone read a file, and those that let them change it or remove it.
const READ: u32 = 0x1;
const CHANGE: u32 = 0x2 | 0x4 | 0x1_0000;

/// What starts when a session opens: a folder of the user, and one of the machine.
const STARTUP: &str = r"\microsoft\windows\start menu\programs\startup\";

/// Someone opened a file that Windows was asked to watch (ADR 0034).
fn file(record: &Record) -> Built {
    let (Some("File"), Some(name)) = (record.get("ObjectType"), record.get("ObjectName")) else {
        return Ok(Vec::new());
    };
    let Some(actor) = opener(record)? else {
        return Ok(Vec::new());
    };
    let access = hex(record.get("AccessMask"));
    if access & READ != 0 {
        if let Some(secret) = secrets::kind_of(name) {
            let target = Target::File(FileTarget {
                path: FilePath::new(name)?,
                secret: Some(secret),
                scrambled: false,
                script: None,
                assistant: None,
            });
            return Ok(vec![("open", Body::Act { actor, target })]);
        }
    }
    let lower = name.to_ascii_lowercase();
    if access & CHANGE != 0 && access & DELETE == 0 && lower.contains(STARTUP) {
        return Ok(vec![system(SystemChange {
            name: Some(SystemName::truncating(odd::base(name))),
            is_suspicious: odd::is_odd_in_startup(&lower, actor.exe.as_str()),
            exe: Some(actor.exe),
            pid: Some(actor.pid).filter(|pid| *pid != 0),
            command: Some(CommandLine::truncating(name)),
            user: who(record),
            ..simple(Trace::StartsAtLogin)
        })]);
    }
    Ok(Vec::new())
}

/// A setting of the firewall that changed.
fn setting_of_the_firewall(record: &Record) -> Built {
    /// A number, as bytes.
    const NONE: &str = "00000000";
    let what = match (record.get("SettingType"), record.get("SettingValue")) {
        // Whether it is on.
        (Some("1"), Some(NONE)) => Trace::FirewallOff,
        // What it does with those that no rule is about: it lets them in.
        (Some("17"), Some(NONE)) => Trace::FirewallWeakened,
        _ => return Ok(Vec::new()),
    };
    Ok(vec![system(SystemChange {
        exe: path(record.get("ModifyingApplication"))?,
        ..simple(what)
    })])
}

/// The ports by which someone else commands a Windows machine: its shared folders, its remote desktop, and PowerShell from afar.
const COMMANDS: [&str; 5] = ["135", "445", "3389", "5985", "5986"];

/// A rule of the firewall that was added or changed: told if it lets anyone in, for any program, on every port or on one that commands the machine.
fn way_in(record: &Record) -> Built {
    let is = |name: &str, values: &[&str]| {
        let value = record.get(name).unwrap_or_default();
        values.contains(&value)
    };
    let ports = record.get("LocalPorts").unwrap_or_default();
    let is_for_all = is("Direction", &["1"])
        && is("Action", &["3"])
        && is("Active", &["1"])
        && is("ApplicationPath", &[""])
        && is("ServiceName", &[""])
        // Any protocol, TCP or UDP.
        && is("Protocol", &["256", "6", "17"])
        && ports.split(',').any(|port| matches!(port, "" | "*") || COMMANDS.contains(&port))
        && is("RemoteAddresses", &["*"]);
    let by = record.get("ModifyingApplication");
    // Windows makes one for each application of its store, and only says in the registry that it is for that one.
    let is_of_store = !is("EmbeddedContext", &[""])
        && by.is_some_and(|by| by.eq_ignore_ascii_case(r"C:\Windows\System32\svchost.exe"));
    if !is_for_all || is_of_store {
        return Ok(Vec::new());
    }
    Ok(vec![system(SystemChange {
        name: record.get("RuleName").map(SystemName::truncating),
        exe: path(by)?,
        ..simple(Trace::FirewallWeakened)
    })])
}

/// The right to remove a file, which a new name takes too.
const DELETE: u32 = 0x1_0000;

/// The keys whose values start when a session opens, by their end.
const RUN: [&str; 2] = [
    r"\microsoft\windows\currentversion\run",
    r"\microsoft\windows\currentversion\runonce",
];

/// A value was written in a key that Windows was asked to watch.
fn registry(record: &Record) -> Built {
    /// How Windows writes that a value was removed, in every language.
    const REMOVED: &str = "%%1906";
    let key = record.get("ObjectName").unwrap_or_default();
    let key = key.to_ascii_lowercase();
    if !RUN.iter().any(|end| key.ends_with(end)) || record.get("OperationType") == Some(REMOVED) {
        return Ok(Vec::new());
    }
    let command = record.get("NewValue").unwrap_or_default();
    Ok(vec![system(starts_later(
        Trace::StartsAtLogin,
        record.get("ObjectValueName"),
        command,
        who(record),
    )?)])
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
        tw_os::xml::inside(content, "Command"),
        tw_os::xml::inside(content, "Arguments"),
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
    let program = odd::program(command);
    Ok(SystemChange {
        what,
        name: name.map(SystemName::truncating),
        is_suspicious: odd::is_odd_to_start_by_itself(program, command),
        exe: path(Some(program))?,
        // The one that asked is another program than the one that will run.
        pid: None,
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

/// A setting of Defender that changed. The only one told is an exclusion that was added: a program can add one without any command, and
/// Defender does not say who asked.
fn excluded(record: &Record) -> Vec<(&'static str, Body)> {
    // `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users = 0x0`; empty when it was taken away.
    let new = record.get("New Value").unwrap_or_default();
    let what = new.split_once(r"\Exclusions\").and_then(|(_, rest)| {
        let (_kind, what) = rest.split_once('\\')?;
        Some(what.rsplit_once(" = ").map_or(what, |(what, _)| what))
    });
    let Some(what) = what.filter(|what| !what.is_empty()) else {
        return Vec::new();
    };
    vec![system(SystemChange {
        name: Some(SystemName::truncating(what)),
        ..simple(Trace::AntivirusWeakened)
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
pub(crate) mod tests;

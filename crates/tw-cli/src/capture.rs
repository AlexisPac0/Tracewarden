//! `tracewarden capture` (TW-PHY-006, ADR 0023): who uses the webcam and the microphone now.
//!
//! `tw-sensor` tells who opens the devices. Behind PipeWire, that is PipeWire: only the user can ask it for whom. So this
//! runs in the session of the user, and TW-PHY-006 decides here too, with the same exceptions.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde::Serialize;
use tw_engine::allow::Allowed;
use tw_engine::{Rule, RuleError};
use tw_program::{Programs, Running, homes_of};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Secret, Source, Target,
    Timestamp,
};

use crate::status::{escape, to_json};

pub mod follow;
pub mod graph;

use graph::{Change, Client, Graph};

/// The tool of PipeWire that prints what it knows: a full path, never looked up.
pub const PROGRAM: &str = "/usr/bin/pw-dump";

/// The rule that says who is expected.
pub const RULE: &str = "/etc/tracewarden/rules/devices/TW-PHY-006.toml";

/// What the owner allows.
pub const CONFIG: &str = "/etc/tracewarden/config.toml";

/// How long PipeWire may take to answer.
const DEADLINE: Duration = Duration::from_secs(5);

/// Most of an answer: a session with many programs takes less than one.
const MAX_ANSWER: u64 = 64 << 20;

/// Those that connect to PipeWire for others: its PulseAudio side, and the portal, which asks before it gives the webcam.
const BETWEEN: &[&str] = &[
    "/usr/bin/pipewire",
    "/usr/bin/pipewire-pulse",
    "/usr/libexec/xdg-desktop-portal",
    "/usr/lib/xdg-desktop-portal",
];

/// A program that uses the webcam or the microphone.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct User {
    /// `camera` or `microphone`.
    pub device: &'static str,
    /// The path of the program, or what is known of it.
    pub program: String,
    /// Its process, if it is known.
    pub pid: Option<u32>,
    /// Whether PipeWire stands between. Otherwise it has the device open.
    pub through_pipewire: bool,
    /// Whether it is only what the program says of itself.
    pub by_its_word: bool,
    /// Whether TW-PHY-006 leaves it out, or the owner allows it.
    pub expected: bool,
}

/// Says who is expected: the rule, and what the owner allows.
#[derive(Debug)]
pub struct Judge {
    rule: Rule,
    allowed: Allowed,
    host: Hostname,
}

/// Why it cannot be said who is expected.
#[derive(Debug)]
#[non_exhaustive]
pub enum JudgeError {
    /// A file could not be read.
    Read(PathBuf, io::Error),
    /// The rule is not valid.
    Rule(RuleError),
    /// The configuration is not valid.
    Config(PathBuf, String),
}

impl fmt::Display for JudgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(path, error) => write!(f, "cannot read {}: {error}", path.display()),
            Self::Rule(error) => write!(f, "{error}"),
            Self::Config(path, error) => write!(f, "{}: {}", path.display(), escape(error)),
        }
    }
}

impl std::error::Error for JudgeError {}

impl Judge {
    /// Reads the rule, and the configuration if there is one.
    ///
    /// # Errors
    ///
    /// Fails if one of them cannot be read or is not valid.
    pub fn load(rule: &Path, config: &Path) -> Result<Self, JudgeError> {
        let text = fs::read(rule).map_err(|error| JudgeError::Read(rule.to_owned(), error))?;
        let rule = Rule::from_toml(rule, &text).map_err(JudgeError::Rule)?;
        let allowed = match fs::read_to_string(config) {
            Ok(text) => Allowed::in_config(&text)
                .map_err(|error| JudgeError::Config(config.to_owned(), error))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Allowed::default(),
            Err(error) => return Err(JudgeError::Read(config.to_owned(), error)),
        };
        let host = Hostname::new("localhost")
            .map_err(|error| JudgeError::Config(config.to_owned(), error.to_string()))?;
        Ok(Self {
            rule,
            allowed,
            host,
        })
    }

    /// Whether `program` is expected to use this kind of device. One whose path cannot be written is not.
    fn expects(&self, kind: Secret, program: &str) -> bool {
        self.event(kind, program)
            .is_some_and(|event| self.allowed.allows(&event) || !self.rule.matches(&event))
    }

    /// The event `tw-sensor` would have sent. It goes nowhere.
    fn event(&self, kind: Secret, program: &str) -> Option<Event> {
        Some(Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: Source::new("pipewire").ok()?,
            action: Action::new("open").ok()?,
            body: Body::Act {
                actor: Process {
                    pid: 0,
                    ppid: None,
                    uid: nix::unistd::getuid().as_raw(),
                    exe: FilePath::new(program).ok()?,
                },
                target: Target::File(FileTarget {
                    path: FilePath::new("/dev").ok()?,
                    secret: Some(kind),
                    scrambled: false,
                }),
            },
            container: None,
            caused_by: None,
        })
    }
}

/// Finds the programs behind what PipeWire says.
#[derive(Debug)]
pub struct Finder {
    judge: Judge,
    programs: Programs,
    homes: Vec<String>,
    /// See [`BETWEEN`].
    between: Vec<String>,
}

impl Finder {
    /// A finder that asks `judge` who is expected.
    #[must_use]
    pub fn new(judge: Judge) -> Self {
        Self {
            judge,
            programs: Programs::default(),
            homes: homes_of(Path::new("/")),
            between: BETWEEN.iter().map(|&path| path.to_owned()).collect(),
        }
    }

    /// Who uses a webcam or a microphone through PipeWire.
    pub fn through_pipewire(&mut self, graph: &Graph) -> BTreeSet<User> {
        let users = graph.users().into_iter();
        users
            .filter_map(|(kind, client)| self.name(kind, &client))
            .collect()
    }

    /// `None` if it is gone.
    fn name(&mut self, kind: Secret, client: &Client) -> Option<User> {
        let user = |finder: &Self, program: String, pid, by_its_word| User {
            device: kind.as_str(),
            expected: finder.judge.expects(kind, &program),
            program,
            pid,
            through_pipewire: true,
            by_its_word,
        };
        let peer = client.peer?;
        match self.path(peer) {
            Some(path) if self.between.contains(&path) => {}
            Some(path) => return Some(user(self, path, Some(peer), false)),
            // Gone, or of another user.
            None if Path::new(&format!("/proc/{peer}")).exists() => {
                return Some(user(self, unknown(client), Some(peer), true));
            }
            None => return None,
        }
        if let Some(folder) = client.flatpak.as_deref().and_then(|id| self.flatpak(id)) {
            return Some(user(self, folder, None, true));
        }
        // A program in a world of its own gives the number it has there, which is another one here.
        let says = client.says_program.as_deref();
        let found = client.says_pid.and_then(|pid| Some((pid, self.path(pid)?)));
        Some(match found {
            Some((pid, path)) if says.is_none_or(|says| path.ends_with(&format!("/{says}"))) => {
                user(self, path, Some(pid), true)
            }
            _ => user(self, unknown(client), None, true),
        })
    }

    fn path(&mut self, pid: u32) -> Option<String> {
        let running = Running::of(pid)?;
        Some(self.programs.path(&running, Path::new("/"), &self.homes))
    }

    /// The folder of a Flatpak that is installed.
    fn flatpak(&self, id: &str) -> Option<String> {
        // It is written by a program: `..` would lead out.
        let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
        if id.starts_with('.') || !id.chars().all(is_name) {
            return None;
        }
        let homes = self.homes.iter();
        let in_homes = homes.map(|home| format!("{home}/.local/share/flatpak/app/{id}"));
        std::iter::once(format!("/var/lib/flatpak/app/{id}"))
            .chain(in_homes)
            .find(|folder| Path::new(folder).is_dir())
    }

    /// Who has a device open, among the processes that can be looked at: those of the user, or all for root.
    /// `proc` is `/proc`.
    pub fn directly(&mut self, proc: &Path) -> BTreeSet<User> {
        let mut found = BTreeSet::new();
        let entries = fs::read_dir(proc).into_iter().flatten().flatten();
        let pids = entries.filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok());
        for pid in pids {
            for device in devices_of(&proc.join(pid.to_string())) {
                let Some(path) = self.path(pid) else {
                    continue;
                };
                found.insert(User {
                    device: device.as_str(),
                    expected: self.judge.expects(device, &path),
                    program: path,
                    pid: Some(pid),
                    through_pipewire: false,
                    by_its_word: false,
                });
            }
        }
        found
    }
}

/// The kinds of devices that a process has open.
fn devices_of(process: &Path) -> BTreeSet<Secret> {
    let open = fs::read_dir(process.join("fd")).into_iter().flatten();
    open.flatten()
        .filter_map(|entry| kind_of(&fs::read_link(entry.path()).ok()?))
        .collect()
}

/// What a device is, by the name the kernel gives it.
fn kind_of(device: &Path) -> Option<Secret> {
    let name = device.strip_prefix("/dev").ok()?.to_str()?;
    if let Some(number) = name.strip_prefix("video") {
        let is_number = !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit());
        return is_number.then_some(Secret::Camera);
    }
    // The last letter says that it records.
    (name.starts_with("snd/pcm") && name.ends_with('c')).then_some(Secret::Microphone)
}

fn unknown(client: &Client) -> String {
    match &client.says_program {
        Some(says) => format!("unknown, says it is {says}"),
        None => "unknown".to_owned(),
    }
}

/// Why PipeWire did not answer.
#[derive(Debug)]
#[non_exhaustive]
pub enum AskError {
    /// `pw-dump` is not installed.
    Missing(PathBuf),
    /// It could not be run or read.
    Io(io::Error),
    /// It failed: usually no PipeWire in this session.
    Failed,
    /// It did not end in time.
    TimedOut,
    /// It printed something else than expected.
    Format(serde_json::Error),
}

impl fmt::Display for AskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(program) => write!(
                f,
                "{} is missing: install pipewire-utils (Fedora) or pipewire-bin (Debian, Ubuntu)",
                program.display()
            ),
            Self::Io(error) => write!(f, "cannot ask PipeWire: {error}"),
            Self::Failed => f.write_str(
                "PipeWire does not answer: run this in your desktop session, without sudo",
            ),
            Self::TimedOut => f.write_str("PipeWire did not answer in time"),
            Self::Format(error) => write!(f, "what pw-dump prints is not understood: {error}"),
        }
    }
}

impl std::error::Error for AskError {}

/// Asks PipeWire once, through `program`, normally [`PROGRAM`].
///
/// # Errors
///
/// Fails if PipeWire does not answer.
pub fn ask(program: &Path) -> Result<Graph, AskError> {
    if !program.exists() {
        return Err(AskError::Missing(program.to_owned()));
    }
    let mut child = Command::new(program)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(AskError::Io)?;
    let Some(out) = child.stdout.take() else {
        return Err(AskError::Failed);
    };
    // Read beside, as it can print nothing and stay.
    let (send, answer) = mpsc::channel();
    thread::spawn(move || {
        let mut text = Vec::new();
        let read = out.take(MAX_ANSWER).read_to_end(&mut text);
        // Nobody waits any more after the deadline.
        let _ = send.send(read.map(|_| text));
    });
    let answer = answer.recv_timeout(DEADLINE);
    // It may have ended already: nothing else can make this fail.
    let _ = child.kill();
    let ended = child.wait();
    let text = answer
        .map_err(|_| AskError::TimedOut)?
        .map_err(AskError::Io)?;
    if text.is_empty() {
        return Err(ended.map_or_else(AskError::Io, |_| AskError::Failed));
    }
    let changes: Vec<Change> = serde_json::from_slice(&text).map_err(AskError::Format)?;
    let mut graph = Graph::default();
    graph.update(changes);
    Ok(graph)
}

/// Who uses the webcam and the microphone now.
#[derive(Debug)]
pub struct Now {
    /// The programs.
    pub users: BTreeSet<User>,
    /// Why PipeWire did not answer, if it did not: those that go through it are then not known.
    pub pipewire: Option<AskError>,
}

/// Looks at who uses them, with the rule and the configuration installed on this machine.
///
/// # Errors
///
/// Fails if it cannot be said who is expected.
pub fn now() -> Result<Now, JudgeError> {
    let mut finder = Finder::new(Judge::load(Path::new(RULE), Path::new(CONFIG))?);
    let mut users = finder.directly(Path::new("/proc"));
    let pipewire = match ask(Path::new(PROGRAM)) {
        Ok(graph) => {
            users.extend(finder.through_pipewire(&graph));
            None
        }
        Err(error) => Some(error),
    };
    Ok(Now { users, pipewire })
}

/// The users as JSON, ending with a newline.
#[must_use]
pub fn render_json(users: &BTreeSet<User>) -> String {
    to_json(users)
}

/// The users for a person to read, ending with a newline.
#[must_use]
pub fn render_text(users: &BTreeSet<User>) -> String {
    if users.is_empty() {
        return "Nothing uses the webcam or the microphone now.\n".to_owned();
    }
    let mut out = String::from("Using the webcam or the microphone now:\n\n");
    for user in users {
        // Writing to a `String` cannot fail.
        let _ = write_user(&mut out, user);
    }
    if users.iter().any(|user| !user.expected) {
        out.push_str(
            "\nNOT EXPECTED: not made to film or to record. See `tracewarden learn webcam-microphone`.\n",
        );
    }
    out
}

fn write_user(out: &mut String, user: &User) -> fmt::Result {
    write!(out, "  {:<10}  ", user.device)?;
    write_who(out, user)?;
    if !user.expected {
        out.push_str("  NOT EXPECTED");
    }
    writeln!(out)
}

/// The program, and how it is known.
fn write_who(out: &mut String, user: &User) -> fmt::Result {
    out.push_str(&escape(&user.program));
    if let Some(pid) = user.pid {
        write!(out, " (process {pid})")?;
    }
    if user.through_pipewire {
        out.push_str(", through PipeWire");
    }
    if user.by_its_word {
        out.push_str(", by its own word");
    }
    Ok(())
}

/// What an alert says of a user, in one line.
pub(crate) fn detail(user: &User) -> String {
    let mut out = format!("{}: ", user.device);
    // Writing to a `String` cannot fail.
    let _ = write_who(&mut out, user);
    out
}

#[cfg(test)]
mod tests;

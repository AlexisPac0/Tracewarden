//! Who uses the devices on Linux: what the processes have open, and what PipeWire says.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use tw_program::{Programs, Running, homes_of};
use tw_schema::Secret;

use super::graph::{Change, Client, Graph, Use};
use super::{Judge, JudgeError, Now, User};

/// The tool of PipeWire that prints what it knows: a full path, never looked up.
pub const PROGRAM: &str = "/usr/bin/pw-dump";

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

/// Those that give the screen: the programs that draw it, and the portals of some of them. What anyone else gives is a video, or a drawing of its own.
const SCREENS: &[&str] = &[
    "/usr/bin/gnome-shell",
    "/usr/bin/kwin_wayland",
    "/usr/bin/gamescope",
    "/usr/bin/niri",
    "/usr/libexec/xdg-desktop-portal-cosmic",
    "/usr/libexec/xdg-desktop-portal-hyprland",
    "/usr/libexec/xdg-desktop-portal-wlr",
    "/usr/lib/xdg-desktop-portal-cosmic",
    "/usr/lib/xdg-desktop-portal-hyprland",
    "/usr/lib/xdg-desktop-portal-wlr",
];

/// What runs the programs of GNOME that are scripts. One of them records the screen when the user asks for it.
const SCRIPTS_OF_GNOME: &str = "/usr/bin/gjs-console";

/// Finds the programs behind what PipeWire says.
#[derive(Debug)]
pub struct Finder {
    pub(super) judge: Judge,
    programs: Programs,
    homes: Vec<String>,
    /// See [`BETWEEN`].
    between: Vec<String>,
    /// See [`SCREENS`].
    screens: Vec<String>,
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
            screens: SCREENS.iter().map(|&path| path.to_owned()).collect(),
        }
    }

    /// Who uses a webcam or a microphone, or records the screen, through PipeWire.
    pub fn through_pipewire(&mut self, graph: &Graph) -> BTreeSet<User> {
        let mut found = BTreeSet::new();
        for Use {
            kind,
            client,
            giver,
        } in graph.users()
        {
            if giver.is_none_or(|giver| self.has_the_screen(&giver)) {
                found.extend(self.name(kind, &client));
            }
        }
        found
    }

    /// Whether this is one of those that draw the screen. KWin has a right that hides its path from its own user: its name is enough, as whoever takes it
    /// only makes an alert.
    fn has_the_screen(&mut self, giver: &Client) -> bool {
        let Some(pid) = giver.peer else {
            return false;
        };
        if let Some(path) = self.path(pid) {
            return self.screens.contains(&path);
        }
        let Ok(name) = fs::read_to_string(format!("/proc/{pid}/comm")) else {
            return false;
        };
        let mut screens = self.screens.iter();
        screens.any(|screen| screen.rsplit('/').next() == Some(name.trim_end()))
    }

    /// `None` if it is gone.
    fn name(&mut self, kind: Secret, client: &Client) -> Option<User> {
        let user = |finder: &Self, program: String, pid: Option<u32>, by_its_word| {
            let script = pid.and_then(|pid| script_run_by(pid, &program));
            User {
                device: kind.as_str(),
                expected: finder.judge.expects(kind, &program, script.as_deref()),
                program,
                script,
                pid,
                through_pipewire: true,
                by_its_word,
            }
        };
        let peer = client.peer?;
        match self.path(peer) {
            Some(path) if self.between.contains(&path) => {}
            Some(path) if path == SCRIPTS_OF_GNOME => {
                let script = script_of(peer);
                let by_its_word = script.is_some();
                return Some(user(self, script.unwrap_or(path), Some(peer), by_its_word));
            }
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
                let script = script_run_by(pid, &path);
                found.insert(User {
                    device: device.as_str(),
                    expected: self.judge.expects(device, &path, script.as_deref()),
                    program: path,
                    script,
                    pid: Some(pid),
                    through_pipewire: false,
                    by_its_word: false,
                });
            }
        }
        found
    }
}

/// The script that a process runs with `program`, if it is an interpreter.
fn script_run_by(pid: u32, program: &str) -> Option<String> {
    let script = tw_os::script::of_process(pid, program)?;
    Some(tw_program::readable(script.as_os_str()))
}

/// The script that a process of `gjs` runs, as it says: `/usr/bin/gjs -m /usr/share/gnome-shell/org.gnome.Shell.Screencast`.
fn script_of(pid: u32) -> Option<String> {
    let said = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut said = said.split(|byte| *byte == 0).skip(1);
    let script = said.find(|part| !part.starts_with(b"-"))?;
    let script = std::str::from_utf8(script).ok()?;
    script.starts_with('/').then(|| script.to_owned())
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

/// Looks at who uses them, with the rule and the configuration installed on this machine.
///
/// # Errors
///
/// Fails if it cannot be said who is expected.
pub fn now() -> Result<Now, JudgeError> {
    let mut finder = Finder::new(Judge::installed()?);
    let mut users = finder.directly(Path::new("/proc"));
    let pipewire = match ask(Path::new(PROGRAM)) {
        Ok(graph) => {
            users.extend(finder.through_pipewire(&graph));
            None
        }
        Err(error) => Some(error.to_string()),
    };
    Ok(Now { users, pipewire })
}

#[cfg(test)]
#[path = "tests.rs"]
pub(super) mod tests;

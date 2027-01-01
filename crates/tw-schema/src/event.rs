//! The event, as `tw.event/6` defines it, and its parts.

use std::fmt;

use crate::approval::Seal;
use crate::wire::{Version, WireEvent, WireEventRef};
use crate::{
    Action, Argv, AuthenticationTarget, ConnectionTarget, ContainerId, ControlTarget, CutText,
    Device, EventId, Extension, FileChange, FilePath, Hostname, JsonError, LogRecord,
    PackageTarget, PortTarget, RawText, Remote, SkillTarget, Source, SystemChange, Timestamp,
    ToolName, WebRequest,
};

/// One normalised event, as produced by every sensor.
///
/// Every field is already validated, so any `Event` value is valid. Encode and decode it
/// with [`Event::to_json`] and [`Event::from_json`]; the JSON form is described in
/// `docs/ARCHITECTURE.md`. The category is not stored: it follows from the [`Body`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "WireEvent")]
pub struct Event {
    /// Unique identifier of this event.
    pub id: EventId,
    /// When the event happened.
    pub time: Timestamp,
    /// Host that observed the event.
    pub host: Hostname,
    /// Component that produced the event, such as `ebpf.exec`.
    pub source: Source,
    /// What happened, such as `exec`.
    pub action: Action,
    /// Who did what to what, or a log record not read yet.
    pub body: Body,
    /// Container the actor runs in, if any.
    pub container: Option<Container>,
    /// Event that caused this one, if known; the provenance graph is built from it.
    pub caused_by: Option<EventId>,
    /// The SHA-256 of files that it names, of those that the owner approved with one (ADR 0049). Since `tw.event/3`.
    pub seals: Vec<Seal>,
}

/// The action of a start that is no news: a sensor tells it so that `tw-core` knows who did what comes next (ADR 0062). No rule looks at it.
pub const KNOWN_START: &str = "known";

impl Event {
    /// Category of the event, which follows from its body.
    #[must_use]
    pub fn category(&self) -> Category {
        self.body.category()
    }

    /// Process that performed the action; `None` for the categories without one
    /// (see [`Body`]).
    #[must_use]
    pub fn actor(&self) -> Option<&Process> {
        match &self.body {
            Body::Act { actor, .. } => Some(actor),
            Body::Log(_)
            | Body::FileChange(_)
            | Body::WebRequest(_)
            | Body::Device(_)
            | Body::Extension(_)
            | Body::System(_) => None,
        }
    }

    /// What the action was performed on; `None` when there is no actor.
    #[must_use]
    pub fn target(&self) -> Option<&Target> {
        match &self.body {
            Body::Act { target, .. } => Some(target),
            Body::Log(_)
            | Body::FileChange(_)
            | Body::WebRequest(_)
            | Body::Device(_)
            | Body::Extension(_)
            | Body::System(_) => None,
        }
    }

    /// Encodes the event as one line of JSON, with `schema` first.
    ///
    /// # Errors
    ///
    /// Returns a [`JsonError`] if the encoder fails, which the types of this crate do not
    /// cause in practice.
    pub fn to_json(&self) -> Result<String, JsonError> {
        serde_json::to_string(self).map_err(JsonError)
    }

    /// Decodes and validates an event.
    ///
    /// Input must be UTF-8 JSON for schema `tw.event/1` to `tw.event/6`, each with its own
    /// rules. Unknown fields, duplicate keys, a
    /// category that does not match the target and any value outside the schema limits are
    /// refused. Callers must cap the input size before calling this: the decoder reads a whole
    /// string before its length is checked.
    ///
    /// # Errors
    ///
    /// Returns a [`JsonError`] describing the first problem found.
    pub fn from_json(input: &[u8]) -> Result<Self, JsonError> {
        serde_json::from_slice(input).map_err(JsonError)
    }
}

impl serde::Serialize for Event {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireEventRef::new(self).serialize(serializer)
    }
}

/// What an event is about.
///
/// A log event has no actor, by construction: the sensor forwards the record unread, so who
/// wrote it is only known once `tw-core` parses it. Neither has a file change: a sensor found the
/// file changed, and did not see who did it. Nor has a web request: an access log does not name the
/// process that answered. Nor has a device: nobody knows whose hand plugged it in. Nor has an extension: its browser does not write who added it. Nor has a change of the system: a log
/// gives a name, not a process. Every other event
/// has one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Body {
    /// A process performed the action on a target; the target decides the category.
    Act {
        /// Process that performed the action.
        actor: Process,
        /// What the action was performed on.
        target: Target,
    },
    /// A log record, not parsed yet: category `log`.
    Log(LogRecord),
    /// A watched file found changed: category `file_change`.
    FileChange(FileChange),
    /// A request a web server answered: category `web_request`.
    WebRequest(WebRequest),
    /// A device plugged in or unplugged: category `device`.
    Device(Device),
    /// An extension that a browser has: category `extension`.
    Extension(Extension),
    /// Something about the system was changed or tried: category `system`.
    System(SystemChange),
}

impl Body {
    /// Category of an event with this body.
    #[must_use]
    pub fn category(&self) -> Category {
        match self {
            Self::Act { target, .. } => target.category(),
            Self::Log(_) => Category::Log,
            Self::FileChange(_) => Category::FileChange,
            Self::WebRequest(_) => Category::WebRequest,
            Self::Device(_) => Category::Device,
            Self::Extension(_) => Category::Extension,
            Self::System(_) => Category::System,
        }
    }
}

/// Family of an event; it decides the shape of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Category {
    /// A process was started, stopped or changed; the target is a [`ProcessTarget`].
    Process,
    /// A file was read, written or changed; the target is a [`FileTarget`].
    File,
    /// Someone tried to authenticate; the target is an [`AuthenticationTarget`]. Since
    /// `tw.event/2`.
    Authentication,
    /// A log record not parsed yet, a [`LogRecord`], without an actor. Since `tw.event/2`.
    Log,
    /// A watched file is not as it was, by an unknown hand; a [`FileChange`], without an actor.
    /// Since `tw.event/2`.
    FileChange,
    /// A request a web server answered; a [`WebRequest`], without an actor. Since `tw.event/2`.
    WebRequest,
    /// A device was plugged in or unplugged; a [`Device`], without an actor. Since `tw.event/2`.
    Device,
    /// A program waits for others on a port; the target is a [`PortTarget`]. Since `tw.event/2`.
    Port,
    /// A program connects to another machine; the target is a [`ConnectionTarget`]. Since `tw.event/2`.
    Connection,
    /// A program runs that lets someone elsewhere control this machine; the target is a [`ControlTarget`]. Since `tw.event/3`.
    Control,
    /// A skill of a coding assistant that looks like a trap; the target is a [`SkillTarget`]. Since `tw.event/6`.
    Skill,
    /// A package of npm or of Python that is malicious was installed, or one that hides what it runs; the target is a [`PackageTarget`]. Since `tw.event/6`.
    Package,
    /// A browser has a new extension, or one that now comes from elsewhere; an [`Extension`], without an actor. Since `tw.event/3`.
    Extension,
    /// Something about the system was changed or tried, as its log tells it; a [`SystemChange`], without an actor. Since
    /// `tw.event/2`.
    System,
}

impl Category {
    /// Name of the category, as written in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::File => "file",
            Self::Authentication => "authentication",
            Self::Log => "log",
            Self::FileChange => "file_change",
            Self::WebRequest => "web_request",
            Self::Device => "device",
            Self::Port => "port",
            Self::Connection => "connection",
            Self::Control => "control",
            Self::Skill => "skill",
            Self::Package => "package",
            Self::Extension => "extension",
            Self::System => "system",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A process, as seen when it acted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
pub struct Process {
    /// Process ID.
    pub pid: u32,
    /// Parent process ID; `None` when the source does not record it, as journald does not.
    pub ppid: Option<u32>,
    /// Real user ID.
    pub uid: u32,
    /// Path of the executable.
    pub exe: FilePath,
}

impl Process {
    /// Whether this is `other`, or was started by it.
    ///
    /// A number is given to one process at a time. Linux goes through four million of them before it gives one again. Windows does it within seconds: it
    /// must be the same program there, by its name alone, as a folder can be written in a short way (`C:\Users\RUNNER~1`). A program that a process
    /// turns into on Linux (`exec`) is still that process.
    ///
    /// The first process of Linux takes in all those whose parent ended: they do not come from it. A process whose number is not known, 0, is no other.
    #[must_use]
    pub fn is_or_comes_from(&self, other: &Self) -> bool {
        let is_linux = other.exe.as_str().starts_with('/');
        let is_same_program = || {
            let [mine, other] =
                [self, other].map(|process| process.exe.as_str().rsplit('\\').next());
            mine.zip(other)
                .is_some_and(|(mine, other)| mine.eq_ignore_ascii_case(other))
        };
        let is_other = other.pid > 0 && self.pid == other.pid && (is_linux || is_same_program());
        is_other || (other.pid > 1 && self.ppid == Some(other.pid))
    }
}

/// What an action was performed on. The variant decides the event's [`Category`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Target {
    /// A process that was executed: category `process`.
    Process(ProcessTarget),
    /// A file: category `file`.
    File(FileTarget),
    /// An authentication attempt: category `authentication`.
    Authentication(AuthenticationTarget),
    /// A port the program waits on: category `port`.
    Port(PortTarget),
    /// Another machine the program goes to: category `connection`.
    Connection(ConnectionTarget),
    /// A tool that lets someone elsewhere control this machine: category `control`.
    Control(ControlTarget),
    /// A skill of a coding assistant: category `skill`.
    Skill(SkillTarget),
    /// A package that was installed: category `package`.
    Package(PackageTarget),
}

impl Target {
    /// Category of an event with this target.
    #[must_use]
    pub fn category(&self) -> Category {
        match self {
            Self::Process(_) => Category::Process,
            Self::File(_) => Category::File,
            Self::Authentication(_) => Category::Authentication,
            Self::Port(_) => Category::Port,
            Self::Connection(_) => Category::Connection,
            Self::Control(_) => Category::Control,
            Self::Skill(_) => Category::Skill,
            Self::Package(_) => Category::Package,
        }
    }
}

/// Target of a `process` event: the program and its arguments.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcessTarget {
    /// Path of the executable.
    pub exe: FilePath,
    /// Arguments, possibly truncated (see [`Argv::truncating`]).
    pub argv: Argv,
    /// What else is known of how it started. In JSON, its fields are beside the others.
    pub start: Start,
}

/// How a program started, when the source saw it start. Since `tw.event/2`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Start {
    /// The real user it runs as; `None` when the source does not say.
    pub uid: Option<u32>,
    /// Its number, when the actor is the one that started it, as on Windows. On Linux a program takes the place and the number of the one before it, and the actor
    /// has it. Never 0. Since `tw.event/4`.
    pub pid: Option<u32>,
    /// The script that was asked for, which `exe` interprets: the program itself through its first line, or a file given to an interpreter. On Windows a relative
    /// path is as it was typed.
    pub script: Option<FilePath>,
    /// Whether the program is in no folder: it was only ever in memory.
    pub fileless: bool,
    /// Whether it runs as root, though what started it was not root and had no right to become it.
    pub gained_root: bool,
    /// Whether it has a network of its own, as what runs in a container does: what it does there changes nothing for the machine. Since `tw.event/3`.
    pub own_network: bool,
    /// The other end of the network connection that is its input or its output.
    pub remote: Option<Remote>,
    /// What it uses the processor for, when that is worth saying. Since `tw.event/4`.
    pub work: Option<Work>,
    /// For an interpreter whose program comes from another one, as in `curl … | sh`: what that one was asked. Since `tw.event/4`.
    pub input: Option<Feed>,
    /// The first time that a downloaded program runs, the address that it came from, as its browser wrote it: `unknown` if only its folder says that it was downloaded
    /// (ADR 0064). At most [`MAX_ADDRESS`] bytes. Since `tw.event/5`.
    pub downloaded_from: Option<RawText>,
    /// Who signed it, if Windows knows them. Only beside the address. Since `tw.event/5`.
    pub signed_by: Option<RawText>,
}

/// Most bytes of an address, and of the name of who signed a program.
pub const MAX_ADDRESS: usize = 512;

/// Where a program was downloaded from, when nothing wrote it.
pub const UNKNOWN_ADDRESS: &str = "unknown";

/// The commands that gave an interpreter its program, as one text: at most 1 KiB kept.
pub type Feed = CutText<1024>;

/// What a program uses the processor for (ADR 0058).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    /// It mines cryptocurrency: its command says so.
    MiningCommand,
    /// It mines cryptocurrency: it is a known miner, by its name or by what its maker wrote in it.
    MiningName,
    /// It mines Monero: its memory is laid out as nothing else is.
    MiningMemory,
    /// It keeps a good part of the processor for itself, for long, and is connected to another machine.
    Busy,
}

impl Work {
    /// Every kind.
    pub const ALL: [Self; 4] = [
        Self::MiningCommand,
        Self::MiningName,
        Self::MiningMemory,
        Self::Busy,
    ];

    /// Its name, as in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MiningCommand => "mining_command",
            Self::MiningName => "mining_name",
            Self::MiningMemory => "mining_memory",
            Self::Busy => "busy",
        }
    }
}

/// Target of a `file` event.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileTarget {
    /// Path of the file.
    pub path: FilePath,
    /// What the file holds that is worth stealing, if the sensor watches it for that (ADR 0022).
    pub secret: Option<Secret>,
    /// Whether what is in it looks like chance, under a name that says otherwise: `photo.jpg` was encrypted, or
    /// overwritten (ADR 0029). In JSON, only written when it is.
    pub scrambled: bool,
    /// The script that did it, when the actor is an interpreter such as Python. Since `tw.event/3`.
    pub script: Option<FilePath>,
    /// The coding assistant for which it was done: the actor is its program, or one that it started (ADR 0069). Since `tw.event/6`.
    pub assistant: Option<ToolName>,
}

/// What a file holds that a thief would read. Each has programs that read it every day, and no other
/// has a reason to.
#[derive(
    Debug, Clone, Copy, PartialEq, PartialOrd, Ord, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Secret {
    /// The passwords or the cookies of a browser. A cookie opens an account without its password.
    Browser,
    /// A private key of SSH.
    SshKey,
    /// The passwords the desktop keeps: GNOME Keyring, KWallet.
    Keyring,
    /// A private key of GnuPG.
    GpgKey,
    /// What publishes a package, and may be asked to fetch one: npm, PyPI, crates.io (ADR 0028).
    PackageToken,
    /// What opens the repositories of an account: Git, GitHub, GitLab.
    GitToken,
    /// What commands servers: AWS, Google Cloud, Azure, Kubernetes, and the registries of images.
    ServerKey,
    /// What a webcam sees: the file is the device (ADR 0023).
    Camera,
    /// What a microphone hears.
    Microphone,
    /// What is typed: the file is the keyboard (ADR 0048). Since `tw.event/3`, as the next two.
    Keyboard,
    /// What is on the screen.
    Screen,
    /// What was copied, for as long as it is there.
    Clipboard,
    /// What opens the account of a coding assistant: Claude Code, Codex, Gemini, Cursor (ADR 0055). Since `tw.event/4`, as the next three.
    AiToken,
    /// What opens a wallet of cryptocurrency, in a program of its own or in an extension of the browser.
    Wallet,
    /// What keeps someone logged in to Discord, Telegram, Steam, Signal or Slack: with it, no password is asked for.
    Session,
    /// A false secret, that opens nothing: Tracewarden put it there, and nothing has a reason to read it (ADR 0056).
    Decoy,
}

impl Secret {
    /// Every kind.
    pub const ALL: [Self; 16] = [
        Self::Browser,
        Self::SshKey,
        Self::Keyring,
        Self::GpgKey,
        Self::PackageToken,
        Self::GitToken,
        Self::ServerKey,
        Self::Camera,
        Self::Microphone,
        Self::Keyboard,
        Self::Screen,
        Self::Clipboard,
        Self::AiToken,
        Self::Wallet,
        Self::Session,
        Self::Decoy,
    ];

    /// The first version of the schema that has it, but for the first of all, which has none.
    pub(crate) fn since(self) -> Version {
        match self {
            Self::AiToken | Self::Wallet | Self::Session | Self::Decoy => Version::V4,
            Self::Keyboard | Self::Screen | Self::Clipboard => Version::V3,
            _ => Version::V2,
        }
    }

    /// Its name, as written in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::SshKey => "ssh_key",
            Self::Keyring => "keyring",
            Self::GpgKey => "gpg_key",
            Self::PackageToken => "package_token",
            Self::GitToken => "git_token",
            Self::ServerKey => "server_key",
            Self::Camera => "camera",
            Self::Microphone => "microphone",
            Self::Keyboard => "keyboard",
            Self::Screen => "screen",
            Self::Clipboard => "clipboard",
            Self::AiToken => "ai_token",
            Self::Wallet => "wallet",
            Self::Session => "session",
            Self::Decoy => "decoy",
        }
    }
}

/// The container an actor runs in.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Container {
    /// Container identifier.
    pub id: ContainerId,
}

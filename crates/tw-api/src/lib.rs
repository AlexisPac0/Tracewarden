//! `tw-api`: the format of `tw-core`'s local API (ADR 0010), shared by `tw-core` and the
//! interfaces that talk to it.
//!
//! A connection carries one exchange. The client sends [`PREAMBLE`] and one request frame;
//! `tw-core` answers with one response frame and closes. A frame is a `u32` length,
//! little-endian, then JSON, the same frames as the sensor socket: the length is checked before
//! anything is allocated, through `tw_schema::framing`.
//!
//! Requests are decoded strictly, since `tw-core` reads them from local users: one known form,
//! unknown fields refused. Responses accept fields they do not know, so an older client still
//! reads a newer `tw-core`.
//!
//! ```
//! use std::io::Cursor;
//! use tw_api::{Request, Response};
//!
//! let mut sent = Vec::new();
//! tw_api::write_request(&mut sent, &Request::Status)?;
//! assert_eq!(tw_api::read_request(&mut Cursor::new(sent))?, Request::Status);
//!
//! let mut answer = Vec::new();
//! tw_api::write_response(&mut answer, &Response::Error("not yet".to_owned()))?;
//! assert_eq!(
//!     tw_api::read_response(&mut Cursor::new(answer))?,
//!     Response::Error("not yet".to_owned())
//! );
//! # Ok::<(), tw_api::ApiError>(())
//! ```

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tw_schema::alert::Value;
use tw_schema::approval::{Approval, Approvals};
use tw_schema::framing::{self, FrameError};
use tw_schema::{FilePath, JsonError, RawText, Timestamp};

/// First bytes of every connection: `TWLOCAL` and the protocol version, 1.
pub const PREAMBLE: [u8; 8] = *b"TWLOCAL\x01";

/// Largest request accepted, in bytes of JSON.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024;

/// Largest response accepted, in bytes of JSON.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Default path of the API socket.
pub const DEFAULT_SOCKET: &str = tw_os::places::API_SOCKET;

/// Largest reason `tw-core` writes in the [`disabled_marker`]; readers read no more.
pub const MAX_DISABLED_REASON_BYTES: usize = 1024;

/// Where `tw-core` writes why its API is disabled, next to the socket `socket`: a short text
/// of at most [`MAX_DISABLED_REASON_BYTES`], present only while the API is disabled. `tw-core`
/// holds an exclusive `flock` on it while it runs: a file without one was left by a crash.
#[must_use]
pub fn disabled_marker(socket: &Path) -> PathBuf {
    let mut name = socket.as_os_str().to_owned();
    name.push(".disabled");
    PathBuf::from(name)
}

/// Why a request or response was refused. Messages never carry raw input, so they are safe to
/// log and to print.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApiError {
    /// Reading or writing failed.
    #[error("I/O failed: {0}")]
    Io(#[from] io::Error),
    /// The connection did not start with [`PREAMBLE`].
    #[error("the connection did not start with the TWLOCAL1 preamble")]
    BadPreamble,
    /// A frame declared a length of zero.
    #[error("an empty frame")]
    Empty,
    /// A frame declared a length above its maximum.
    #[error("a frame larger than allowed")]
    Oversized,
    /// The stream ended inside, or before, the frame.
    #[error("the stream ended before a whole frame")]
    Truncated,
    /// The JSON is malformed or not a known request or response.
    #[error("invalid message: {0}")]
    Invalid(JsonError),
    /// The connection closed without a response: `tw-core` refused the client.
    #[error("the connection closed without an answer")]
    NoAnswer,
}

impl From<FrameError> for ApiError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Io(error) => Self::Io(error),
            FrameError::BadPreamble => Self::BadPreamble,
            FrameError::Empty => Self::Empty,
            FrameError::Oversized { .. } => Self::Oversized,
            FrameError::Invalid(error) => Self::Invalid(error),
            // `Truncated`, and any kind added later.
            _ => Self::Truncated,
        }
    }
}

/// What a client asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request {
    /// The daemon's state: versions, counters, journal.
    Status,
    /// The alerts and the activity of the last days (ADR 0026).
    History,
    /// To cut the network of this machine, now. Nothing here gives it back (ADR 0051).
    CutNetwork,
    /// To stop the process that an alert is about, and what it started: the number of the alert, which is all that can be named (ADR 0061).
    Stop(u64),
    /// What happened around an alert: who started what, and what each did (ADR 0062). The number of the alert.
    Story(u64),
}

/// The JSON form of a request: `{"request":"status"}`, `{"request":"history"}`, `{"request":"cut_network"}`, `{"request":{"stop":812}}` or
/// `{"request":{"story":812}}`, nothing else.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestEnvelope {
    request: RequestKind,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RequestKind {
    Status,
    History,
    CutNetwork,
    Stop(u64),
    Story(u64),
}

/// What `tw-core` answers: `{"status":{...}}`, `{"history":{...}}`, `{"network":"cut"}`, `{"stopped":{...}}`, `{"story":{...}}` or `{"error":"..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Response {
    /// The answer to [`Request::Status`]. Boxed: it is far larger than an error.
    Status(Box<Status>),
    /// The answer to [`Request::History`].
    History(History),
    /// The answer to [`Request::CutNetwork`]: how the network is after it, as in [`NetworkStatus::state`].
    Network(String),
    /// The answer to [`Request::Stop`]: what was done.
    Stopped(StoppedStatus),
    /// The answer to [`Request::Story`]: `None` if nothing is known of this alert any more, or if it is about no program.
    Story(Option<Box<Story>>),
    /// The request was understood but could not be served.
    Error(String),
}

/// What happened lately, kept when `tw-core` restarts (ADR 0026).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    /// The alerts, the latest first: as many as fit in the answer.
    pub alerts: Vec<AlertStatus>,
    /// How many older ones are kept.
    pub alerts_more: u64,
    /// The activity, the oldest first. A slice where nothing happened is left out.
    pub activity: Vec<Activity>,
}

/// How many events came in one slice of [`Activity::SECONDS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    /// When the slice begins.
    pub from: Timestamp,
    /// Logins, failed or not.
    #[serde(default)]
    pub logins: u32,
    /// Programs that started, and what they did: secrets they opened, rights they got.
    #[serde(default)]
    pub programs: u32,
    /// Files that matter and changed.
    #[serde(default)]
    pub files: u32,
    /// Ports opened, requests to web servers.
    #[serde(default)]
    pub network: u32,
    /// Devices plugged in or out, webcams and microphones opened.
    #[serde(default)]
    pub devices: u32,
}

impl Activity {
    /// How long a slice lasts.
    pub const SECONDS: i64 = 600;
}

/// The daemon's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Version of `tw-core`.
    pub version: String,
    /// When `tw-core` started.
    pub started_at: Timestamp,
    /// Seconds since then.
    pub uptime_secs: u64,
    /// The sensor's connections.
    pub sensor: SensorStatus,
    /// The event bus.
    pub bus: BusStatus,
    /// The sensor socket's listener.
    pub listener: ListenerStatus,
    /// What was read of the log records about logins. Absent from older `tw-core` versions, read
    /// as zeros.
    #[serde(default)]
    pub logins: LoginsStatus,
    /// What was read of the logs of web servers. Absent from older `tw-core` versions, read as zeros.
    #[serde(default)]
    pub web: WebStatus,
    /// The event journal.
    pub journal: JournalStatus,
    /// The detection rules. Absent from older `tw-core` versions, read as none.
    #[serde(default)]
    pub rules: RulesStatus,
    /// What this machine is said to be. Absent from older `tw-core` versions, read as empty.
    #[serde(default)]
    pub profile: ProfileStatus,
    /// The alerts. Absent from older `tw-core` versions, read as none.
    #[serde(default)]
    pub alerts: AlertsStatus,
    /// The bans. Absent from older `tw-core` versions, read as none.
    #[serde(default)]
    pub bans: BansStatus,
    /// What was paused. Absent from older `tw-core` versions, read as nothing.
    #[serde(default)]
    pub pauses: PausesStatus,
    /// Whether the network is cut. Absent from older `tw-core` versions, read as empty.
    #[serde(default)]
    pub network: NetworkStatus,
    /// What is plugged in. Absent from older `tw-core` versions, read as nothing.
    #[serde(default)]
    pub devices: DevicesStatus,
    /// What the owner said is normal. Absent from older `tw-core` versions, read as nothing.
    #[serde(default)]
    pub approvals: ApprovalsStatus,
}

/// The profile, and what it changes (ADR 0043).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileStatus {
    /// `pc`, `server` or `lab`; empty if it is not known.
    pub name: String,
    /// The rules whose severity is not the one of their file, by ID: as many as fit in the answer.
    pub changes: Vec<SeverityStatus>,
    /// How many more there are.
    pub changes_more: u64,
    /// The rules that the owner names in the configuration and that are not loaded: as many as fit.
    pub unknown: Vec<String>,
}

/// A rule whose severity is not the one of its file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityStatus {
    /// The rule's catalogue ID.
    pub rule: String,
    /// What it is about, in one line.
    pub title: String,
    /// The severity in its file.
    pub from: String,
    /// The one it has.
    pub to: String,
    /// Whether the owner chose it, and not the profile.
    pub own: bool,
}

/// The detection rules, loaded once when `tw-core` started (ADR 0013).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesStatus {
    /// How many are loaded.
    pub loaded: u64,
    /// The rules, those that raised most alerts first: as many as fit in the answer.
    pub rules: Vec<RuleStatus>,
    /// How many more are loaded.
    pub rules_more: u64,
    /// Folders and files refused: as many as fit in the answer.
    pub refused: Vec<RefusedRule>,
    /// How many more were refused.
    pub refused_more: u64,
}

/// One rule, and what happened to it since `tw-core` started. At most a second old.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleStatus {
    /// Its catalogue ID.
    pub id: String,
    /// SHA-256 of its file, in lowercase hexadecimal.
    pub sha256: String,
    /// Alerts raised.
    pub alerts: u64,
    /// Alerts the rate limits held back.
    pub held_back: u64,
    /// Keys (sources, users...) it tracks now.
    pub keys: u64,
    /// Events left out: dated too far ahead of `tw-core`'s clock.
    pub ahead: u64,
    /// Events left out: more than an hour old.
    pub too_old: u64,
    /// Events left out: too late for their key's window.
    pub late: u64,
    /// Keys dropped for lack of room, in total.
    pub evicted: u64,
    /// Keys reset because the clock stepped back.
    pub clock_reset: u64,
}

/// A folder or file of the rules tree that was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedRule {
    /// The folder or file, under the rules folder; in full if it is outside.
    pub file: RawText,
    /// Why.
    pub reason: String,
}

/// The alerts since `tw-core` started.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertsStatus {
    /// Written to the journal.
    pub written: u64,
    /// Waiting for the journal, which could not take them.
    pub pending: u64,
    /// Lost: only in `tw-core`'s log.
    pub lost: u64,
    /// The latest written, newest first: at most 20, as many as fit in the answer.
    pub latest: Vec<AlertStatus>,
}

/// An alert in short; the journal holds all of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertStatus {
    /// Sequence number of its journal record.
    pub seq: u64,
    /// When it was raised.
    pub time: Timestamp,
    /// Catalogue ID: the rule's, or a TW-SELF one.
    pub feature: String,
    /// `info` to `critical`.
    pub severity: String,
    /// What it is about.
    pub title: String,
    /// The key a rule fired for, field by field.
    pub key: Vec<ShownValue>,
    /// Events counted by a detection, or alerts held back; `None` for another alert.
    pub count: Option<u64>,
    /// Whether the key had fired before in the same burst.
    pub repeat: bool,
    /// Some of the values a detection collected, or of the keys held back.
    pub values: Vec<ShownValue>,
    /// How many more there were.
    pub values_more: u64,
    /// What an alert that is not a detection says, in one line; may be empty.
    pub note: String,
    /// What the owner can say is normal, if the alert is about something that can be (ADR 0049). Absent from older `tw-core` versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<AskedStatus>,
    /// The process that it is about, when one can be stopped from it (ADR 0061). Absent from older `tw-core` versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessStatus>,
}

/// The process that an alert is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessStatus {
    /// Its number, which may be that of another one since.
    pub pid: u32,
    /// When it was seen: one that started later is another one.
    pub seen: Timestamp,
    /// Its program, if its path can be shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<FilePath>,
}

/// What was done about the process of an alert (ADR 0061).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoppedStatus {
    /// `paused`; `ended`, on Windows; `shut_out`: it goes on without the network, as it is a service that lets someone control this machine. Or why nothing was done:
    /// `not_yours`, root can; `gone` or `another`: it is over; `system`, `vital` or `desktop`: it is spared; `too_many`; `failed`; `no_actor`: `tw-act` is not there;
    /// `no_alert`: there is none with this number; `no_process`: it is about none that is known.
    pub state: String,
    /// The process; 0 if there is none.
    pub pid: u32,
    /// Its program, if it is known.
    #[serde(default)]
    pub program: Option<FilePath>,
    /// How many of those that it started were stopped too.
    #[serde(default)]
    pub others: u32,
    /// How many of those go on, as they belong to someone else: root can stop them.
    #[serde(default)]
    pub left: u32,
    /// How many connections were closed.
    #[serde(default)]
    pub closed: u32,
    /// Whether one or more of their programs were shut out of the network, on Windows.
    #[serde(default)]
    pub shut_out: bool,
}

impl StoppedStatus {
    /// Whether something was stopped.
    #[must_use]
    pub fn is_done(&self) -> bool {
        matches!(&*self.state, "paused" | "ended" | "shut_out")
    }

    /// Whether an administrator could do more.
    #[must_use]
    pub fn needs_admin(&self) -> bool {
        self.state == "not_yours" || self.left > 0
    }
}

/// What happened around an alert (TW-ENG-007, ADR 0062): the program that it is about, who started it, what they started and what each did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Story {
    /// The number of the alert.
    pub alert: u64,
    /// The programs, the first that started before the others: as many as fit in the answer.
    pub programs: Vec<StoryProgram>,
    /// How many more there were.
    #[serde(default)]
    pub programs_more: u64,
    /// What they did, in the order it began: as much as fits.
    pub steps: Vec<StoryStep>,
    /// How much more they did.
    #[serde(default)]
    pub steps_more: u64,
}

/// A program of a story.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoryProgram {
    /// Its number in the story.
    pub id: u32,
    /// Which one started it, by its number in the story.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<u32>,
    /// Its process.
    pub pid: u32,
    /// When it started; `None` if it ran before Tracewarden looked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
    /// Who runs it, if it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// The program. Escape it.
    pub program: String,
    /// What it runs, if it is an interpreter. Escape it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    /// What it was asked, cut if it was long. Someone else chose it: escape it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    /// What it is, if people open other programs from it: `terminal`, `browser`, `desktop`... The story begins under it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opener: Option<String>,
    /// Whether it is the one that the alert is about.
    #[serde(default)]
    pub is_alerted: bool,
}

/// Something that a program of a story did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoryStep {
    /// When, or when it first did.
    pub at: Timestamp,
    /// Which program, by its number in the story. `None` if nobody saw who: it happened at the same time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<u32>,
    /// `came`: from where it was downloaded; `read`: a secret; `used`: the webcam, the keyboard or the like; `encrypted`: files; `went`: to another machine; `waits`: for others; `controls`: this
    /// machine, for someone elsewhere; `changed`: the system; `file`: one that matters; `extension`: of a browser; `skill`: of an assistant, that looks like a trap; `device`: something was plugged in;
    /// `alert`: Tracewarden told it; `stopped`: Tracewarden stopped it.
    pub what: String,
    /// Which one, as the schema names it: `ssh_key`, `203.0.113.7:443`, `firewall_off`, the feature of an alert. Escape it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub which: String,
    /// What it is about, if that has a name: a file, a service, an extension, the title of an alert. Escape it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// How many times.
    #[serde(default = "once")]
    pub times: u32,
}

fn once() -> u32 {
    1
}

/// What an alert is about, for whoever says that it is normal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskedStatus {
    /// What it would be allowed to do: one of the names of [`tw_schema::approval::Right`].
    pub right: String,
    /// The program.
    pub program: FilePath,
    /// The script that it runs, if it is an interpreter.
    pub script: Option<FilePath>,
    /// The tool, if it lets someone elsewhere control this machine (ADR 0052): it is approved by its name.
    #[serde(default)]
    pub tool: Option<String>,
    /// Why it cannot be approved from here: `interpreter`, `tool`, `script`, `place` or `follows`. `None` if it can.
    pub refused: Option<String>,
    /// Whether it was approved, and the file is another one since.
    pub changed: bool,
}

/// What the owner said is normal (ADR 0049).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalsStatus {
    /// The approvals, the latest first: as many as fit in the answer.
    pub list: Vec<ApprovalStatus>,
    /// How many more there are.
    pub more: u64,
    /// Why nothing is approved although there is a file; empty if all is well.
    pub trouble: String,
}

impl From<&Approvals> for ApprovalsStatus {
    fn from(approvals: &Approvals) -> Self {
        Self {
            list: approvals.0.iter().rev().map(ApprovalStatus::from).collect(),
            ..Self::default()
        }
    }
}

/// One approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalStatus {
    /// Its number, to take it back.
    pub id: String,
    /// What it is for: one of the names of [`tw_schema::approval::Right`].
    pub right: String,
    /// The program.
    pub program: FilePath,
    /// The script, if it is about one.
    pub script: Option<FilePath>,
    /// The tool, if it is about one: `program` is then where it was.
    #[serde(default)]
    pub tool: Option<String>,
    /// When it was given.
    pub at: Timestamp,
    /// Whether it ends when the file changes. Otherwise only an administrator can change it.
    pub sealed: bool,
}

impl From<&Approval> for ApprovalStatus {
    fn from(approval: &Approval) -> Self {
        Self {
            id: approval.id.to_string(),
            right: approval.right.as_str().to_owned(),
            program: approval.program.path.clone(),
            script: approval.script.as_ref().map(|script| script.path.clone()),
            tool: approval.tool.as_ref().map(ToString::to_string),
            at: approval.at,
            sealed: approval.is_sealed(),
        }
    }
}

/// A value of an alert, cut for display. Usernames among them are chosen by attackers: escape
/// them before printing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShownValue {
    /// The field, as named in the rule.
    pub field: String,
    /// The value.
    pub value: Value,
    /// Whether it was longer and cut.
    pub cut: bool,
}

/// Whom `tw-core` would have banned (ADR 0019).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BansStatus {
    /// `simulate`: nobody is blocked; `off`. Empty from an older `tw-core`, which bans nobody.
    pub mode: String,
    /// Bans that last now.
    pub active: u64,
    /// Bans since `tw-core` started.
    pub total: u64,
    /// Addresses remembered, those of before included.
    pub remembered: u64,
    /// Those that last, then the others, the latest first: as many as fit in the answer.
    pub latest: Vec<BanStatus>,
    /// How many times an address was spared since `tw-core` started.
    pub spared: u64,
    /// The addresses spared last, the latest first: as many as fit in the answer.
    pub latest_spared: Vec<SparedStatus>,
}

/// The last ban of an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanStatus {
    /// The address, or the /64 network of an IPv6 one.
    pub address: String,
    /// The rule that fired for it.
    pub rule: String,
    /// When it began.
    pub since: Timestamp,
    /// When it ends.
    pub until: Timestamp,
    /// Whether it lasts.
    pub active: bool,
    /// Which ban of this address it is, from 1.
    pub times: u32,
    /// Events from the address while it lasted: a real ban would have stopped them.
    pub events: u64,
    /// Logins that worked, among them: someone a real ban would have locked out, or an intruder.
    pub logins: u64,
}

/// An address that was not banned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparedStatus {
    /// The address, or the /64 network of an IPv6 one.
    pub address: String,
    /// The rule that fired for it last.
    pub rule: String,
    /// Why it was spared.
    pub reason: String,
}

/// The programs that `tw-core` had paused, or would have (ADR 0030, ADR 0050).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PausesStatus {
    /// For ransomware: `simulate`: nothing is paused; `pause`, or `end` on Windows; `off`. Empty from an older `tw-core`, which pauses nothing.
    pub mode: String,
    /// The same for the thieves of passwords. Empty from an older `tw-core`, which does not stop them.
    #[serde(default)]
    pub theft: String,
    /// The same for the tools that let someone elsewhere control this machine (ADR 0052). Empty from an older `tw-core`, which does not stop them.
    #[serde(default)]
    pub control: String,
    /// Whether `tw-act` is there: without it, nothing can be paused.
    pub connected: bool,
    /// How many were paused, or would have been, since `tw-core` started.
    pub total: u64,
    /// The last processes looked at, those spared included, the latest first: as many as fit in the answer.
    pub latest: Vec<PauseStatus>,
    /// What is stopped by itself once its owner chose it (ADR 0066). Empty from an older `tw-core`.
    #[serde(default)]
    pub threats: Vec<ThreatStatus>,
    /// Why the choice of the owner cannot be read; empty if it can.
    #[serde(default)]
    pub trouble: String,
}

/// What is done about programs that encrypt files, or that take passwords away (ADR 0066).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatStatus {
    /// `ransomware` or `theft`, as in the configuration.
    pub threat: String,
    /// Whether the configuration says its mode: nothing else then changes it.
    pub is_written: bool,
    /// Since when it is stopped for real, if the owner chose it.
    pub real_since: Option<Timestamp>,
    /// How the simulation goes, while nothing is stopped.
    pub trial: Option<TrialStatus>,
}

/// How a simulation goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialStatus {
    /// When it began.
    pub since: Timestamp,
    /// How many days this machine was on and nothing would have been stopped, since the start or the last one that would.
    pub quiet_days: u32,
    /// How many are advised before anything is stopped for real.
    pub advised: u32,
    /// How many programs would have been stopped.
    pub would: u32,
    /// The last one.
    pub last: Option<LastStop>,
}

impl TrialStatus {
    /// Whether it went on for long enough.
    #[must_use]
    pub fn is_enough(&self) -> bool {
        self.quiet_days >= self.advised
    }
}

/// A program that would have been stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastStop {
    /// When.
    pub time: Timestamp,
    /// Its path.
    pub exe: FilePath,
}

/// A process that `tw-act` was asked to pause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseStatus {
    /// When.
    pub time: Timestamp,
    /// The process.
    pub pid: u32,
    /// Who runs it.
    pub uid: u32,
    /// Its program, if it was still there.
    pub exe: Option<FilePath>,
    /// `writer`: it turned files to noise; `parent`: it started what did; `sender`: it went to the Internet once a secret was read; `reader`: it read
    /// the secret; `controller`: it lets someone elsewhere control this machine; `named`: its owner had it stopped, from an alert.
    pub role: String,
    /// The rule that fired.
    pub rule: String,
    /// Whether it was paused.
    pub paused: bool,
    /// What was done, or why it was not, in a few words.
    pub outcome: String,
    /// How many of its connections were closed, or would have been.
    #[serde(default)]
    pub closed: u32,
    /// Whether its program was shut out of the network, on Windows: it still is, until its owner lets it in.
    #[serde(default)]
    pub shut_out: bool,
    /// The name of the tool, if it lets someone elsewhere control this machine.
    #[serde(default)]
    pub tool: Option<String>,
    /// The alert that its owner had it stopped from (ADR 0061).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<u64>,
    /// How many of those that it started were stopped with it.
    #[serde(default)]
    pub others: u32,
}

/// Whether the network of this machine is cut (ADR 0051).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkStatus {
    /// `open`; `cut`; `no_firewall`: there is nothing here to cut it with; `failed`: the system refused; `unknown`: `tw-act` did not say. Empty from an
    /// older `tw-core`, which cannot cut it.
    pub state: String,
    /// Since when it is cut, or when it was first seen to be.
    pub since: Option<Timestamp>,
    /// Who asked for it, when it is known.
    pub uid: Option<u32>,
}

/// What is plugged into USB now (ADR 0020).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicesStatus {
    /// `on`; `off`: nobody looks; `failed`: `tw-core` cannot, and its log says why. Empty from an older
    /// `tw-core`, which does not look.
    pub mode: String,
    /// How many devices were seen on this machine, those unplugged since included.
    pub known: u64,
    /// Those plugged in, by port: as many as fit in the answer.
    pub present: Vec<DeviceStatus>,
    /// How many more are plugged in.
    pub present_more: u64,
}

/// A device that is plugged in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStatus {
    /// Where, as the kernel names it.
    pub port: String,
    /// The number of its vendor, in hexadecimal.
    pub vendor_id: String,
    /// The number of its model, in hexadecimal.
    pub product_id: String,
    /// The name of its vendor, if it says one: its first bytes.
    pub vendor: Option<RawText>,
    /// The name of the model, if it says one: its first bytes.
    pub product: Option<RawText>,
    /// What it can do, such as `keyboard`.
    pub kinds: Vec<String>,
    /// Whether it had never been seen able to do this when it was plugged in.
    pub new: bool,
    /// When it was plugged in; `None` if it was there when `tw-core` started.
    pub since: Option<Timestamp>,
}

/// The sensor's connections; none means no sensor is connected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorStatus {
    /// Open connections, oldest first.
    pub connections: Vec<SensorConnection>,
}

/// One open sensor connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorConnection {
    /// The sensor's pid, as the kernel reported it at connect (0 if outside our pid namespace).
    pub pid: u32,
    /// When it connected.
    pub since: Timestamp,
}

/// Bus counters, totals and per subscriber.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusStatus {
    /// Events published.
    pub published: u64,
    /// Events placed in a subscriber's queue, summed over subscribers.
    pub delivered: u64,
    /// Events a subscriber missed, summed over subscribers.
    pub dropped: u64,
    /// Each subscriber.
    pub subscribers: Vec<SubscriberStatus>,
}

/// One bus subscriber's counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriberStatus {
    /// Its name.
    pub name: String,
    /// Events placed in its queue.
    pub delivered: u64,
    /// Events it missed.
    pub dropped: u64,
}

/// The sensor socket's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerStatus {
    /// Connections accepted from the allowed uid.
    pub accepted: u64,
    /// Connections refused: another uid, or unreadable credentials.
    pub refused_peer: u64,
    /// Connections refused because too many were open.
    pub refused_busy: u64,
    /// Events decoded and published.
    pub events: u64,
    /// Connections the sensor closed cleanly.
    pub closed_clean: u64,
    /// Connections closed for a bad preamble.
    pub bad_preamble: u64,
    /// Connections closed for an empty frame.
    pub empty: u64,
    /// Connections closed for an oversized frame.
    pub oversized: u64,
    /// Connections closed for a truncated frame.
    pub truncated: u64,
    /// Connections closed for an invalid event.
    pub invalid: u64,
    /// Connections closed, and accepts failed, on an I/O error.
    pub io_errors: u64,
    /// Connections whose remaining frames were not all read when `tw-core` stopped. Absent
    /// from older `tw-core` versions, read as 0.
    #[serde(default)]
    pub cut_at_shutdown: u64,
}

/// What `tw-core` read of the log records the sensor sent, since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginsStatus {
    /// Login attempts found, failed or not: one record may report several.
    pub attempts: u64,
    /// Records of the programs that check logins, about something else.
    pub ignored: u64,
    /// Records refused because of who wrote them: anyone can log any text.
    pub untrusted: u64,
    /// Records that are not what journald writes.
    pub malformed: u64,
}

/// What `tw-core` read of the access logs of web servers (ADR 0018).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebStatus {
    /// Requests read, whatever became of them.
    pub requests: u64,
    /// Those kept as events: refused, or looking like an attack.
    pub kept: u64,
    /// Those that would have been kept, past what one minute may hold.
    pub held_back: u64,
    /// Lines that are not of a known format.
    pub unreadable: u64,
}

/// The journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalStatus {
    /// The last record written, if any.
    pub head: Option<JournalHead>,
    /// Number of segment files.
    pub segments: u64,
    /// What `tw-core` found when it opened the journal.
    pub last_open: LastOpen,
}

/// The last record of the journal: what an anchor kept elsewhere records (ADR 0008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalHead {
    /// Its sequence number.
    pub seq: u64,
    /// Its SHA-256 hash, in lowercase hexadecimal.
    pub hash: String,
}

/// What `tw-core` found when it opened the journal at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[non_exhaustive]
pub enum LastOpen {
    /// Nothing to repair.
    Clean,
    /// Torn ends left by crashes were cut.
    CrashCut {
        /// How many.
        crashes: u32,
    },
    /// The newest segment was tampered with; the chain was quarantined and a new one started.
    Quarantined {
        /// Torn ends cut as well.
        crashes: u32,
    },
}

/// Sends [`PREAMBLE`] and `request`.
///
/// # Errors
///
/// Fails if writing fails.
pub fn write_request(writer: &mut impl Write, request: &Request) -> Result<(), ApiError> {
    let envelope = RequestEnvelope {
        request: match request {
            Request::Status => RequestKind::Status,
            Request::History => RequestKind::History,
            Request::CutNetwork => RequestKind::CutNetwork,
            Request::Stop(alert) => RequestKind::Stop(*alert),
            Request::Story(alert) => RequestKind::Story(*alert),
        },
    };
    let json = serde_json::to_vec(&envelope).map_err(|error| ApiError::Invalid(error.into()))?;
    let mut bytes = PREAMBLE.to_vec();
    bytes.extend(framing::encode_payload(&json, MAX_REQUEST_BYTES)?);
    writer.write_all(&bytes)?;
    Ok(())
}

/// Reads the preamble and one request, strictly.
///
/// # Errors
///
/// Each malformed input has its own [`ApiError`]; the connection must then be closed.
pub fn read_request(reader: &mut impl Read) -> Result<Request, ApiError> {
    framing::expect_preamble(reader, &PREAMBLE)?;
    let json = framing::read_payload(reader, MAX_REQUEST_BYTES)?.ok_or(ApiError::Truncated)?;
    let envelope: RequestEnvelope =
        serde_json::from_slice(&json).map_err(|error| ApiError::Invalid(error.into()))?;
    Ok(match envelope.request {
        RequestKind::Status => Request::Status,
        RequestKind::History => Request::History,
        RequestKind::CutNetwork => Request::CutNetwork,
        RequestKind::Stop(alert) => Request::Stop(alert),
        RequestKind::Story(alert) => Request::Story(alert),
    })
}

/// Sends `response`.
///
/// # Errors
///
/// Fails if writing fails, or if the response is larger than [`MAX_RESPONSE_BYTES`].
pub fn write_response(writer: &mut impl Write, response: &Response) -> Result<(), ApiError> {
    let json = serde_json::to_vec(response).map_err(|error| ApiError::Invalid(error.into()))?;
    writer.write_all(&framing::encode_payload(&json, MAX_RESPONSE_BYTES)?)?;
    Ok(())
}

/// Reads one response.
///
/// # Errors
///
/// [`ApiError::NoAnswer`] if the connection closes first; otherwise each malformed input has
/// its own [`ApiError`].
pub fn read_response(reader: &mut impl Read) -> Result<Response, ApiError> {
    let json = framing::read_payload(reader, MAX_RESPONSE_BYTES)?.ok_or(ApiError::NoAnswer)?;
    serde_json::from_slice(&json).map_err(|error| ApiError::Invalid(error.into()))
}

//! What the page receives.
//!
//! Text here was partly written by attackers: names of files, of users, of USB sticks. It is escaped as on the command
//! line, so nothing hides or turns around what is next to it. The page then only has to show it as text.

use serde::Serialize;
use tw_api::{
    Activity, AlertStatus, DeviceStatus, History, ProfileStatus, SeverityStatus, ShownValue, Status,
};
use tw_audit::{Finding, OpenPort, Outcome, Report};
use tw_cli::capture::{Now, User};
use tw_cli::learn::{Language, Sheet};
use tw_cli::status::StatusError;
use tw_schema::Timestamp;
use tw_schema::alert::Value;
use tw_schema::escape::escaped;

/// Why `tw-core` could not be asked.
#[derive(Debug, Serialize)]
pub struct Failure {
    /// What to tell the user to do.
    kind: Trouble,
    /// The message of the command line.
    message: String,
}

/// The troubles a user can do something about, and the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Trouble {
    /// `tw-core` does not run.
    NotRunning,
    /// This user is not in its group.
    NotAllowed,
    /// Anything else.
    Other,
}

impl From<StatusError> for Failure {
    fn from(error: StatusError) -> Self {
        let kind = match error {
            StatusError::NotRunning { .. } => Trouble::NotRunning,
            StatusError::PermissionDenied { .. } | StatusError::Refused => Trouble::NotAllowed,
            _ => Trouble::Other,
        };
        Self {
            kind,
            message: error.to_string(),
        }
    }
}

/// What `tw-core` knows. Times are in milliseconds since 1970, as the page counts them.
#[derive(Debug, Serialize)]
pub struct State {
    uptime_secs: u64,
    /// Whether the sensor is connected. Otherwise nothing new is seen.
    sensor: bool,
    /// The latest first.
    alerts: Vec<Alert>,
    /// How many older ones are kept, but are not here.
    alerts_more: u64,
    activity: Vec<Slice>,
    /// How long each of them lasts.
    slice_ms: i64,
    /// Whether anyone looks at the USB devices.
    usb: bool,
    devices: Vec<Device>,
    devices_more: u64,
    profile: Profile,
}

impl State {
    /// From the two answers of `tw-core`.
    pub fn new(status: &Status, history: &History) -> Self {
        Self {
            uptime_secs: status.uptime_secs,
            sensor: !status.sensor.connections.is_empty(),
            alerts: history.alerts.iter().map(Alert::from).collect(),
            alerts_more: history.alerts_more,
            activity: history.activity.iter().map(Slice::from).collect(),
            slice_ms: Activity::SECONDS * 1000,
            usb: status.devices.mode == "on",
            devices: status.devices.present.iter().map(Device::from).collect(),
            devices_more: status.devices.present_more,
            profile: Profile::from(&status.profile),
        }
    }
}

/// What this machine is said to be (ADR 0043).
#[derive(Debug, Serialize)]
struct Profile {
    /// `pc`, `server` or `lab`; empty if `tw-core` does not say it.
    name: String,
    /// The rules that are more or less serious here than their file says.
    changes: Vec<Change>,
    changes_more: u64,
}

/// A rule that is more or less serious here.
#[derive(Debug, Serialize)]
struct Change {
    feature: String,
    title: String,
    from: String,
    to: String,
    /// Whether the owner chose it, and not the profile.
    own: bool,
}

impl From<&ProfileStatus> for Profile {
    fn from(profile: &ProfileStatus) -> Self {
        Self {
            name: safe(&profile.name),
            changes: profile.changes.iter().map(Change::from).collect(),
            changes_more: profile.changes_more,
        }
    }
}

impl From<&SeverityStatus> for Change {
    fn from(changed: &SeverityStatus) -> Self {
        Self {
            feature: safe(&changed.rule),
            title: safe(&changed.title),
            from: safe(&changed.from),
            to: safe(&changed.to),
            own: changed.own,
        }
    }
}

/// An alert.
#[derive(Debug, Serialize)]
struct Alert {
    seq: u64,
    time: i64,
    feature: String,
    severity: String,
    title: String,
    /// What it is about, then what it gathered.
    facts: Vec<Fact>,
    /// How many more values it gathered.
    facts_more: u64,
    count: Option<u64>,
    /// Whether it had already been raised for the same thing.
    repeat: bool,
    note: String,
}

impl From<&AlertStatus> for Alert {
    fn from(alert: &AlertStatus) -> Self {
        Self {
            seq: alert.seq,
            time: millis(alert.time),
            feature: safe(&alert.feature),
            severity: safe(&alert.severity),
            title: safe(&alert.title),
            facts: alert
                .key
                .iter()
                .chain(&alert.values)
                .map(Fact::from)
                .collect(),
            facts_more: alert.values_more,
            count: alert.count,
            repeat: alert.repeat,
            note: safe(&alert.note),
        }
    }
}

/// A field and its value.
#[derive(Debug, Serialize)]
struct Fact {
    field: String,
    /// `None` if the event does not have the field.
    value: Option<String>,
}

impl From<&ShownValue> for Fact {
    fn from(shown: &ShownValue) -> Self {
        let value = match &shown.value {
            Value::Absent => None,
            Value::Text(text) => Some(safe(text.as_bytes())),
            Value::Integer(number) => Some(number.to_string()),
            Value::Ip(ip) => Some(ip.to_string()),
            Value::Ipv6Network(network) => Some(format!("{network}/64")),
        };
        Self {
            field: safe(&shown.field),
            value: value.map(|value| if shown.cut { value + "…" } else { value }),
        }
    }
}

/// How much happened from `at`.
#[derive(Debug, Serialize)]
struct Slice {
    at: i64,
    logins: u32,
    programs: u32,
    files: u32,
    network: u32,
    devices: u32,
}

impl From<&Activity> for Slice {
    fn from(slice: &Activity) -> Self {
        Self {
            at: millis(slice.from),
            logins: slice.logins,
            programs: slice.programs,
            files: slice.files,
            network: slice.network,
            devices: slice.devices,
        }
    }
}

/// A USB device that is plugged in.
#[derive(Debug, Serialize)]
struct Device {
    /// What it says it is, or its two numbers.
    name: String,
    kinds: Vec<String>,
    /// Whether it was unknown when it was plugged in.
    new: bool,
    since: Option<i64>,
}

impl From<&DeviceStatus> for Device {
    fn from(device: &DeviceStatus) -> Self {
        let names = [&device.vendor, &device.product];
        let names: Vec<_> = names.iter().filter_map(|name| name.as_ref()).collect();
        let names: Vec<_> = names.iter().map(|name| safe(name.as_bytes())).collect();
        let name = if names.is_empty() {
            format!("{}:{}", safe(&device.vendor_id), safe(&device.product_id))
        } else {
            names.join(" ")
        };
        Self {
            name,
            kinds: device.kinds.iter().map(safe).collect(),
            new: device.new,
            since: device.since.map(millis),
        }
    }
}

/// What this machine does now, or why it is not known.
#[derive(Debug, Serialize)]
pub struct MachineView {
    /// Who uses the webcam and the microphone, and on Linux who records the screen.
    pub capture: Result<Capture, String>,
    /// Who waits for connections.
    pub ports: Result<Vec<Port>, String>,
}

/// Who uses the webcam and the microphone, and who records the screen.
#[derive(Debug, Serialize)]
pub struct Capture {
    users: Vec<CaptureUser>,
    /// Whether those that go through PipeWire are missing.
    partial: bool,
}

#[derive(Debug, Serialize)]
struct CaptureUser {
    device: &'static str,
    program: String,
    expected: bool,
}

impl From<Now> for Capture {
    fn from(now: Now) -> Self {
        Self {
            users: now.users.iter().map(CaptureUser::from).collect(),
            partial: now.pipewire.is_some(),
        }
    }
}

impl From<&User> for CaptureUser {
    fn from(user: &User) -> Self {
        Self {
            device: user.device,
            program: safe(&user.program),
            expected: user.expected,
        }
    }
}

/// A port that waits for connections.
#[derive(Debug, Serialize)]
pub struct Port {
    port: u16,
    protocol: &'static str,
    /// Whether only this machine can reach it.
    local: bool,
    /// `None` when only root can see it.
    program: Option<String>,
}

impl From<&OpenPort> for Port {
    fn from(port: &OpenPort) -> Self {
        Self {
            port: port.port,
            protocol: port.protocol.as_str(),
            local: port.local,
            program: port.program.as_ref().map(|program| safe(&program.name)),
        }
    }
}

/// The security score.
#[derive(Debug, Serialize)]
pub struct ScoreView {
    /// From 0 to 100; `None` if no check could be made.
    value: Option<u8>,
    /// How many checks need root to be made.
    unknown: usize,
    passed: usize,
    /// What is to fix, the most serious first.
    failed: Vec<ToFix>,
}

#[derive(Debug, Serialize)]
struct ToFix {
    feature: &'static str,
    check: &'static str,
    goal: &'static str,
    severity: String,
    found: String,
    why: &'static str,
    fix: String,
}

impl From<Report> for ScoreView {
    fn from(report: Report) -> Self {
        let count = |is: fn(&Outcome) -> bool| {
            let outcomes = report.findings.iter().map(|finding| &finding.outcome);
            outcomes.filter(|outcome| is(outcome)).count()
        };
        Self {
            value: report.score.map(|score| score.value),
            unknown: count(|outcome| matches!(outcome, Outcome::Unknown { .. })),
            passed: count(|outcome| matches!(outcome, Outcome::Passed)),
            failed: report.findings.iter().filter_map(ToFix::of).collect(),
        }
    }
}

impl ToFix {
    fn of(finding: &Finding) -> Option<Self> {
        let Outcome::Failed { found } = &finding.outcome else {
            return None;
        };
        Some(Self {
            feature: finding.feature,
            check: finding.check,
            goal: finding.goal,
            severity: finding.severity.to_string(),
            found: safe(found),
            why: finding.why,
            fix: safe(&finding.fix),
        })
    }
}

/// A sheet of `tracewarden learn`.
#[derive(Debug, Serialize)]
pub struct SheetView {
    topic: &'static str,
    /// The alerts it explains.
    features: &'static [&'static str],
    en: SheetText,
    fr: SheetText,
}

/// A sheet in one language.
#[derive(Debug, Serialize)]
struct SheetText {
    title: &'static str,
    /// In Markdown.
    text: &'static str,
}

impl From<&Sheet> for SheetView {
    fn from(sheet: &Sheet) -> Self {
        let text = |language| SheetText {
            title: sheet.title(language),
            text: sheet.text(language),
        };
        Self {
            topic: sheet.topic,
            features: sheet.features,
            en: text(Language::English),
            fr: text(Language::French),
        }
    }
}

fn safe<T: AsRef<[u8]> + ?Sized>(text: &T) -> String {
    // Paths of Windows are full of them. Nothing here comes after the text that it could imitate.
    escaped(text).with_plain_backslashes().to_string()
}

fn millis(time: Timestamp) -> i64 {
    i64::try_from(time.as_unix_nanos() / 1_000_000).unwrap_or_default()
}

#[cfg(test)]
mod tests;

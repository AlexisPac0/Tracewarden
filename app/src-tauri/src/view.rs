//! What the page receives.
//!
//! Text here was partly written by attackers: names of files, of users, of USB sticks. It is escaped as on the command
//! line, so nothing hides or turns around what is next to it. The page then only has to show it as text.

use std::io;
use std::path::Path;

use serde::Serialize;
use tw_api::{
    Activity, AlertStatus, ApprovalStatus, ApprovalsStatus, AskedStatus, DeviceStatus, History,
    NetworkStatus, PauseStatus, PausesStatus, ProcessStatus, ProfileStatus, SeverityStatus,
    ShownValue, Status, StoppedStatus,
};
use tw_audit::{Finding, OpenPort, Outcome, Projects, Report};
use tw_cli::capture::{Now, User};
use tw_cli::learn::{Language, Sheet};
use tw_cli::status::StatusError;
use tw_deception::{Decoy, Kind, Put};
use tw_os::network;
use tw_schema::alert::Value;
use tw_schema::escape::escaped;
use tw_schema::{FilePath, Timestamp};

use crate::admin;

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
    /// The administrator said no, or closed the window.
    Declined,
    /// Anything else.
    Other,
}

impl Failure {
    /// One that the user can do nothing special about.
    pub fn other(message: String) -> Self {
        Self {
            kind: Trouble::Other,
            message: safe(&message),
        }
    }
}

impl From<admin::Trouble> for Failure {
    fn from(trouble: admin::Trouble) -> Self {
        match trouble {
            admin::Trouble::Declined => Self {
                kind: Trouble::Declined,
                message: String::new(),
            },
            admin::Trouble::Failed(why) => Self::other(why),
        }
    }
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
    approvals: Approvals,
    network: Network,
    /// What was stopped, or would have been, the latest first.
    stopped: Vec<Stopped>,
    /// The programs kept out of the network, on Windows.
    kept_out: Vec<KeptOut>,
    stopping: Stopping,
}

impl State {
    /// From the two answers of `tw-core`, and from this machine: whether a process is paused now, whether the one of an alert is still there, and the programs that are
    /// kept out of the network.
    pub fn new(
        status: &Status,
        history: &History,
        is_paused: impl Fn(u32) -> bool,
        is_there: impl Fn(&ProcessStatus) -> bool,
        kept_out: &[network::KeptOut],
    ) -> Self {
        Self {
            uptime_secs: status.uptime_secs,
            sensor: !status.sensor.connections.is_empty(),
            alerts: history
                .alerts
                .iter()
                .map(|alert| Alert::of(alert, &is_there))
                .collect(),
            alerts_more: history.alerts_more,
            activity: history.activity.iter().map(Slice::from).collect(),
            slice_ms: Activity::SECONDS * 1000,
            usb: status.devices.mode == "on",
            devices: status.devices.present.iter().map(Device::from).collect(),
            devices_more: status.devices.present_more,
            profile: Profile::from(&status.profile),
            approvals: Approvals::from(&status.approvals),
            network: Network::from(&status.network),
            stopped: status
                .pauses
                .latest
                .iter()
                .map(|pause| Stopped::of(pause, &is_paused))
                .collect(),
            kept_out: kept_out
                .iter()
                .map(|kept| KeptOut {
                    program: safe(kept.program.as_str()),
                    tool: kept.tool.as_ref().map(|tool| safe(tool.as_str())),
                    named: kept.named,
                })
                .collect(),
            stopping: Stopping::from(&status.pauses),
        }
    }
}

/// What is stopped by itself once its owner chose it (ADR 0066).
#[derive(Debug, Serialize)]
struct Stopping {
    /// None from an older `tw-core`.
    threats: Vec<Threat>,
    /// Whether `tw-act` is there: without it, nothing can be stopped.
    connected: bool,
    /// Why the choice cannot be read; empty if it can.
    trouble: String,
}

#[derive(Debug, Serialize)]
struct Threat {
    /// `ransomware` or `theft`.
    threat: String,
    /// What is done about it: `simulate`, `off`, or how it is stopped.
    mode: String,
    is_written: bool,
    real_since: Option<i64>,
    trial: Option<Trial>,
}

/// How the simulation goes.
#[derive(Debug, Serialize)]
struct Trial {
    quiet_days: u32,
    advised: u32,
    /// How many programs would have been stopped, and the last one.
    would: u32,
    last: Option<Last>,
}

#[derive(Debug, Serialize)]
struct Last {
    time: i64,
    program: String,
}

impl From<&PausesStatus> for Stopping {
    fn from(pauses: &PausesStatus) -> Self {
        let threats = pauses.threats.iter().map(|one| Threat {
            threat: safe(&one.threat),
            mode: safe(match &*one.threat {
                "ransomware" => &pauses.mode,
                _ => &pauses.theft,
            }),
            is_written: one.is_written,
            real_since: one.real_since.map(millis),
            trial: one.trial.as_ref().map(|trial| Trial {
                quiet_days: trial.quiet_days,
                advised: trial.advised,
                would: trial.would,
                last: trial.last.as_ref().map(|last| Last {
                    time: millis(last.time),
                    program: safe(last.exe.as_str()),
                }),
            }),
        });
        Self {
            threats: threats.collect(),
            connected: pauses.connected,
            trouble: safe(&pauses.trouble),
        }
    }
}

/// A program that may not go to the network, on Windows.
#[derive(Debug, Serialize)]
struct KeptOut {
    program: String,
    /// The tool that it is, if it lets someone control this machine (ADR 0052).
    tool: Option<String>,
    /// Whether its owner had it stopped (ADR 0061).
    named: bool,
}

/// Whether the page shows `program` as `shown`.
pub fn is_shown_as(program: &FilePath, shown: &str) -> bool {
    safe(program.as_str()) == shown
}

/// Whether the network of this machine is cut (ADR 0051).
#[derive(Debug, Serialize)]
struct Network {
    /// As [`NetworkStatus::state`].
    state: String,
    since: Option<i64>,
}

impl From<&NetworkStatus> for Network {
    fn from(network: &NetworkStatus) -> Self {
        Self {
            state: safe(&network.state),
            since: network.since.map(millis),
        }
    }
}

/// A process that was stopped, or would have been (ADR 0030, ADR 0050, ADR 0052, ADR 0061).
#[derive(Debug, Serialize)]
struct Stopped {
    time: i64,
    pid: u32,
    /// `None` if it was gone.
    program: Option<String>,
    /// As [`PauseStatus::role`].
    role: String,
    /// The tool that it is, if it lets someone control this machine (ADR 0052).
    tool: Option<String>,
    /// What was done, or why it was not, in the words of `tw-act`.
    outcome: String,
    closed: u32,
    /// Whether it is paused now.
    paused: bool,
    /// The alert that its owner had it stopped from.
    alert: Option<u64>,
    /// How many of those that it started were stopped with it.
    others: u32,
}

impl Stopped {
    fn of(pause: &PauseStatus, is_paused: impl Fn(u32) -> bool) -> Self {
        Self {
            time: millis(pause.time),
            pid: pause.pid,
            program: pause.exe.as_ref().map(|exe| safe(exe.as_str())),
            role: safe(&pause.role),
            tool: pause.tool.as_ref().map(safe),
            outcome: safe(&pause.outcome),
            closed: pause.closed,
            paused: pause.paused && is_paused(pause.pid),
            alert: pause.alert,
            others: pause.others,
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

/// What was said to be normal (ADR 0049).
#[derive(Debug, Serialize)]
struct Approvals {
    /// The latest first.
    list: Vec<Approval>,
    more: u64,
    /// Why nothing is approved although there is a list; empty if all is well.
    trouble: String,
}

/// One thing that was said to be normal.
#[derive(Debug, Serialize)]
struct Approval {
    /// To take it back.
    id: String,
    right: String,
    program: String,
    script: Option<String>,
    /// What is approved, wherever the program is, if it lets someone control this machine (ADR 0052).
    tool: Option<String>,
    at: i64,
    /// Whether it ends when the file changes.
    sealed: bool,
}

impl From<&ApprovalsStatus> for Approvals {
    fn from(approvals: &ApprovalsStatus) -> Self {
        Self {
            list: approvals.list.iter().map(Approval::from).collect(),
            more: approvals.more,
            trouble: safe(&approvals.trouble),
        }
    }
}

impl From<&ApprovalStatus> for Approval {
    fn from(approval: &ApprovalStatus) -> Self {
        Self {
            id: safe(&approval.id),
            right: safe(&approval.right),
            program: safe(approval.program.as_str()),
            script: approval.script.as_ref().map(|path| safe(path.as_str())),
            tool: approval.tool.as_ref().map(safe),
            at: millis(approval.at),
            sealed: approval.sealed,
        }
    }
}

/// What can be said to be normal in an alert, or in what uses a device.
#[derive(Debug, Serialize)]
struct Normal {
    right: String,
    program: String,
    script: Option<String>,
    /// As [`Approval::tool`].
    tool: Option<String>,
    /// Why it cannot be approved from here, in one word.
    refused: Option<String>,
    /// Whether it was approved, and the file is another one since.
    changed: bool,
}

impl From<&AskedStatus> for Normal {
    fn from(asked: &AskedStatus) -> Self {
        Self {
            right: safe(&asked.right),
            program: safe(asked.program.as_str()),
            script: asked.script.as_ref().map(|path| safe(path.as_str())),
            tool: asked.tool.as_ref().map(safe),
            refused: asked.refused.as_ref().map(safe),
            changed: asked.changed,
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
    normal: Option<Normal>,
    /// The process that can be stopped from it.
    process: Option<Process>,
}

impl Alert {
    fn of(alert: &AlertStatus, is_there: impl Fn(&ProcessStatus) -> bool) -> Self {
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
            normal: alert.asked.as_ref().map(Normal::from),
            process: alert.process.as_ref().map(|process| Process {
                pid: process.pid,
                program: process.program.as_ref().map(|path| safe(path.as_str())),
                there: is_there(process),
            }),
        }
    }
}

/// The process that an alert is about (ADR 0061).
#[derive(Debug, Serialize)]
struct Process {
    pid: u32,
    /// Its program, if its path can be shown.
    program: Option<String>,
    /// Whether it is still there. On Windows it is not looked at, and this is always so.
    there: bool,
}

/// What was done about the process of an alert, or why nothing was.
#[derive(Debug, Serialize)]
pub struct StoppedNow {
    /// As [`StoppedStatus::state`].
    state: String,
    pid: u32,
    program: Option<String>,
    others: u32,
    /// How many of those that it started go on, as they belong to someone else.
    left: u32,
    closed: u32,
    shut_out: bool,
}

impl From<&StoppedStatus> for StoppedNow {
    fn from(done: &StoppedStatus) -> Self {
        Self {
            state: safe(&done.state),
            pid: done.pid,
            program: done.program.as_ref().map(|path| safe(path.as_str())),
            others: done.others,
            left: done.left,
            closed: done.closed,
            shut_out: done.shut_out,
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
pub struct CaptureUser {
    device: &'static str,
    program: String,
    script: Option<String>,
    expected: bool,
    /// Why it cannot be approved from here, in one word; `None` too if it is expected.
    refused: Option<&'static str>,
}

impl CaptureUser {
    /// Whether it is the one that the page has.
    pub fn is(&self, device: &str, program: &str, script: Option<&str>) -> bool {
        (self.device, &*self.program, self.script.as_deref()) == (device, program, script)
    }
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
            script: user.script.as_ref().map(safe),
            expected: user.expected,
            refused: user.refusal(),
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

/// The false secrets in the home of the user, and what could not be done about others.
#[derive(Debug, Serialize)]
pub struct DecoysView {
    list: Vec<DecoyView>,
    /// Where one would go, and a file of the user is, that was left alone.
    taken: Vec<String>,
    /// Those that could not be written, or removed.
    failed: Vec<FailedView>,
}

impl DecoysView {
    /// Those that are in `home` now.
    pub fn of(home: &Path) -> Self {
        let there = tw_deception::list(home);
        Self {
            list: there.iter().map(DecoyView::from).collect(),
            taken: Vec::new(),
            failed: Vec::new(),
        }
    }

    /// With what became of those that were to be put.
    pub fn after_put(mut self, done: &[Put]) -> Self {
        for one in done {
            match one {
                Put::New(_) | Put::Known(_) => {}
                Put::Taken(path) => self.taken.push(path_of(path)),
                Put::Failed(path, error) => self.failed.push(FailedView::new(path, error)),
            }
        }
        self
    }

    /// With those that are still there.
    pub fn after_removal(mut self, done: &[(Decoy, io::Result<()>)]) -> Self {
        let left = done.iter().filter_map(|(decoy, done)| {
            let error = done.as_ref().err()?;
            Some(FailedView::new(&decoy.path, error))
        });
        self.failed.extend(left);
        self
    }
}

/// A false secret.
#[derive(Debug, Serialize)]
struct DecoyView {
    /// What it seems to be: `passwords`, `wallet` or `cloud`.
    kind: Kind,
    path: String,
}

impl From<&Decoy> for DecoyView {
    fn from(decoy: &Decoy) -> Self {
        Self {
            kind: decoy.kind,
            path: path_of(&decoy.path),
        }
    }
}

/// A file that nothing could be done about, and why.
#[derive(Debug, Serialize)]
struct FailedView {
    path: String,
    why: String,
}

impl FailedView {
    fn new(path: &Path, error: &io::Error) -> Self {
        Self {
            path: path_of(path),
            why: safe(&error.to_string()),
        }
    }
}

/// What was found in the projects, with the text of their files made safe to show.
pub fn safe_projects(mut found: Projects) -> Projects {
    for project in &mut found.projects {
        project.folder = safe(&project.folder);
        for found in &mut project.found {
            found.file = safe(&found.file);
            found.text = safe(&found.text);
        }
    }
    for unread in &mut found.unread {
        unread.file = safe(&unread.file);
    }
    found
}

fn path_of(path: &Path) -> String {
    safe(path.to_string_lossy().as_ref())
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

/// Something that was set aside (ADR 0063).
#[derive(Debug, Serialize)]
pub struct AsideView {
    /// What puts it back.
    id: String,
    /// When, in thousandths of a second since 1970.
    at: i64,
    /// The alert that it was found from.
    alert: u64,
    kind: &'static str,
    place: String,
    runs: String,
    /// Whether it takes an administrator to put it back.
    of_system: bool,
}

impl From<tw_cli::clean::Aside> for AsideView {
    fn from(aside: tw_cli::clean::Aside) -> Self {
        Self {
            at: millis(aside.at),
            id: aside.id,
            alert: aside.alert,
            kind: aside.kind,
            place: aside.place,
            runs: aside.runs,
            of_system: aside.of_system,
        }
    }
}

/// The packages that are installed, compared with the list of those that are malicious (ADR 0065).
#[derive(Debug, Serialize)]
pub struct PackagesView {
    bad: Vec<BadPackage>,
    looked_at: usize,
    is_cut: bool,
    /// When the list was made, in thousandths of a second since 1970.
    list_made: i64,
    list_names: usize,
    is_old: bool,
}

/// One that is on the list. Its text is escaped.
#[derive(Debug, Serialize)]
struct BadPackage {
    registry: tw_audit::installed::Registry,
    name: String,
    version: String,
    folder: String,
    only_this_version: bool,
}

impl From<tw_cli::packages::Checked> for PackagesView {
    fn from(checked: tw_cli::packages::Checked) -> Self {
        let bad = checked.bad.iter().map(|bad| BadPackage {
            registry: bad.package.registry,
            name: safe(&bad.package.name),
            version: safe(&bad.package.version),
            folder: safe(&bad.package.folder),
            only_this_version: bad.only_this_version,
        });
        Self {
            bad: bad.collect(),
            looked_at: checked.looked_at,
            is_cut: checked.is_cut,
            list_made: millis(checked.list_made),
            list_names: checked.list_names,
            is_old: checked.is_old,
        }
    }
}

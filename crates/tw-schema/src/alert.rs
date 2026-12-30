//! The alert formats `tw.alert/1` (ADR 0013) to `tw.alert/3`: what `tw-core` stores in the journal when a rule
//! fires, or when Tracewarden reports on itself.
//!
//! Every limit is checked both ways: [`Alert::to_json`] refuses to write an alert that
//! [`Alert::from_json`] would refuse to read. Decoding is strict, as for events: the schema must
//! be one of [`ALERT_SCHEMAS`], unknown fields and duplicate keys are refused, and an alert has
//! exactly one body, which must match its `feature`.
//!
//! `tw.alert/2` adds what is done about a theft (ADR 0050) and the network that was cut (ADR 0051). `tw.alert/3` adds
//! what was stopped because its owner asked for it (ADR 0061). An alert without any of it is still written in `tw.alert/1`.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::act::{Role, is_zero};
use crate::wire::preview;
use crate::{
    EventId, FilePath, Hostname, JsonError, RawText, Timestamp, ToolName, ValidationError,
};

/// The alert formats that this build reads. It writes the first one that can hold the alert.
pub const ALERT_SCHEMAS: [&str; 3] = ["tw.alert/1", "tw.alert/2", "tw.alert/3"];

/// Largest JSON encoding of a valid alert, in bytes; larger input is refused before decoding.
/// The worst case fills every limit with control characters (see `tests/alert.rs`).
pub const MAX_ALERT_JSON_BYTES: usize = 256 * 1024;

/// Longest `title`, in bytes: a rule title's limit.
pub const MAX_TITLE_BYTES: usize = 120;

/// Longest rule file or refused file name, in bytes.
pub const MAX_FILE_BYTES: usize = 256;

/// The catalogue IDs of what Tracewarden reports by itself, which a rule's alert may not use.
///
/// A new body with its own ID must be added here (ADR 0013); a test checks that
/// this list holds exactly the IDs of [`Body::self_feature`].
pub const SELF_FEATURES: [&str; 10] = [
    "TW-RSP-001",
    "TW-RSP-005",
    "TW-RSP-007",
    "TW-RSP-008",
    "TW-RSP-009",
    "TW-RSP-010",
    "TW-SELF-006",
    "TW-SELF-008",
    "TW-SELF-009",
    "TW-SELF-010",
];

/// Most fields in a key.
pub const MAX_KEY_FIELDS: usize = 4;

/// Longest text value in a key, in bytes: the longest text field of an event.
pub const MAX_KEY_TEXT_BYTES: usize = 4096;

/// Most collected fields.
pub const MAX_COLLECTED_FIELDS: usize = 4;

/// Most values kept per collected field.
pub const MAX_COLLECTED_VALUES: usize = 32;

/// Longest collected text value, in bytes.
pub const MAX_COLLECTED_TEXT_BYTES: usize = 128;

/// Most event IDs in a detection.
pub const MAX_EVENTS: usize = 32;

/// Most refused files listed.
pub const MAX_REFUSED: usize = 32;

/// Most keys a suppression names.
pub const MAX_HELD_KEYS: usize = 32;

/// Longest text value in a key a suppression names, in bytes.
pub const MAX_HELD_TEXT_BYTES: usize = 128;

/// Longest reason or quarantine folder name, in bytes.
pub const MAX_REASON_BYTES: usize = 1024;

/// Longest field name, in bytes.
pub const MAX_FIELD_NAME_BYTES: usize = 64;

/// An alert. Fields are public; [`Alert::to_json`] checks them before writing.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "WireAlert")]
pub struct Alert {
    /// The alert's own identifier.
    pub id: EventId,
    /// `tw-core`'s clock when it raised the alert.
    pub time: Timestamp,
    /// The host `tw-core` runs on.
    pub host: Hostname,
    /// The catalogue ID: the rule's, or a TW-SELF ID.
    pub feature: FeatureId,
    /// How serious it is, after any `raise`.
    pub severity: Severity,
    /// One line for people: the rule's title, or what Tracewarden reports.
    pub title: String,
    /// The rule file that fired; present exactly for a [`Body::Detection`] or
    /// [`Body::Suppression`].
    pub rule: Option<RuleRef>,
    /// Alerts of the same rule held back by rate limiting since the last one let through.
    pub suppressed: Option<Suppressed>,
    /// What happened.
    pub body: Body,
}

/// How serious an alert is, from `info` to `critical`; ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth recording, not worth a look on its own.
    Info,
    /// Worth a look when convenient.
    Low,
    /// Worth a look soon.
    Medium,
    /// Likely an attack in progress.
    High,
    /// An attack that probably succeeded.
    Critical,
}

impl Severity {
    /// The level, as written in JSON and in rule files.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A catalogue ID such as `TW-IDN-001`: `TW`, 2 to 5 capital letters, 3 digits.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct FeatureId(String);

impl FeatureId {
    /// Checks the shape of `id`.
    ///
    /// # Errors
    ///
    /// Returns a [`ValidationError`] if it does not look like `TW-IDN-001`.
    pub fn new(id: &str) -> Result<Self, ValidationError> {
        let valid = id
            .strip_prefix("TW-")
            .and_then(|rest| rest.split_once('-'))
            .is_some_and(|(domain, number)| {
                (2..=5).contains(&domain.len())
                    && domain.bytes().all(|b| b.is_ascii_uppercase())
                    && number.len() == 3
                    && number.bytes().all(|b| b.is_ascii_digit())
            });
        if !valid {
            return Err(invalid("feature", "TW, 2 to 5 capital letters, 3 digits"));
        }
        Ok(Self(id.to_owned()))
    }

    /// The ID, such as `TW-IDN-001`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FeatureId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for FeatureId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = String::deserialize(deserializer)?;
        Self::new(&id).map_err(D::Error::custom)
    }
}

/// A SHA-256 hash, written as 64 lowercase hexadecimal digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256([u8; 32]);

impl Sha256 {
    /// Wraps raw hash bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw hash bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256({self})")
    }
}

impl FromStr for Sha256 {
    type Err = ValidationError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let refused = || invalid("sha256", "64 hexadecimal digits, lowercase");
        if text.len() != 64 {
            return Err(refused());
        }
        let mut bytes = [0; 32];
        for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
            *byte = digit(pair[0])
                .zip(digit(pair[1]))
                .map(|(h, l)| h << 4 | l)
                .ok_or_else(refused)?;
        }
        Ok(Self(bytes))
    }
}

impl Serialize for Sha256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sha256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(D::Error::custom)
    }
}

/// The rule file an alert comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRef {
    /// The file, under the rules tree, such as `identity/TW-IDN-001.toml`.
    pub file: RawText,
    /// SHA-256 of the file as it was loaded.
    pub sha256: Sha256,
    /// The severity in the file, if the profile or the owner chose another (ADR 0043).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

/// Alerts held back by rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppressed {
    /// How many.
    pub count: u64,
    /// When the first of them was held back.
    pub since: Timestamp,
}

/// What an alert reports: exactly one, written as a field named after its kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Body {
    /// A rule fired.
    Detection(Detection),
    /// A rule's alerts were held back by rate limiting, and none was let through since.
    Suppression(Suppression),
    /// TW-SELF-008: a rule dropped tracked keys.
    StateFull(StateFull),
    /// TW-SELF-008: the engine missed events.
    EventsDropped(EventsDropped),
    /// TW-SELF-009: rule files were refused at load.
    RulesRefused(RulesRefused),
    /// TW-SELF-010: alerts could not be written to the journal and were lost.
    AlertsNotWritten(AlertsNotWritten),
    /// TW-SELF-006: tampering was found when the journal was opened, and its chain restarted.
    JournalRestarted(JournalRestarted),
    /// TW-RSP-001: an address was banned, or would have been.
    Ban(Ban),
    /// TW-RSP-005, TW-RSP-007, TW-RSP-009 or TW-RSP-010: a process was paused, or would have been.
    Pause(Pause),
    /// TW-RSP-008: the network was cut, or is back.
    Network(NetworkChange),
}

impl Body {
    /// The catalogue ID an alert with this body must have; `None` for a rule's alerts.
    #[must_use]
    pub fn self_feature(&self) -> Option<&'static str> {
        match self {
            Self::Detection(_) | Self::Suppression(_) => None,
            Self::StateFull(_) | Self::EventsDropped(_) => Some("TW-SELF-008"),
            Self::RulesRefused(_) => Some("TW-SELF-009"),
            Self::AlertsNotWritten(_) => Some("TW-SELF-010"),
            Self::JournalRestarted(_) => Some("TW-SELF-006"),
            Self::Ban(_) => Some("TW-RSP-001"),
            Self::Pause(pause) => Some(match pause.role {
                Role::Writer | Role::Parent => "TW-RSP-005",
                Role::Sender | Role::Reader => "TW-RSP-007",
                Role::Controller => "TW-RSP-009",
                Role::Named => "TW-RSP-010",
            }),
            Self::Network(_) => Some("TW-RSP-008"),
        }
    }
}

/// A rule fired: the key, the events and the values it collected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Detection {
    /// The key that fired, field by field; for a rule without a window, what the event is about,
    /// if the rule says so.
    pub key: Vec<KeyField>,
    /// Time of the first event counted.
    pub first: Timestamp,
    /// Time of the last event counted.
    pub last: Timestamp,
    /// How many events this firing counts.
    pub count: u64,
    /// Whether the key fired before in the same burst.
    pub repeat: bool,
    /// The events, oldest first: 1 to [`MAX_EVENTS`].
    pub events: Vec<EventId>,
    /// The event that made the rule fire.
    pub trigger: EventId,
    /// The values of the rule's `collect` fields.
    pub collected: Vec<Collected>,
}

/// One field of a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyField {
    /// The field, as named in the rule.
    pub field: String,
    /// Its value.
    pub value: Value,
}

/// The values of one collected field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collected {
    /// The field, as named in the rule.
    pub field: String,
    /// The distinct values kept, in the order they came.
    pub values: Vec<CollectedValue>,
    /// How many more events had a value that was not kept.
    pub others: u32,
}

/// A collected value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectedValue {
    /// The value, at most [`MAX_COLLECTED_TEXT_BYTES`] of it.
    pub value: Value,
    /// Whether it was longer and cut.
    pub cut: bool,
}

/// A value of a key or of a collected field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Value {
    /// The event does not have the field.
    Absent,
    /// Text: a string when it is UTF-8, an array of byte values otherwise.
    Text(RawText),
    /// A number.
    Integer(u64),
    /// An address.
    Ip(IpAddr),
    /// The /64 network of an IPv6 address, host bits zero.
    Ipv6Network(Ipv6Addr),
}

/// Alerts of a rule held back by rate limiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    /// How many.
    pub count: u64,
    /// When the first was held back.
    pub first: Timestamp,
    /// When the last was held back.
    pub last: Timestamp,
    /// A random sample of the keys held back, at most [`MAX_HELD_KEYS`]; empty for a rule
    /// without a window. The alerts these do not count were for other keys.
    pub keys: Vec<HeldKey>,
}

/// A key whose alerts were held back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldKey {
    /// The key, field by field.
    pub key: Vec<HeldField>,
    /// How many of its alerts were held back.
    pub count: u64,
}

/// One field of a key whose alerts were held back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldField {
    /// The field, as named in the rule.
    pub field: String,
    /// The value, at most [`MAX_HELD_TEXT_BYTES`] of it.
    pub value: Value,
    /// Whether it was longer and cut.
    pub cut: bool,
}

/// A rule dropped tracked keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateFull {
    /// The rule.
    pub rule: FeatureId,
    /// SHA-256 of its file.
    pub rule_sha256: Sha256,
    /// Keys dropped since its last report.
    pub dropped: u64,
    /// Keys dropped since `tw-core` started.
    pub evicted_total: u64,
}

/// The engine missed events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsDropped {
    /// Events missed since the last report.
    pub dropped: u64,
    /// Events missed since `tw-core` started.
    pub dropped_total: u64,
}

/// Rule files refused at load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesRefused {
    /// Rules loaded.
    pub loaded: u32,
    /// Refused files: at most [`MAX_REFUSED`].
    pub refused: Vec<Refused>,
    /// How many more files were refused.
    pub more: u32,
}

/// A refused rule file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refused {
    /// The file or folder, under the rules tree.
    pub file: RawText,
    /// Why.
    pub reason: String,
}

/// Alerts the journal could not take, and lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsNotWritten {
    /// Alerts lost since the last report.
    pub lost: u64,
    /// Alerts lost since `tw-core` started.
    pub lost_total: u64,
}

/// The journal's chain restarted after tampering was found when it was opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRestarted {
    /// Where the old chain was moved, under the journal folder.
    pub quarantine: String,
    /// Sequence number of the old chain's last valid record, if any.
    pub last_seq: Option<u64>,
    /// Its hash; present exactly when `last_seq` is.
    pub last_hash: Option<Sha256>,
    /// The break that was found.
    pub reason: String,
}

/// An address was banned, or would have been (ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ban {
    /// Who: a [`Value::Ip`] for IPv4, the whole /64 as a [`Value::Ipv6Network`] for IPv6.
    pub address: Value,
    /// The rule that fired for it.
    pub by: FeatureId,
    /// When the ban ends.
    pub until: Timestamp,
    /// Which ban of this address it is, from 1: each is longer than the one before.
    pub times: u32,
    /// Whether nothing was blocked: this is what would have been done.
    pub simulated: bool,
}

/// A process was paused, or would have been (ADR 0030, ADR 0050).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pause {
    /// The process.
    pub pid: u32,
    /// Who runs it.
    pub uid: u32,
    /// Its program.
    pub exe: FilePath,
    /// What it has to do with what the rule saw.
    pub role: Role,
    /// The rule that fired.
    pub by: FeatureId,
    /// Whether nothing was paused: this is what would have been done.
    pub simulated: bool,
    /// Whether it was ended, and not paused: what is done on Windows (ADR 0035).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ended: bool,
    /// How many of its connections were closed. Since `tw.alert/2`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub closed: u32,
    /// Whether its program was shut out of the network, on Windows. Since `tw.alert/2`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shut_out: bool,
    /// The tool that it is, if it lets someone elsewhere control this machine (ADR 0052). Since `tw.alert/2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolName>,
    /// The number of the alert that its owner had it stopped from (ADR 0061). Since `tw.alert/3`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<u64>,
    /// How many of those that it started were stopped with it. Since `tw.alert/3`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub others: u32,
}

/// The network of this machine was cut, or is back (ADR 0051). Since `tw.alert/2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkChange {
    /// Whether it is cut.
    pub cut: bool,
    /// Who asked for it, when it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

impl Alert {
    /// Encodes the alert as one line of JSON, with `schema` first.
    ///
    /// # Errors
    ///
    /// Returns a [`JsonError`] if the alert breaks a limit of the format.
    pub fn to_json(&self) -> Result<String, JsonError> {
        serde_json::to_string(self).map_err(JsonError)
    }

    /// Decodes and checks an alert of at most [`MAX_ALERT_JSON_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns a [`JsonError`] for larger input, invalid JSON, an unknown field, a body that is
    /// missing, doubled or does not match the feature, or a value outside a limit.
    pub fn from_json(input: &[u8]) -> Result<Self, JsonError> {
        if input.len() > MAX_ALERT_JSON_BYTES {
            let message = format!("the alert is larger than {MAX_ALERT_JSON_BYTES} bytes");
            return Err(JsonError(serde_json::Error::custom(message)));
        }
        serde_json::from_slice(input).map_err(JsonError)
    }

    /// Checks every rule of the format that the types alone do not.
    fn check(&self) -> Result<(), ValidationError> {
        text_len("title", self.title.len(), 1, MAX_TITLE_BYTES)?;
        let expected = self.body.self_feature();
        if expected.is_some_and(|feature| feature != self.feature.as_str()) {
            return Err(ValidationError::InvalidValue {
                field: "feature",
                reason: match self.body {
                    Body::StateFull(_) => "a state_full body is for TW-SELF-008",
                    Body::EventsDropped(_) => "an events_dropped body is for TW-SELF-008",
                    Body::RulesRefused(_) => "a rules_refused body is for TW-SELF-009",
                    Body::AlertsNotWritten(_) => "an alerts_not_written body is for TW-SELF-010",
                    Body::Ban(_) => "a ban body is for TW-RSP-001",
                    Body::Pause(_) => {
                        "a pause body is for TW-RSP-005, TW-RSP-007 about a theft, TW-RSP-009 about a tool that controls the machine, or TW-RSP-010 about what its owner had stopped"
                    }
                    Body::Network(_) => "a network body is for TW-RSP-008",
                    _ => "a journal_restarted body is for TW-SELF-006",
                },
            });
        }
        match (&self.rule, expected) {
            (Some(rule), None) => {
                text_len("rule.file", rule.file.as_bytes().len(), 1, MAX_FILE_BYTES)?
            }
            (None, None) => return Err(invalid("rule", "a rule's alert names its `rule`")),
            (Some(_), Some(_)) => {
                return Err(invalid("rule", "an alert about Tracewarden has no `rule`"));
            }
            (None, Some(_)) => {}
        }
        if expected.is_none() && SELF_FEATURES.contains(&self.feature.as_str()) {
            return Err(invalid(
                "feature",
                "TW-SELF-006, 008, 009, 010, TW-RSP-001, 005, 007, 008, 009 and 010 are for Tracewarden's own \
                 alerts, not a rule's",
            ));
        }
        match &self.body {
            Body::Detection(detection) => detection.check(),
            Body::RulesRefused(refused) => refused.check(),
            Body::JournalRestarted(restart) => restart.check(),
            Body::Suppression(suppression) => suppression.check(),
            Body::Ban(ban) => ban.check(),
            Body::Pause(pause) => pause.check(),
            Body::StateFull(_)
            | Body::EventsDropped(_)
            | Body::AlertsNotWritten(_)
            | Body::Network(_) => Ok(()),
        }
    }

    /// The first format that can hold it.
    fn schema(&self) -> &'static str {
        let [first, second, third] = ALERT_SCHEMAS;
        match &self.body {
            Body::Network(_) => second,
            Body::Pause(pause) if pause.role == Role::Named => third,
            Body::Pause(pause) if pause.role.is_cut_off() || pause.closed > 0 || pause.shut_out => {
                second
            }
            _ => first,
        }
    }
}

impl Detection {
    fn check(&self) -> Result<(), ValidationError> {
        count("detection.key", self.key.len(), 0, MAX_KEY_FIELDS)?;
        for part in &self.key {
            field_name(&part.field)?;
            value("detection.key", &part.value, MAX_KEY_TEXT_BYTES)?;
        }
        count("detection.events", self.events.len(), 1, MAX_EVENTS)?;
        count(
            "detection.collected",
            self.collected.len(),
            0,
            MAX_COLLECTED_FIELDS,
        )?;
        for collected in &self.collected {
            field_name(&collected.field)?;
            count(
                "detection.collected",
                collected.values.len(),
                0,
                MAX_COLLECTED_VALUES,
            )?;
            for kept in &collected.values {
                value("detection.collected", &kept.value, MAX_COLLECTED_TEXT_BYTES)?;
            }
        }
        Ok(())
    }
}

impl Suppression {
    fn check(&self) -> Result<(), ValidationError> {
        count("suppression.keys", self.keys.len(), 0, MAX_HELD_KEYS)?;
        let mut named: u64 = 0;
        for held in &self.keys {
            count("suppression.keys", held.key.len(), 1, MAX_KEY_FIELDS)?;
            for part in &held.key {
                field_name(&part.field)?;
                value("suppression.keys", &part.value, MAX_HELD_TEXT_BYTES)?;
            }
            if held.count == 0 {
                return Err(invalid("suppression.keys", "a key named was held back"));
            }
            named = named.saturating_add(held.count);
        }
        if named > self.count {
            return Err(invalid(
                "suppression.keys",
                "the keys named count at most `count` alerts",
            ));
        }
        Ok(())
    }
}

impl RulesRefused {
    fn check(&self) -> Result<(), ValidationError> {
        count("rules_refused.refused", self.refused.len(), 0, MAX_REFUSED)?;
        for refused in &self.refused {
            text_len(
                "rules_refused.refused",
                refused.file.as_bytes().len(),
                1,
                MAX_FILE_BYTES,
            )?;
            text_len(
                "rules_refused.refused",
                refused.reason.len(),
                1,
                MAX_REASON_BYTES,
            )?;
        }
        Ok(())
    }
}

impl JournalRestarted {
    fn check(&self) -> Result<(), ValidationError> {
        text_len(
            "journal_restarted.quarantine",
            self.quarantine.len(),
            1,
            MAX_REASON_BYTES,
        )?;
        text_len(
            "journal_restarted.reason",
            self.reason.len(),
            1,
            MAX_REASON_BYTES,
        )?;
        if self.last_seq.is_some() != self.last_hash.is_some() {
            return Err(invalid(
                "journal_restarted.last_seq",
                "present exactly when `last_hash` is",
            ));
        }
        Ok(())
    }
}

impl Ban {
    fn check(&self) -> Result<(), ValidationError> {
        // One address, one spelling: a ban of one IPv6 address would be left by taking the next.
        if !matches!(
            self.address,
            Value::Ip(IpAddr::V4(_)) | Value::Ipv6Network(_)
        ) {
            return Err(invalid(
                "ban.address",
                "an IPv4 address or an IPv6 /64 network",
            ));
        }
        value("ban.address", &self.address, 0)?;
        if self.times == 0 {
            return Err(invalid("ban.times", "the first ban is number 1"));
        }
        if SELF_FEATURES.contains(&self.by.as_str()) {
            return Err(invalid("ban.by", "a rule bans, not a report"));
        }
        Ok(())
    }
}

impl Pause {
    fn check(&self) -> Result<(), ValidationError> {
        if SELF_FEATURES.contains(&self.by.as_str()) {
            return Err(invalid(
                "pause.by",
                "a rule has something paused, not a report",
            ));
        }
        let is_named = self.role == Role::Named;
        if self.alert.is_some() != is_named || (self.others > 0 && !is_named) {
            return Err(invalid(
                "pause.alert",
                "it goes with the role `named`, and `others` too",
            ));
        }
        Ok(())
    }
}

fn invalid(field: &'static str, reason: &'static str) -> ValidationError {
    ValidationError::InvalidValue { field, reason }
}

/// A text of `len` bytes must be `min` to `max` long.
fn text_len(
    field: &'static str,
    len: usize,
    min: usize,
    max: usize,
) -> Result<(), ValidationError> {
    if len < min {
        return Err(ValidationError::Empty { field });
    }
    if len > max {
        return Err(ValidationError::TooLong { field, len, max });
    }
    Ok(())
}

/// A list of `len` items must hold `min` to `max`.
fn count(field: &'static str, len: usize, min: usize, max: usize) -> Result<(), ValidationError> {
    if len < min {
        return Err(ValidationError::Empty { field });
    }
    if len > max {
        return Err(ValidationError::TooManyItems {
            field,
            count: len,
            max,
        });
    }
    Ok(())
}

/// A field name: 1 to [`MAX_FIELD_NAME_BYTES`] bytes of `a-z`, `0-9`, `_` and `.`.
fn field_name(name: &str) -> Result<(), ValidationError> {
    text_len("field", name.len(), 1, MAX_FIELD_NAME_BYTES)?;
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.';
    if !name.bytes().all(allowed) {
        return Err(ValidationError::InvalidCharacter {
            field: "field",
            allowed: "a-z, 0-9, `_` and `.`",
        });
    }
    Ok(())
}

/// A value in `field`, whose text may be at most `max_text` bytes.
fn value(field: &'static str, value: &Value, max_text: usize) -> Result<(), ValidationError> {
    match value {
        Value::Text(text) => text_len(field, text.as_bytes().len(), 0, max_text),
        Value::Ipv6Network(network) if u128::from(*network) & (u128::MAX >> 64) != 0 => {
            Err(invalid(field, "an ipv6_network has its 64 host bits zero"))
        }
        _ => Ok(()),
    }
}

/// The alert as read from JSON, before its bodies are counted and its limits checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAlert {
    schema: String,
    id: EventId,
    time: Timestamp,
    host: Hostname,
    feature: FeatureId,
    severity: Severity,
    title: String,
    #[serde(default)]
    rule: Option<RuleRef>,
    #[serde(default)]
    suppressed: Option<Suppressed>,
    #[serde(default)]
    detection: Option<Detection>,
    #[serde(default)]
    suppression: Option<Suppression>,
    #[serde(default)]
    state_full: Option<StateFull>,
    #[serde(default)]
    events_dropped: Option<EventsDropped>,
    #[serde(default)]
    rules_refused: Option<RulesRefused>,
    #[serde(default)]
    alerts_not_written: Option<AlertsNotWritten>,
    #[serde(default)]
    journal_restarted: Option<JournalRestarted>,
    #[serde(default)]
    ban: Option<Ban>,
    #[serde(default)]
    pause: Option<Pause>,
    #[serde(default)]
    network: Option<NetworkChange>,
}

/// Why a decoded alert was refused; it quotes input only through [`preview`], short and escaped.
#[derive(Debug)]
struct Refusal(String);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<WireAlert> for Alert {
    type Error = Refusal;

    fn try_from(wire: WireAlert) -> Result<Self, Refusal> {
        if !ALERT_SCHEMAS.contains(&wire.schema.as_str()) {
            let [first, .., last] = ALERT_SCHEMAS;
            return Err(Refusal(format!(
                "unsupported alert schema {}, this build reads \"{first}\" to \"{last}\"",
                preview(&wire.schema)
            )));
        }
        let bodies = [
            wire.detection.map(Body::Detection),
            wire.suppression.map(Body::Suppression),
            wire.state_full.map(Body::StateFull),
            wire.events_dropped.map(Body::EventsDropped),
            wire.rules_refused.map(Body::RulesRefused),
            wire.alerts_not_written.map(Body::AlertsNotWritten),
            wire.journal_restarted.map(Body::JournalRestarted),
            wire.ban.map(Body::Ban),
            wire.pause.map(Body::Pause),
            wire.network.map(Body::Network),
        ];
        let mut bodies = bodies.into_iter().flatten();
        let (Some(body), None) = (bodies.next(), bodies.next()) else {
            return Err(Refusal(
                "an alert has exactly one body, such as `detection`".to_owned(),
            ));
        };
        let alert = Self {
            id: wire.id,
            time: wire.time,
            host: wire.host,
            feature: wire.feature,
            severity: wire.severity,
            title: wire.title,
            rule: wire.rule,
            suppressed: wire.suppressed,
            body,
        };
        alert.check().map_err(|error| Refusal(error.to_string()))?;
        // One spelling for each: what is written again is what was read.
        if alert.schema() != wire.schema {
            return Err(Refusal(format!(
                "this alert is written in \"{}\", not in \"{}\"",
                alert.schema(),
                wire.schema
            )));
        }
        Ok(alert)
    }
}

/// The alert as written: `schema` first, absent options left out, the body as a field named
/// after its kind.
#[derive(Serialize)]
struct WireAlertRef<'a> {
    schema: &'static str,
    id: EventId,
    time: Timestamp,
    host: &'a Hostname,
    feature: &'a FeatureId,
    severity: Severity,
    title: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<&'a RuleRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressed: Option<&'a Suppressed>,
    #[serde(flatten)]
    body: &'a Body,
}

impl Serialize for Alert {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        self.check().map_err(S::Error::custom)?;
        WireAlertRef {
            schema: self.schema(),
            id: self.id,
            time: self.time,
            host: &self.host,
            feature: &self.feature,
            severity: self.severity,
            title: &self.title,
            rule: self.rule.as_ref(),
            suppressed: self.suppressed.as_ref(),
            body: &self.body,
        }
        .serialize(serializer)
    }
}

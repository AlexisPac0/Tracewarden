//! Alerts in format `tw.alert/1`, built from what the engine reports, and their log line.

use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use tw_engine::{Firing, KeyValue, LoadedRule};
use tw_schema::alert::{
    Alert, Body, Collected, CollectedValue, Detection, EventsDropped, FeatureId, KeyField,
    MAX_COLLECTED_TEXT_BYTES, MAX_FILE_BYTES, MAX_KEY_TEXT_BYTES, MAX_REASON_BYTES, MAX_REFUSED,
    Refused, RuleRef, RulesRefused, Severity, StateFull, Value,
};
use tw_schema::{EventId, Hostname, RawText, Timestamp};

use super::limits::Held;
use crate::rules::RefusedFile;

/// What an alert of a rule says about the rule.
#[derive(Debug, Clone)]
pub(crate) struct RuleInfo {
    pub(crate) feature: FeatureId,
    pub(crate) title: String,
    pub(crate) file: RuleRef,
}

impl RuleInfo {
    /// The rule's identity in alerts; `None` if its ID is not a catalogue ID, which the rule
    /// format already prevents.
    pub(crate) fn of(loaded: &LoadedRule, rules_dir: &Path) -> Option<Self> {
        Some(Self {
            feature: FeatureId::new(loaded.rule.id().as_str()).ok()?,
            title: loaded.rule.title().to_owned(),
            file: RuleRef {
                file: file_name(&loaded.file, rules_dir),
                sha256: loaded.sha256,
            },
        })
    }
}

/// `file` under `rules_dir` when it is there, else in full (the folder itself too: an alert
/// never names an empty file), cut to the alert's limit.
fn file_name(file: &Path, rules_dir: &Path) -> RawText {
    let shown = file
        .strip_prefix(rules_dir)
        .ok()
        .filter(|relative| !relative.as_os_str().is_empty())
        .unwrap_or(file);
    RawText::truncating_to(shown.as_os_str().as_bytes(), MAX_FILE_BYTES).0
}

/// An alert of `feature` raised on `host` at `time`.
fn alert(
    host: &Hostname,
    time: Timestamp,
    feature: FeatureId,
    severity: Severity,
    title: &str,
    body: Body,
) -> Alert {
    Alert {
        id: EventId::generate(),
        time,
        host: host.clone(),
        feature,
        severity,
        title: title.to_owned(),
        rule: None,
        suppressed: None,
        body,
    }
}

/// A catalogue ID of Tracewarden's own alerts; they are all valid.
fn self_feature(id: &str) -> Option<FeatureId> {
    FeatureId::new(id).ok()
}

fn value(value: &KeyValue, max_text: usize) -> Value {
    match value {
        KeyValue::Absent => Value::Absent,
        KeyValue::Bytes(bytes) => Value::Text(RawText::truncating_to(bytes.clone(), max_text).0),
        KeyValue::Integer(n) => Value::Integer(*n),
        KeyValue::Ip(ip) => Value::Ip(*ip),
        KeyValue::Ipv6Network(network) => Value::Ipv6Network(*network),
    }
}

/// A `detection` alert of `rule`, raised at `time`.
pub(crate) fn detection(
    host: &Hostname,
    time: Timestamp,
    rule: &RuleInfo,
    firing: &Firing,
) -> Alert {
    let body = Body::Detection(Detection {
        key: firing
            .key
            .iter()
            .map(|(field, v)| KeyField {
                field: (*field).to_owned(),
                value: value(v, MAX_KEY_TEXT_BYTES),
            })
            .collect(),
        first: firing.first,
        last: firing.last,
        count: firing.count,
        repeat: firing.repeat,
        events: firing.events.clone(),
        trigger: firing.trigger,
        collected: firing
            .collected
            .iter()
            .map(|collected| Collected {
                field: collected.field.to_owned(),
                values: collected
                    .values
                    .iter()
                    .map(|kept| CollectedValue {
                        value: value(&kept.value, MAX_COLLECTED_TEXT_BYTES),
                        cut: kept.cut,
                    })
                    .collect(),
                others: collected.others,
            })
            .collect(),
    });
    let mut alert = alert(
        host,
        time,
        rule.feature.clone(),
        firing.severity,
        &rule.title,
        body,
    );
    alert.rule = Some(rule.file.clone());
    alert
}

/// A `suppression` alert: the rate limits held back alerts of `rule`, and none carried their
/// count since.
pub(crate) fn suppression(host: &Hostname, time: Timestamp, rule: &RuleInfo, held: &Held) -> Alert {
    let mut alert = alert(
        host,
        time,
        rule.feature.clone(),
        held.severity,
        &rule.title,
        Body::Suppression(held.body),
    );
    alert.rule = Some(rule.file.clone());
    alert
}

/// TW-SELF-008: `rule` dropped keys.
pub(crate) fn state_full(
    host: &Hostname,
    time: Timestamp,
    rule: &RuleInfo,
    dropped: u64,
    evicted_total: u64,
) -> Option<Alert> {
    let body = Body::StateFull(StateFull {
        rule: rule.feature.clone(),
        rule_sha256: rule.file.sha256,
        dropped,
        evicted_total,
    });
    let title = "A rule dropped tracked keys: detections may have been missed";
    Some(alert(
        host,
        time,
        self_feature("TW-SELF-008")?,
        Severity::High,
        title,
        body,
    ))
}

/// TW-SELF-008: the engine missed events.
pub(crate) fn events_dropped(
    host: &Hostname,
    time: Timestamp,
    dropped: EventsDropped,
) -> Option<Alert> {
    let title = "The engine missed events: detections may have been missed";
    let body = Body::EventsDropped(dropped);
    Some(alert(
        host,
        time,
        self_feature("TW-SELF-008")?,
        Severity::High,
        title,
        body,
    ))
}

/// TW-SELF-009: rule files were refused at load.
pub(crate) fn rules_refused(
    host: &Hostname,
    time: Timestamp,
    loaded: usize,
    refused: &[RefusedFile],
    rules_dir: &Path,
) -> Option<Alert> {
    let listed = refused
        .iter()
        .take(MAX_REFUSED)
        .map(|refused| Refused {
            file: file_name(&refused.file, rules_dir),
            reason: cut(&refused.reason, MAX_REASON_BYTES),
        })
        .collect();
    let body = Body::RulesRefused(RulesRefused {
        loaded: u32::try_from(loaded).unwrap_or(u32::MAX),
        refused: listed,
        more: u32::try_from(refused.len().saturating_sub(MAX_REFUSED)).unwrap_or(u32::MAX),
    });
    let title = "Rule files were refused at load";
    Some(alert(
        host,
        time,
        self_feature("TW-SELF-009")?,
        Severity::High,
        title,
        body,
    ))
}

/// At most `max` bytes of `text`, cut on a character boundary; never empty.
fn cut(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    match &text[..end] {
        "" => "refused".to_owned(),
        kept => kept.to_owned(),
    }
}

/// One line on what the alert holds, for the log, where it is escaped.
pub(crate) fn summary(alert: &Alert) -> String {
    let mut line = String::new();
    // Writing to a `String` cannot fail.
    let _ = match &alert.body {
        Body::Detection(detection) => {
            let key: Vec<String> = detection
                .key
                .iter()
                .map(|part| format!("{}={}", part.field, shown(&part.value)))
                .collect();
            match key.is_empty() {
                true => write!(line, "count {}", detection.count),
                false => write!(line, "key {}, count {}", key.join(" "), detection.count),
            }
        }
        Body::Suppression(body) => write!(line, "{} alerts held back", body.count),
        Body::StateFull(body) => {
            write!(line, "{} dropped {} keys", body.rule, body.dropped)
        }
        Body::EventsDropped(body) => write!(
            line,
            "missed {} events, {} since start",
            body.dropped, body.dropped_total
        ),
        Body::RulesRefused(body) => write!(
            line,
            "{} rules loaded, {} files refused",
            body.loaded,
            body.refused.len() as u64 + u64::from(body.more)
        ),
        Body::AlertsNotWritten(body) => write!(line, "{} alerts lost", body.lost),
        Body::JournalRestarted(body) => write!(line, "chain restarted: {}", body.reason),
    };
    line
}

fn shown(value: &Value) -> String {
    match value {
        Value::Absent => "absent".to_owned(),
        // Quoted, so text cannot pass for another key or the count; the log escapes the rest.
        Value::Text(text) => {
            let text = String::from_utf8_lossy(text.as_bytes());
            format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
        }
        Value::Integer(n) => n.to_string(),
        Value::Ip(ip) => ip.to_string(),
        Value::Ipv6Network(network) => format!("{network}/64"),
    }
}

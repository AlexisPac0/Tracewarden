//! Alerts in format `tw.alert/1`, built from what the engine reports, and their log line.

use std::fmt::Write as _;
use std::path::Path;

use tw_engine::{Firing, KeyValue, LoadedRule};
use tw_schema::act::Role;
use tw_schema::alert::{
    Alert, AlertsNotWritten, Ban, Body, Collected, CollectedValue, Detection, EventsDropped,
    FeatureId, HeldField, HeldKey, JournalRestarted, KeyField, MAX_COLLECTED_TEXT_BYTES,
    MAX_FILE_BYTES, MAX_HELD_TEXT_BYTES, MAX_KEY_TEXT_BYTES, MAX_REASON_BYTES, MAX_REFUSED,
    NetworkChange, Pause, Refused, RuleRef, RulesRefused, Severity, StateFull, Value,
};
use tw_schema::{EventId, Hostname, RawText, Timestamp};

use super::limits::Held;
use crate::rules::RefusedFile;

/// How much of a log line the keys of a suppression may take before the rest is only counted.
const MAX_LOGGED_KEYS_BYTES: usize = 4096;

/// What an alert of a rule says about the rule.
#[derive(Debug, Clone)]
pub(crate) struct RuleInfo {
    pub(crate) feature: FeatureId,
    pub(crate) title: String,
    pub(crate) file: RuleRef,
    /// Whether it is about what a program does after something else (`[after]`).
    pub(crate) follows: bool,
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
                severity: Some(loaded.rule.written_severity())
                    .filter(|&written| written != loaded.rule.severity()),
            },
            follows: loaded.rule.after().is_some(),
        })
    }
}

/// `file` under `rules_dir` when it is there, else in full (the folder itself too: an alert
/// never names an empty file), cut to the alert's limit.
pub(crate) fn file_name(file: &Path, rules_dir: &Path) -> RawText {
    let shown = file
        .strip_prefix(rules_dir)
        .ok()
        .filter(|relative| !relative.as_os_str().is_empty())
        .unwrap_or(file);
    RawText::truncating_to(shown.as_os_str().as_encoded_bytes(), MAX_FILE_BYTES).0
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

/// A key whose alerts are held back, as a suppression names it; held back once so far.
pub(crate) fn held_key(key: &[(&'static str, KeyValue)]) -> HeldKey {
    let field = |(field, v): &(&'static str, KeyValue)| HeldField {
        field: (*field).to_owned(),
        value: value(v, MAX_HELD_TEXT_BYTES),
        cut: matches!(v, KeyValue::Bytes(bytes) if bytes.len() > MAX_HELD_TEXT_BYTES),
    };
    HeldKey {
        key: key.iter().map(field).collect(),
        count: 1,
    }
}

/// A `suppression` alert: the rate limits held back alerts of `rule`, and none carried their
/// count since.
pub(crate) fn suppression(host: &Hostname, time: Timestamp, rule: &RuleInfo, held: Held) -> Alert {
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

/// TW-SELF-010: alerts were lost before the journal could take them.
pub(crate) fn alerts_not_written(
    host: &Hostname,
    time: Timestamp,
    lost: AlertsNotWritten,
) -> Option<Alert> {
    Some(alert(
        host,
        time,
        self_feature("TW-SELF-010")?,
        Severity::High,
        "Alerts could not be written to the journal and were lost",
        Body::AlertsNotWritten(lost),
    ))
}

/// TW-SELF-006: the journal was tampered with while `tw-core` was not running.
pub(crate) fn journal_restarted(
    host: &Hostname,
    time: Timestamp,
    restarted: JournalRestarted,
) -> Option<Alert> {
    let body = JournalRestarted {
        quarantine: cut(&restarted.quarantine, MAX_REASON_BYTES),
        reason: cut(&restarted.reason, MAX_REASON_BYTES),
        ..restarted
    };
    Some(alert(
        host,
        time,
        self_feature("TW-SELF-006")?,
        Severity::Critical,
        "The journal was tampered with: its chain was set aside and restarted",
        Body::JournalRestarted(body),
    ))
}

/// TW-RSP-001: an address was banned, or would have been.
pub(crate) fn ban(host: &Hostname, time: Timestamp, ban: Ban) -> Option<Alert> {
    let title = if ban.simulated {
        "An address would have been banned (simulation)"
    } else {
        "An address was banned"
    };
    Some(alert(
        host,
        time,
        self_feature("TW-RSP-001")?,
        // The alert before it says how serious it is.
        Severity::Info,
        title,
        Body::Ban(ban),
    ))
}

/// TW-RSP-005, TW-RSP-007 for a theft, or TW-RSP-009 for a tool that controls the machine: a process was paused or ended, or would have been.
pub(crate) fn pause(host: &Hostname, time: Timestamp, pause: Pause) -> Option<Alert> {
    let is_controller = pause.role == Role::Controller;
    let is_named = pause.role == Role::Named;
    let title = match (pause.role.is_theft(), pause.simulated, pause.ended) {
        _ if is_controller && pause.simulated => {
            "A tool to control this machine would have been stopped (simulation)"
        }
        _ if is_controller => "A tool to control this machine was stopped",
        _ if is_named && pause.ended => "A program was ended because you asked for it",
        _ if is_named => "A program was paused because you asked for it",
        (false, true, false) => "A program would have been paused (simulation)",
        (false, true, true) => "A program would have been ended (simulation)",
        (false, false, false) => "A program was paused",
        (false, false, true) => "A program was ended",
        (true, true, false) => "A program that took passwords would have been paused (simulation)",
        (true, true, true) => "A program that took passwords would have been ended (simulation)",
        (true, false, false) => "A program that took passwords was paused",
        (true, false, true) => "A program that took passwords was ended",
    };
    let severity = match pause.simulated {
        true => Severity::Info,
        // Whoever asked for it knows.
        false if is_named => Severity::Info,
        // The alert that says why says all: a second one would only cover it.
        false if is_controller => Severity::Low,
        // Someone has to decide what comes next.
        false => Severity::High,
    };
    let body = Body::Pause(pause);
    let feature = self_feature(body.self_feature()?)?;
    Some(alert(host, time, feature, severity, title, body))
}

/// TW-RSP-008: the network was cut, or is back.
pub(crate) fn network(host: &Hostname, time: Timestamp, change: NetworkChange) -> Option<Alert> {
    let (severity, title) = match change.cut {
        // Whoever is at another session wonders why nothing works.
        true => (Severity::Medium, "The network was cut"),
        false => (Severity::Info, "The network is back"),
    };
    Some(alert(
        host,
        time,
        self_feature("TW-RSP-008")?,
        severity,
        title,
        Body::Network(change),
    ))
}

/// Logs `alert` as one line at warn level. Attacker text (usernames, file names) is in fields,
/// which the logger escapes.
pub(crate) fn log(alert: &Alert) {
    tracing::warn!(
        id = %alert.id,
        feature = %alert.feature,
        severity = %alert.severity,
        title = %alert.title,
        detail = %summary(alert),
        "alert"
    );
}

/// At most `max` bytes of `text`, cut on a character boundary; never empty.
pub(crate) fn cut(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    match &text[..end] {
        "" => "unknown".to_owned(),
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
        Body::Suppression(body) => write!(
            line,
            "{} alerts held back{}",
            body.count,
            held_keys(&body.keys)
        ),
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
            "rules loaded: {}, files refused: {}",
            body.loaded,
            body.refused.len() as u64 + u64::from(body.more)
        ),
        Body::AlertsNotWritten(body) => write!(line, "{} alerts lost", body.lost),
        Body::JournalRestarted(body) => write!(line, "chain restarted: {}", body.reason),
        Body::Ban(body) => write!(
            line,
            "{} for {}, until {}, ban number {}",
            shown(&body.address),
            body.by,
            body.until,
            body.times
        ),
        Body::Pause(body) => write!(
            line,
            "{} (process {} of user {}), {} for {}",
            body.exe.as_str(),
            body.pid,
            body.uid,
            match body.role {
                Role::Writer => "which wrote the files,",
                Role::Parent => "which started what wrote the files,",
                Role::Sender => "which went out after a secret was read,",
                Role::Reader => "which read the secret,",
                Role::Controller => "which lets someone control this machine,",
                Role::Named => "and what it started, as its owner asked,",
            },
            body.by
        ),
        Body::Network(body) => match (body.cut, body.uid) {
            (true, Some(uid)) => write!(line, "cut, asked by the user {uid}"),
            (true, None) => write!(line, "cut"),
            (false, _) => write!(line, "back"),
        },
    };
    line
}

/// The keys a suppression names, for the log: as many as fit in [`MAX_LOGGED_KEYS_BYTES`], then
/// how many more the alert names.
fn held_keys(keys: &[HeldKey]) -> String {
    let mut line = String::new();
    for (n, held) in keys.iter().enumerate() {
        if line.len() >= MAX_LOGGED_KEYS_BYTES {
            let _ = write!(line, ", {} more in the alert", keys.len() - n);
            break;
        }
        line.push_str(if n == 0 { ", among them" } else { "," });
        for part in &held.key {
            let _ = write!(line, " {}={}", part.field, shown(&part.value));
        }
        let _ = write!(line, " ({})", held.count);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn held(user: &[u8], count: u64) -> HeldKey {
        let key = [
            ("target.user", KeyValue::Bytes(user.to_vec())),
            ("target.source_port", KeyValue::Absent),
        ];
        HeldKey {
            count,
            ..held_key(&key)
        }
    }

    #[test]
    fn a_held_key_is_cut_past_128_bytes_and_says_so() {
        let exact = held_key(&[("target.user", KeyValue::Bytes(vec![b'u'; 128]))]);
        assert_eq!((exact.count, exact.key[0].cut), (1, false));
        let long = held_key(&[("target.user", KeyValue::Bytes(vec![b'u'; 129]))]);
        assert!(long.key[0].cut);
        let kept = RawText::new(vec![b'u'; 128]).ok().map(Value::Text);
        assert_eq!(Some(&long.key[0].value), kept.as_ref());
    }

    #[test]
    fn the_log_names_the_keys_held_back_quoted() {
        assert_eq!(held_keys(&[]), "");
        let body = tw_schema::alert::Suppression {
            count: 7,
            first: Timestamp::now(),
            last: Timestamp::now(),
            keys: vec![held(b"root", 3)],
        };
        let alert = alert(
            &Hostname::new("srv-01").unwrap(),
            Timestamp::now(),
            FeatureId::new("TW-IDN-001").unwrap(),
            Severity::High,
            "t",
            Body::Suppression(body),
        );
        let expected = "7 alerts held back, among them target.user=\"root\" \
                        target.source_port=absent (3)";
        assert_eq!(summary(&alert), expected);
        assert_eq!(
            held_keys(&[held(b"root", 3), held(b"a\" (9)", 1)]),
            ", among them target.user=\"root\" target.source_port=absent (3), \
             target.user=\"a\\\" (9)\" target.source_port=absent (1)"
        );
    }

    #[test]
    fn the_log_line_stays_bounded_and_says_how_many_keys_it_leaves_out() {
        let keys = vec![held(&[b'"'; 128], 1); 32];
        let line = held_keys(&keys);
        // Each key takes 311 bytes: 14 of them pass 4096.
        assert!(line.len() < 4096 + 400, "{}", line.len());
        assert!(line.ends_with(", 18 more in the alert"), "{line}");
    }
}

//! What `tracewarden status` shows (TW-UI-001), gathered from the parts of the running daemon.
//!
//! Every source is read without stopping its owner: atomic counters, a short lock on the list
//! of sensor connections and on the journal state, and a bus monitor that never keeps the bus
//! open. The figures are each exact but not all from one instant.

use std::path::Path;
use std::time::Instant;

use serde::Serialize;
use tw_api::{
    AlertStatus, AlertsStatus, ApprovalsStatus, BansStatus, BusStatus, DevicesStatus, JournalHead,
    JournalStatus, LastOpen, ListenerStatus, LoginsStatus, PausesStatus, ProfileStatus,
    RefusedRule, RuleStatus, RulesStatus, SensorConnection, SensorStatus, SeverityStatus,
    ShownValue, Status, SubscriberStatus, WebStatus,
};
use tw_engine::profile::{self, Profile};
use tw_schema::alert::{Alert, Body, HeldKey, Value};
use tw_schema::{Event, RawText, Timestamp};

use crate::auth::AuthCounts;
use crate::bans::BansView;
use crate::bus::BusMonitor;
use crate::config::CoreConfig;
use crate::devices::DevicesView;
use crate::engine::{ApprovalsView, RulesView, alerts};
use crate::journal::OpenReport;
use crate::listener::{ListenerCounts, ListenerView};
use crate::network::NetworkWatch;
use crate::pauses::PausesView;
use crate::rules::RulesLoad;
use crate::storage::{AlertsView, JournalStateView};
use crate::web::WebCounts;

/// How much of an answer, in bytes of JSON, each list may take: an answer holds at most 64 KiB
/// ([`tw_api::MAX_RESPONSE_BYTES`]), and what these leave is far more than the rest needs.
const MAX_RULES_BYTES: usize = 16 * 1024;
const MAX_REFUSED_BYTES: usize = 6 * 1024;
const MAX_ALERTS_BYTES: usize = 22 * 1024;
const MAX_APPROVALS_BYTES: usize = 3 * 1024;
const MAX_CHANGES_BYTES: usize = 3 * 1024;
const MAX_UNKNOWN_BYTES: usize = 512;
const MAX_BANS_BYTES: usize = 4 * 1024;
const MAX_SPARED_BYTES: usize = 2 * 1024;
const MAX_PAUSES_BYTES: usize = 4 * 1024;
const MAX_DEVICES_BYTES: usize = 5 * 1024;

/// Most of a text value shown, in bytes: enough for the file of a browser in a profile, whose name comes last. Less of a text with characters
/// that take up to six bytes each in an answer: someone could fill it with them, and hide the other alerts.
const MAX_VALUE_BYTES: usize = 128;
const MAX_ODD_VALUE_BYTES: usize = 64;

/// Most values shown of each field a detection collected, and most keys of a suppression.
const MAX_VALUES: usize = 3;

/// Longest note or reason shown, in bytes.
const MAX_NOTE_BYTES: usize = 256;

/// Everything status reads, cheap to clone and to hand to another thread.
#[derive(Debug, Clone)]
pub(crate) struct StatusSource {
    pub(crate) started_at: Timestamp,
    pub(crate) started: Instant,
    pub(crate) bus: BusMonitor<Event>,
    pub(crate) listener: ListenerView,
    pub(crate) journal: JournalStateView,
    pub(crate) last_open: LastOpen,
    pub(crate) rules: RulesView,
    pub(crate) refused: Refused,
    pub(crate) alerts: AlertsView,
    /// Whom the engine bans.
    pub(crate) bans: BansView,
    /// What the engine has paused.
    pub(crate) pauses: PausesView,
    /// Whether the network is cut.
    pub(crate) network: NetworkWatch,
    /// What is plugged in.
    pub(crate) devices: DevicesView,
    /// What this machine is said to be.
    pub(crate) profile: ProfileView,
    /// What the owner said is normal.
    pub(crate) approvals: ApprovalsView,
}

impl StatusSource {
    /// The daemon's state now.
    pub(crate) fn status(&self) -> Status {
        let journal = self.journal.read();
        Status {
            version: tw_os::VERSION.to_owned(),
            started_at: self.started_at,
            uptime_secs: self.started.elapsed().as_secs(),
            sensor: SensorStatus {
                connections: self
                    .listener
                    .sensors()
                    .into_iter()
                    .map(|sensor| SensorConnection {
                        pid: sensor.pid,
                        since: sensor.since,
                    })
                    .collect(),
            },
            bus: self.bus_status(),
            listener: listener_status(self.listener.counts()),
            logins: logins_status(self.listener.auth_counts()),
            web: web_status(self.listener.web_counts()),
            journal: JournalStatus {
                head: journal.head.map(|anchor| JournalHead {
                    seq: anchor.seq,
                    hash: anchor.hash.to_string(),
                }),
                segments: journal.segments as u64,
                last_open: self.last_open,
            },
            rules: self.rules_status(),
            profile: self.profile.0.clone(),
            alerts: {
                let alerts = self.alerts.read();
                AlertsStatus {
                    latest: fit(alerts.latest, MAX_ALERTS_BYTES),
                    ..alerts
                }
            },
            bans: {
                let bans = self.bans.read();
                BansStatus {
                    latest: fit(bans.latest, MAX_BANS_BYTES),
                    latest_spared: fit(bans.latest_spared, MAX_SPARED_BYTES),
                    ..bans
                }
            },
            pauses: {
                let pauses = self.pauses.read();
                PausesStatus {
                    latest: fit(pauses.latest, MAX_PAUSES_BYTES),
                    ..pauses
                }
            },
            network: self.network.status(),
            approvals: {
                let approvals = self.approvals.read();
                let all = approvals.list.len();
                let list = fit(approvals.list, MAX_APPROVALS_BYTES);
                ApprovalsStatus {
                    more: (all - list.len()) as u64,
                    list,
                    ..approvals
                }
            },
            devices: {
                let devices = self.devices.read();
                let all = devices.present.len();
                let present = fit(devices.present, MAX_DEVICES_BYTES);
                DevicesStatus {
                    present_more: (all - present.len()) as u64,
                    present,
                    ..devices
                }
            },
        }
    }

    fn rules_status(&self) -> RulesStatus {
        let mut rules = self.rules.read();
        let loaded = rules.len();
        // The most active first; the sort keeps the order loaded otherwise.
        rules.sort_by_key(|rule: &RuleStatus| {
            std::cmp::Reverse((rule.alerts, rule.held_back, rule.keys))
        });
        let rules = fit(rules, MAX_RULES_BYTES);
        RulesStatus {
            loaded: loaded as u64,
            rules_more: (loaded - rules.len()) as u64,
            rules,
            refused: self.refused.shown.clone(),
            refused_more: self.refused.more,
        }
    }

    fn bus_status(&self) -> BusStatus {
        // Both are `None` only once the bus is gone, during shutdown: zeros then.
        let totals = self.bus.stats().unwrap_or_default();
        BusStatus {
            published: totals.published,
            delivered: totals.delivered,
            dropped: totals.dropped,
            subscribers: self
                .bus
                .subscriber_stats()
                .unwrap_or_default()
                .into_iter()
                .map(|subscriber| SubscriberStatus {
                    name: subscriber.name.to_owned(),
                    delivered: subscriber.delivered,
                    dropped: subscriber.dropped,
                })
                .collect(),
        }
    }
}

fn listener_status(counts: ListenerCounts) -> ListenerStatus {
    ListenerStatus {
        accepted: counts.accepted,
        refused_peer: counts.refused_peer,
        refused_busy: counts.refused_busy,
        events: counts.events,
        closed_clean: counts.closed_clean,
        bad_preamble: counts.bad_preamble,
        empty: counts.empty,
        oversized: counts.oversized,
        truncated: counts.truncated,
        invalid: counts.invalid,
        io_errors: counts.io_errors,
        cut_at_shutdown: counts.cut_at_shutdown,
    }
}

fn logins_status(counts: AuthCounts) -> LoginsStatus {
    LoginsStatus {
        attempts: counts.events,
        ignored: counts.ignored,
        untrusted: counts.untrusted,
        malformed: counts.malformed,
    }
}

fn web_status(counts: WebCounts) -> WebStatus {
    WebStatus {
        requests: counts.requests,
        kept: counts.events,
        held_back: counts.held_back,
        unreadable: counts.unreadable,
    }
}

/// What the journal's last open found, in the API's terms.
pub(crate) fn last_open(report: &OpenReport) -> LastOpen {
    let crashes = u32::try_from(report.crashes.len()).unwrap_or(u32::MAX);
    match (&report.tampered, crashes) {
        (Some(_), crashes) => LastOpen::Quarantined { crashes },
        (None, 0) => LastOpen::Clean,
        (None, crashes) => LastOpen::CrashCut { crashes },
    }
}

/// The profile and what it changed, once: both are read when `tw-core` starts.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProfileView(ProfileStatus);

impl ProfileView {
    /// Gives each rule of `load` the severity that `config` says, and remembers which changed.
    pub(crate) fn of(config: &CoreConfig, load: &mut RulesLoad) -> Self {
        let name = config.profile;
        let profile = name.profile().unwrap_or_else(|error| {
            // The tests read all of them, so this never happens. Detection must go on if it does.
            tracing::error!(%name, %error, "the profile cannot be read: the rules keep their severity");
            Profile::default()
        });
        let applied = profile::apply(&mut load.rules, &profile, &config.severity);
        for rule in &applied.unknown {
            tracing::warn!(%rule, "[severity] names a rule that is not loaded");
        }
        tracing::info!(%name, changed = applied.changed.len(), "profile");
        let changes = applied.changed.iter().map(|changed| SeverityStatus {
            rule: changed.rule.to_string(),
            title: changed.title.clone(),
            from: changed.from.to_string(),
            to: changed.to.to_string(),
            own: changed.is_own,
        });
        let changes = fit(changes, MAX_CHANGES_BYTES);
        Self(ProfileStatus {
            name: name.to_string(),
            changes_more: (applied.changed.len() - changes.len()) as u64,
            changes,
            unknown: fit(
                applied.unknown.iter().map(ToString::to_string),
                MAX_UNKNOWN_BYTES,
            ),
        })
    }
}

/// The folders and files refused when the rules were loaded, as status shows them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Refused {
    shown: Vec<RefusedRule>,
    more: u64,
}

impl Refused {
    /// Those of `load`, named under `rules_dir`.
    pub(crate) fn of(load: &RulesLoad, rules_dir: &Path) -> Self {
        let each = load.refused.iter().map(|refused| RefusedRule {
            file: alerts::file_name(&refused.file, rules_dir),
            reason: alerts::cut(&refused.reason, MAX_NOTE_BYTES),
        });
        let shown = fit(each, MAX_REFUSED_BYTES);
        Self {
            more: (load.refused.len() - shown.len()) as u64,
            shown,
        }
    }
}

/// The first of `items` whose JSON takes at most `max` bytes together.
pub(crate) fn fit<T: Serialize>(items: impl IntoIterator<Item = T>, max: usize) -> Vec<T> {
    let mut left = max;
    items
        .into_iter()
        .take_while(|item| {
            // One more byte for the comma.
            let len = serde_json::to_string(item).map_or(usize::MAX, |json| json.len() + 1);
            let fits = len <= left;
            left = left.saturating_sub(len);
            fits
        })
        .collect()
}

/// `alert`, written as record `seq`, in short.
pub(crate) fn alert_status(seq: u64, alert: &Alert) -> AlertStatus {
    let mut status = AlertStatus {
        seq,
        time: alert.time,
        feature: alert.feature.to_string(),
        severity: alert.severity.to_string(),
        title: alert.title.clone(),
        key: Vec::new(),
        count: None,
        repeat: false,
        values: Vec::new(),
        values_more: 0,
        note: String::new(),
        asked: None,
        process: None,
    };
    match &alert.body {
        Body::Detection(detection) => {
            status.key = detection
                .key
                .iter()
                .map(|part| shown(&part.field, &part.value, false))
                .collect();
            status.count = Some(detection.count);
            status.repeat = detection.repeat;
            for collected in &detection.collected {
                // Of each field, so that many usernames do not hide which service was tried.
                let values = collected.values.iter().take(MAX_VALUES);
                let values = values.map(|kept| shown(&collected.field, &kept.value, kept.cut));
                status.values.extend(values);
                let left_out = collected.values.len().saturating_sub(MAX_VALUES);
                status.values_more += left_out as u64 + u64::from(collected.others);
            }
        }
        Body::Suppression(suppression) => {
            status.count = Some(suppression.count);
            // The first field of a key says most: the source, usually.
            let first = |held: &HeldKey| {
                let part = held.key.first()?;
                Some(shown(&part.field, &part.value, part.cut))
            };
            status.values = suppression
                .keys
                .iter()
                .filter_map(first)
                .take(MAX_VALUES)
                .collect();
            status.values_more = (suppression.keys.len() - status.values.len()) as u64;
            status.note = "alerts held back by the rate limits".to_owned();
        }
        Body::Pause(pause) => {
            // Which program it was, as in the alert that had it stopped.
            let tool = pause
                .tool
                .as_ref()
                .map(|tool| ("target.tool", tool.as_str()));
            let named = [tool, Some(("actor.exe", pause.exe.as_str()))];
            let named = named.into_iter().flatten();
            status.key = named
                .filter_map(|(field, text)| {
                    Some(shown(field, &Value::Text(RawText::new(text).ok()?), false))
                })
                .collect();
            status.note = alerts::cut(&alerts::summary(alert), MAX_NOTE_BYTES);
        }
        // The title says it all.
        Body::Network(_) => {}
        _ => status.note = alerts::cut(&alerts::summary(alert), MAX_NOTE_BYTES),
    }
    status
}

/// A value of `field`, cut to what status shows; `cut` tells whether it already was.
fn shown(field: &str, value: &Value, cut: bool) -> ShownValue {
    let (value, cut) = match value {
        Value::Text(text) => {
            let is_plain = std::str::from_utf8(text.as_bytes())
                .is_ok_and(|text| !text.contains(char::is_control));
            let most = if is_plain {
                MAX_VALUE_BYTES
            } else {
                MAX_ODD_VALUE_BYTES
            };
            let (text, original) = RawText::truncating_to(text.as_bytes(), most);
            (Value::Text(text), cut || original.is_some())
        }
        other => (other.clone(), cut),
    };
    ShownValue {
        field: field.to_owned(),
        value,
        cut,
    }
}

#[cfg(test)]
mod tests;

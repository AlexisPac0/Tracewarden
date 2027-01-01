//! `tracewarden watch` (TW-UI-003): shows each alert as it is raised.
//!
//! It asks `tw-core` for its status every [`INTERVAL`] and shows the alerts it had not seen: the
//! same request as `tracewarden status`, with the same rights. Silence must mean "nothing
//! happened", so what it cannot show is said: alerts that did not fit in the answer, and a
//! `tw-core` that stops answering, since stopping it is the first thing an intruder would try.

use std::time::Duration;

use tw_api::{AlertStatus, Status};
use tw_schema::Timestamp;
use tw_schema::alert::Severity;

use crate::capture::{self, Heard, Spotted};
use crate::packages::Bad;
use crate::status::{self, StatusError};

/// How often `tw-core` is asked.
pub const INTERVAL: Duration = Duration::from_secs(2);

/// How many times in a row `tw-core` may fail to answer before it is reported: enough for a
/// restart to go unnoticed.
pub const PATIENCE: u32 = 5;

/// Something to tell the user.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum News {
    /// Watching started; `raised` alerts were raised before, since `tw-core` started.
    Started {
        /// How many.
        raised: u64,
    },
    /// An alert.
    Alert(Box<AlertStatus>),
    /// Alerts were raised but did not fit in the answer.
    Missed(u64),
    /// `tw-core` does not answer any more.
    Silent {
        /// Why.
        reason: String,
        /// Whether it runs, and does not answer this user.
        refused: bool,
    },
    /// `tw-core` answers again.
    Back,
    /// A program that is not expected uses the webcam or the microphone, or records the screen, through PipeWire. It comes from this session, and is
    /// not in the journal.
    Spotted(Box<Spotted>),
    /// Packages that are installed, and that the list of today says are malicious. It comes from this session, and is not in the journal.
    Packages(Vec<Bad>),
    /// Programs behind PipeWire are not watched, for the reason given.
    Deaf(String),
}

impl From<Heard> for News {
    fn from(heard: Heard) -> Self {
        match heard {
            Heard::Spotted(spotted) => Self::Spotted(Box::new(spotted)),
            Heard::Deaf(reason) => Self::Deaf(reason),
        }
    }
}

impl News {
    /// Whether it is at least as serious as `least`. What is not an alert always is.
    #[must_use]
    pub fn is_at_least(&self, least: Severity) -> bool {
        match self {
            Self::Alert(alert) => is_at_least(alert, least),
            Self::Spotted(spotted) => spotted.severity >= least,
            _ => true,
        }
    }
}

/// Tells what is new in each answer. It keeps no more than where it got to.
#[derive(Debug, Clone, Default)]
pub struct Watcher {
    seen: Option<Seen>,
    failures: u32,
}

/// The last answer, in short.
#[derive(Debug, Clone, Copy)]
struct Seen {
    /// When that `tw-core` started: another value means another `tw-core`.
    started_at: Timestamp,
    /// How many alerts it had written.
    written: u64,
    /// The journal number of the last one shown.
    last: Option<u64>,
}

impl Watcher {
    /// What is new since the last call, oldest first. The first answer only sets the starting
    /// point.
    pub fn look(&mut self, answer: &Result<Status, StatusError>) -> Vec<News> {
        let status = match answer {
            Ok(status) => status,
            Err(error) => {
                self.failures = self.failures.saturating_add(1);
                let report = self.failures == PATIENCE;
                return Vec::from_iter(report.then(|| News::Silent {
                    reason: error.to_string(),
                    refused: matches!(
                        error,
                        StatusError::PermissionDenied { .. } | StatusError::Refused
                    ),
                }));
            }
        };
        let mut news = Vec::new();
        if self.failures >= PATIENCE {
            news.push(News::Back);
        }
        self.failures = 0;
        let alerts = &status.alerts;
        match self.seen {
            None => news.push(News::Started {
                raised: alerts.written,
            }),
            Some(seen) => {
                // After a restart, every alert is new, and numbers may start again: a journal
                // that was tampered with is set aside and another one begins.
                let restarted = seen.started_at != status.started_at;
                let (before, last) = if restarted {
                    (0, None)
                } else {
                    (seen.written, seen.last)
                };
                let new = |alert: &&AlertStatus| last.is_none_or(|last| alert.seq > last);
                let shown: Vec<&AlertStatus> = alerts.latest.iter().filter(new).collect();
                let missed = alerts
                    .written
                    .saturating_sub(before)
                    .saturating_sub(shown.len() as u64);
                if missed > 0 {
                    news.push(News::Missed(missed));
                }
                // The answer has the newest first.
                let shown = shown.into_iter().rev().cloned();
                news.extend(shown.map(|alert| News::Alert(Box::new(alert))));
            }
        }
        self.seen = Some(Seen {
            started_at: status.started_at,
            written: alerts.written,
            last: alerts.latest.first().map(|alert| alert.seq),
        });
        news
    }
}

/// Whether `alert` is at least as serious as `least`. A severity this version does not know
/// counts as serious.
#[must_use]
pub fn is_at_least(alert: &AlertStatus, least: Severity) -> bool {
    severity(alert).is_none_or(|severity| severity >= least)
}

/// The severity of `alert`, if this version knows it.
pub(crate) fn severity(alert: &AlertStatus) -> Option<Severity> {
    [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ]
    .into_iter()
    .find(|severity| severity.as_str() == alert.severity)
}

/// One line for a terminal, or two for an alert that has details, ending with a newline.
/// Everything that comes from `tw-core` is escaped.
#[must_use]
pub fn render(news: &News) -> String {
    match news {
        News::Started { raised } => format!(
            "watching for alerts; {} before now, see `tracewarden status`\n",
            status::plural(*raised, "alert", "alerts")
        ),
        News::Alert(alert) => status::alert_lines(alert, ""),
        News::Missed(count) => format!(
            "{} not shown, too many at once: they are in the journal\n",
            status::plural(*count, "alert", "alerts")
        ),
        News::Silent { reason, .. } => format!("NOT WATCHING: {reason}\n"),
        News::Back => "watching again\n".to_owned(),
        News::Spotted(spotted) => format!(
            "{} {} {} {}\n    {}; not in the journal\n",
            spotted.time,
            spotted.severity,
            status::escape(&spotted.feature),
            status::escape(&spotted.title),
            capture::detail(&spotted.user)
        ),
        News::Packages(bad) => bad
            .iter()
            .map(|bad| {
                let package = &bad.package;
                format!(
                    "a package is now known as malicious: {} {} in {}; not in the journal\n",
                    status::escape(&package.name),
                    status::escape(&package.version),
                    status::escape(&package.folder)
                )
            })
            .collect(),
        News::Deaf(reason) => {
            format!("webcam and microphone: programs behind PipeWire are not watched: {reason}\n")
        }
    }
}

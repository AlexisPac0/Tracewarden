//! Getting every alert into the journal, or saying which did not make it (ADR 0013).
//!
//! - An alert the journal cannot take now (a full disk, for example) waits in a buffer of at
//!   most [`MAX_PENDING_BYTES`], tried again every [`RETRY_EVERY`]. Alerts are written in the
//!   order they were raised, so new ones queue behind it.
//! - When the buffer is full, the alerts already in it are kept, since they show how an attack
//!   started, and the new ones are lost. Each is still in its log line.
//! - Once nothing waits any more, lost alerts are reported by a TW-SELF-010 alert.
//!
//! A journal that refuses every later write ends all this: storage stops, and `tw-core` with it.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use tw_api::{AlertStatus, AlertsStatus, AskedStatus, ProcessStatus};
use tw_schema::alert::{Alert, AlertsNotWritten};
use tw_schema::{Hostname, Timestamp};

use crate::engine::{Raised, alerts};
use crate::journal::{Journal, JournalError, RecordKind};
use crate::status;

/// Most JSON kept waiting for the journal.
const MAX_PENDING_BYTES: usize = 8 * 1024 * 1024;

/// How many of the latest alerts written status shows.
const LATEST: usize = 20;

/// How long between two attempts.
const RETRY_EVERY: Duration = Duration::from_secs(5);

/// Where alerts are written: the journal, or a failing one in tests.
pub(super) trait AlertSink {
    /// Appends an encoded `tw.alert/1` alert.
    fn append_alert_json(&mut self, json: &str) -> Result<u64, JournalError>;
}

impl AlertSink for Journal {
    fn append_alert_json(&mut self, json: &str) -> Result<u64, JournalError> {
        self.append_record(RecordKind::Alert, json.as_bytes())
    }
}

/// How many alerts were written, wait or were lost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Delivered {
    pub(super) written: u64,
    pub(super) pending: usize,
    pub(super) lost: u64,
}

/// An alert that waits.
#[derive(Debug)]
struct Pending {
    /// Encoded, to count its size exactly.
    json: String,
    /// What the owner can say is normal, and what they can have stopped.
    asked: Option<AskedStatus>,
    process: Option<ProcessStatus>,
}

/// The alerts on their way to the journal.
#[derive(Debug)]
pub(super) struct Delivery {
    host: Hostname,
    /// Oldest first.
    pending: VecDeque<Pending>,
    pending_bytes: usize,
    /// When the journal may be tried again; `None` if it took the last alert.
    retry_at: Option<Instant>,
    written: u64,
    /// Sequence number of the last alert written.
    last_seq: u64,
    lost: u64,
    /// The part of `lost` that TW-SELF-010 alerts reported.
    reported: u64,
    /// The latest written, newest first.
    latest: VecDeque<AlertStatus>,
    /// Those written since they were last taken, for the history.
    fresh: Vec<AlertStatus>,
}

impl Delivery {
    pub(super) fn new(host: Hostname) -> Self {
        Self {
            host,
            pending: VecDeque::new(),
            pending_bytes: 0,
            retry_at: None,
            written: 0,
            last_seq: 0,
            lost: 0,
            reported: 0,
            latest: VecDeque::new(),
            fresh: Vec::new(),
        }
    }

    pub(super) fn counts(&self) -> Delivered {
        Delivered {
            written: self.written,
            pending: self.pending.len(),
            lost: self.lost,
        }
    }

    /// Takes the alerts written since the last call, in order.
    pub(super) fn take_fresh(&mut self) -> Vec<AlertStatus> {
        std::mem::take(&mut self.fresh)
    }

    /// What status shows of the alerts.
    pub(super) fn status(&self) -> AlertsStatus {
        AlertsStatus {
            written: self.written,
            pending: self.pending.len() as u64,
            lost: self.lost,
            latest: self.latest.iter().cloned().collect(),
        }
    }

    /// Writes `alert`, or keeps it for later.
    ///
    /// # Errors
    ///
    /// Fails when the journal refuses every later write.
    pub(super) fn deliver(
        &mut self,
        sink: &mut impl AlertSink,
        raised: Raised,
        now: Instant,
    ) -> Result<(), JournalError> {
        match raised.alert.to_json() {
            Ok(json) => self.keep(Pending {
                json,
                asked: raised.asked,
                process: raised.process,
            }),
            // No later attempt would do better.
            Err(error) => self.lose(1, &format!("cannot be encoded: {error}")),
        }
        self.retry_if_due(sink, now)
    }

    /// Writes what waits, if it is time to.
    ///
    /// # Errors
    ///
    /// Fails when the journal refuses every later write.
    pub(super) fn retry_if_due(
        &mut self,
        sink: &mut impl AlertSink,
        now: Instant,
    ) -> Result<(), JournalError> {
        if self.retry_at.is_some_and(|at| now < at) {
            return Ok(());
        }
        self.flush(sink, now)
    }

    /// Tries a last time, whenever the last attempt was; what still waits is then lost.
    ///
    /// # Errors
    ///
    /// Fails when the journal refuses every later write.
    pub(super) fn finish(
        &mut self,
        sink: &mut impl AlertSink,
        now: Instant,
    ) -> Result<(), JournalError> {
        self.flush(sink, now)?;
        self.abandon(0, "the journal did not take them before tw-core stopped");
        Ok(())
    }

    /// Counts what waits, and `more` alerts never delivered, as lost, because nothing will be
    /// written any more.
    pub(super) fn abandon(&mut self, more: usize, why: &str) {
        let left = (self.pending.len() + more) as u64;
        self.pending.clear();
        self.pending_bytes = 0;
        if left > 0 {
            self.lose(left, why);
        }
    }

    fn keep(&mut self, pending: Pending) {
        if self.pending_bytes + pending.json.len() > MAX_PENDING_BYTES {
            self.lose(1, "too many alerts already wait for the journal");
            return;
        }
        self.pending_bytes += pending.json.len();
        self.pending.push_back(pending);
    }

    fn flush(&mut self, sink: &mut impl AlertSink, now: Instant) -> Result<(), JournalError> {
        while let Some(first) = self.pending.front() {
            if !self.wrote(sink.append_alert_json(&first.json), now)? {
                return Ok(());
            }
            if let Some(pending) = self.pending.pop_front() {
                self.pending_bytes -= pending.json.len();
                if let Ok(alert) = Alert::from_json(pending.json.as_bytes()) {
                    self.show(&alert, pending.asked, pending.process);
                }
            }
        }
        self.report_lost(sink, now)
    }

    /// Raises TW-SELF-010 for the alerts lost since the last one.
    fn report_lost(&mut self, sink: &mut impl AlertSink, now: Instant) -> Result<(), JournalError> {
        if self.lost == self.reported {
            return Ok(());
        }
        let body = AlertsNotWritten {
            lost: self.lost - self.reported,
            lost_total: self.lost,
        };
        let alert = alerts::alerts_not_written(&self.host, Timestamp::now(), body);
        let Some((alert, json)) = alert.and_then(|a| a.to_json().ok().map(|json| (a, json))) else {
            return Ok(());
        };
        if self.wrote(sink.append_alert_json(&json), now)? {
            self.reported = self.lost;
            self.show(&alert, None, None);
            alerts::log(&alert);
        }
        Ok(())
    }

    /// Takes note of an attempt; returns whether the alert was written.
    fn wrote(
        &mut self,
        result: Result<u64, JournalError>,
        now: Instant,
    ) -> Result<bool, JournalError> {
        match result {
            Err(JournalError::Poisoned) => Err(JournalError::Poisoned),
            Ok(seq) => {
                self.written += 1;
                self.last_seq = seq;
                if self.retry_at.take().is_some() {
                    tracing::info!("journal: alerts are written again");
                }
                Ok(true)
            }
            Err(error) => {
                if self.retry_at.is_none() {
                    tracing::error!(
                        %error,
                        "journal: an alert could not be written, it is kept and tried again"
                    );
                }
                self.retry_at = Some(now + RETRY_EVERY);
                Ok(false)
            }
        }
    }

    /// Keeps the alert just written for status.
    fn show(&mut self, alert: &Alert, asked: Option<AskedStatus>, process: Option<ProcessStatus>) {
        self.latest.truncate(LATEST - 1);
        let mut alert = status::alert_status(self.last_seq, alert);
        alert.asked = asked;
        alert.process = process;
        self.fresh.push(alert.clone());
        self.latest.push_front(alert);
    }

    fn lose(&mut self, count: u64, why: &str) {
        let before = self.lost;
        self.lost += count;
        // Logged on the 1st, 2nd, 4th, 8th... alert lost: visible, without flooding the log.
        if before.checked_ilog2() != self.lost.checked_ilog2() {
            tracing::error!(
                lost = self.lost,
                why,
                "journal: alerts are lost, they are in the log only"
            );
        }
    }
}

#[cfg(test)]
mod tests;

use std::io;

use tw_schema::EventId;
use tw_schema::alert::{Body, EventsDropped, FeatureId, Severity};

use super::*;

/// How the fake journal takes the next writes.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Works,
    Full,
    Poisoned,
}

struct Sink {
    mode: Mode,
    /// Fails once this many more alerts were written.
    room: usize,
    attempts: usize,
    alerts: Vec<Alert>,
}

impl AlertSink for Sink {
    fn append_alert_json(&mut self, json: &str) -> Result<u64, JournalError> {
        self.attempts += 1;
        match self.mode {
            Mode::Works if self.room > 0 => {
                self.room -= 1;
                self.alerts.push(Alert::from_json(json.as_bytes()).unwrap());
                Ok(self.alerts.len() as u64)
            }
            Mode::Works | Mode::Full => Err(JournalError::Io {
                path: "journal".into(),
                source: io::Error::from(io::ErrorKind::StorageFull),
            }),
            Mode::Poisoned => Err(JournalError::Poisoned),
        }
    }
}

impl Sink {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            room: usize::MAX,
            attempts: 0,
            alerts: Vec::new(),
        }
    }

    /// What was written: the number of each test alert, or `lost n of total`.
    fn written(&self) -> Vec<String> {
        let shown = |alert: &Alert| match &alert.body {
            Body::EventsDropped(body) => body.dropped.to_string(),
            Body::AlertsNotWritten(body) => {
                assert_eq!(alert.feature.as_str(), "TW-SELF-010");
                assert_eq!(alert.host.as_ref(), "srv-01");
                format!("lost {} of {}", body.lost, body.lost_total)
            }
            other => panic!("unexpected {other:?}"),
        };
        self.alerts.iter().map(shown).collect()
    }
}

fn delivery() -> Delivery {
    Delivery::new(Hostname::new("srv-01").unwrap())
}

fn alert(n: u64) -> Alert {
    Alert {
        id: EventId::generate(),
        // Fixed, so alerts differ in length only by their number.
        time: Timestamp::from_unix_nanos(1_797_000_000_000_000_000).unwrap(),
        host: Hostname::new("srv-01").unwrap(),
        feature: FeatureId::new("TW-SELF-008").unwrap(),
        severity: Severity::High,
        title: "t".to_owned(),
        rule: None,
        suppressed: None,
        body: Body::EventsDropped(EventsDropped {
            dropped: n,
            dropped_total: n,
        }),
    }
}

fn counts(written: u64, pending: usize, lost: u64) -> Delivered {
    Delivered {
        written,
        pending,
        lost,
    }
}

const SECOND: Duration = Duration::from_secs(1);

#[test]
fn alerts_the_journal_takes_are_written_at_once() {
    let (mut delivery, mut sink) = (delivery(), Sink::new(Mode::Works));
    let now = Instant::now();
    delivery.deliver(&mut sink, alert(1).into(), now).unwrap();
    delivery.deliver(&mut sink, alert(2).into(), now).unwrap();
    assert_eq!(sink.written(), ["1", "2"]);
    assert_eq!(delivery.counts(), counts(2, 0, 0));
}

#[test]
fn an_alert_a_full_disk_refuses_waits_and_is_tried_every_5_seconds() {
    let (mut delivery, mut sink) = (delivery(), Sink::new(Mode::Full));
    let start = Instant::now();
    delivery.deliver(&mut sink, alert(1).into(), start).unwrap();
    assert_eq!((sink.attempts, delivery.counts()), (1, counts(0, 1, 0)));
    // New alerts wait behind it: no attempt before 5 seconds, whatever comes.
    let early = start + 5 * SECOND - Duration::from_nanos(1);
    delivery.deliver(&mut sink, alert(2).into(), early).unwrap();
    delivery.retry_if_due(&mut sink, early).unwrap();
    assert_eq!((sink.attempts, delivery.counts()), (1, counts(0, 2, 0)));
    // Still full: one attempt, and 5 more seconds.
    delivery
        .retry_if_due(&mut sink, start + 5 * SECOND)
        .unwrap();
    delivery
        .retry_if_due(&mut sink, start + 9 * SECOND)
        .unwrap();
    assert_eq!(sink.attempts, 2);
    // Space again: everything, in the order raised, and nothing lost to report.
    sink.mode = Mode::Works;
    delivery
        .retry_if_due(&mut sink, start + 10 * SECOND)
        .unwrap();
    assert_eq!(sink.written(), ["1", "2"]);
    assert_eq!(delivery.counts(), counts(2, 0, 0));
    assert_eq!(delivery.retry_at, None);
    // Back to normal: no wait for the next one.
    delivery
        .deliver(&mut sink, alert(3).into(), start + 10 * SECOND)
        .unwrap();
    assert_eq!(sink.written(), ["1", "2", "3"]);
}

#[test]
fn an_alert_is_never_written_twice_when_the_disk_fills_again() {
    let (mut delivery, mut sink) = (delivery(), Sink::new(Mode::Full));
    let start = Instant::now();
    for n in 1..=3 {
        delivery.deliver(&mut sink, alert(n).into(), start).unwrap();
    }
    sink.mode = Mode::Works;
    sink.room = 2;
    delivery
        .retry_if_due(&mut sink, start + 5 * SECOND)
        .unwrap();
    assert_eq!(delivery.counts(), counts(2, 1, 0));
    sink.room = 9;
    delivery
        .retry_if_due(&mut sink, start + 10 * SECOND)
        .unwrap();
    assert_eq!(sink.written(), ["1", "2", "3"]);
}

#[test]
fn past_8_mib_the_oldest_are_kept_and_the_newest_lost_then_reported() {
    let (mut delivery, mut sink) = (delivery(), Sink::new(Mode::Full));
    let start = Instant::now();
    let each = alert(1_000_000).to_json().unwrap().len();
    let fit = 8 * 1024 * 1024 / each;
    for n in 0..fit + 7 {
        // Numbers of the same length, so every alert is.
        delivery
            .deliver(&mut sink, alert(1_000_000 + n as u64).into(), start)
            .unwrap();
    }
    assert_eq!(delivery.counts(), counts(0, fit, 7));

    sink.mode = Mode::Works;
    delivery
        .retry_if_due(&mut sink, start + 5 * SECOND)
        .unwrap();
    let written = sink.written();
    assert_eq!(written.len(), fit + 1);
    assert_eq!(written[0], "1000000");
    assert_eq!(written[fit - 1], (1_000_000 + fit - 1).to_string());
    assert_eq!(written[fit], "lost 7 of 7");
    // Reported once, and there is room again.
    delivery
        .deliver(&mut sink, alert(1).into(), start + 5 * SECOND)
        .unwrap();
    assert_eq!(sink.written().len(), fit + 2);
    assert_eq!(delivery.counts(), counts(fit as u64 + 2, 0, 7));
    assert_eq!(delivery.pending_bytes, 0);
}

#[test]
fn a_loss_the_journal_cannot_take_either_is_reported_later_with_the_next_ones() {
    let (mut delivery, mut sink) = (delivery(), Sink::new(Mode::Full));
    let start = Instant::now();
    let mut bad = alert(1);
    bad.title = String::new();
    delivery
        .deliver(&mut sink, bad.clone().into(), start)
        .unwrap();
    delivery
        .deliver(&mut sink, bad.clone().into(), start)
        .unwrap();
    assert_eq!((sink.attempts, delivery.counts()), (1, counts(0, 0, 2)));
    sink.mode = Mode::Works;
    delivery
        .retry_if_due(&mut sink, start + 4 * SECOND)
        .unwrap();
    assert_eq!(sink.attempts, 1);
    delivery
        .retry_if_due(&mut sink, start + 5 * SECOND)
        .unwrap();
    delivery
        .deliver(&mut sink, bad.clone().into(), start + 6 * SECOND)
        .unwrap();
    assert_eq!(sink.written(), ["lost 2 of 2", "lost 1 of 3"]);
}

#[test]
fn status_shows_the_20_latest_alerts_written_newest_first() {
    let (mut delivery, mut sink) = (delivery(), Sink::new(Mode::Works));
    let start = Instant::now();
    for n in 1..=25 {
        delivery.deliver(&mut sink, alert(n).into(), start).unwrap();
    }
    sink.mode = Mode::Full;
    delivery
        .deliver(&mut sink, alert(26).into(), start)
        .unwrap();
    let status = delivery.status();
    assert_eq!((status.written, status.pending, status.lost), (25, 1, 0));
    let seqs: Vec<u64> = status.latest.iter().map(|alert| alert.seq).collect();
    assert_eq!(seqs, (6..=25).rev().collect::<Vec<u64>>());
    assert!(status.latest[0].note.starts_with("missed 25 events"));
    // One that waited is shown once written, and so is the report on those lost.
    let mut bad = alert(27);
    bad.title = String::new();
    delivery
        .deliver(&mut sink, bad.clone().into(), start)
        .unwrap();
    sink.mode = Mode::Works;
    delivery
        .retry_if_due(&mut sink, start + 5 * SECOND)
        .unwrap();
    let latest = delivery.status().latest;
    assert_eq!((latest[0].seq, &latest[0].feature[..]), (27, "TW-SELF-010"));
    assert!(latest[1].note.starts_with("missed 26 events"));
    assert_eq!(latest.len(), 20);
}

#[test]
fn stopping_tries_a_last_time_without_waiting() {
    let (mut delivery, mut sink) = (delivery(), Sink::new(Mode::Full));
    let now = Instant::now();
    delivery.deliver(&mut sink, alert(1).into(), now).unwrap();
    sink.mode = Mode::Works;
    delivery.finish(&mut sink, now).unwrap();
    assert_eq!(sink.written(), ["1"]);
    assert_eq!(delivery.counts(), counts(1, 0, 0));
}

#[test]
fn what_still_waits_when_it_stops_is_counted_as_lost() {
    let (mut delivery, mut sink) = (delivery(), Sink::new(Mode::Full));
    let now = Instant::now();
    delivery.deliver(&mut sink, alert(1).into(), now).unwrap();
    delivery.deliver(&mut sink, alert(2).into(), now).unwrap();
    delivery.finish(&mut sink, now).unwrap();
    assert_eq!((sink.attempts, delivery.counts()), (2, counts(0, 0, 2)));
}

#[test]
fn a_journal_that_refuses_every_write_is_an_error() {
    let (mut delivery, mut sink) = (delivery(), Sink::new(Mode::Poisoned));
    let now = Instant::now();
    assert!(matches!(
        delivery.deliver(&mut sink, alert(1).into(), now),
        Err(JournalError::Poisoned)
    ));
    // The caller stops: the alert that waits, and 3 more it still had, are lost.
    delivery.abandon(3, "stopped");
    assert_eq!(delivery.counts(), counts(0, 0, 4));
}

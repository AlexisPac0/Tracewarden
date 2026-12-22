//! The engine thread: every event of the bus goes through every rule, and what they report
//! becomes alerts (ADR 0013).
//!
//! - The thread reads `tw-core`'s clock once per event and passes that time to every rule.
//! - A firing becomes a `detection` alert, unless the rate limits hold it back; those held back
//!   are counted in the rule's next alert, or in a `suppression` alert a minute later that
//!   names a sample of their keys.
//! - Refused rule files raise TW-SELF-009 at start; a rule that drops keys, and events the bus
//!   dropped for the engine (checked every second, reported at most once an hour), raise
//!   TW-SELF-008.
//! - Every alert raised is logged once at warn level, then handed to the storage thread over a
//!   bounded channel; the engine waits when the channel is full.
//!
//! The thread stops once the bus is closed and its queue drained, and drops its end of the
//! channel, which lets storage finish.
//!
//! The thread reads the time from a [`Clock`]: the system's in production, one a test moves by
//! hand to check what happens an hour later.

mod alerts;
mod drops;
mod limits;
mod sample;

use std::io;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_engine::{RuleState, Signal};
use tw_schema::alert::Alert;
use tw_schema::{Event, Hostname, Timestamp};

use crate::bus::{BusMonitor, Recv, Subscriber};
use crate::rules::RulesLoad;
use alerts::RuleInfo;
use drops::DropReporter;
use limits::{Held, Limits, Verdict};

/// How often the engine checks its drop count and the alerts held back.
const TICK: Duration = Duration::from_secs(1);

/// What the engine works with.
#[derive(Debug)]
pub struct EngineSetup {
    /// The rules loaded at start, and the files refused.
    pub rules: RulesLoad,
    /// The rules folder: alerts name rule files under it.
    pub rules_dir: PathBuf,
    /// The host alerts are raised on.
    pub host: Hostname,
}

/// What the engine did, returned when it stops.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EngineReport {
    /// Events observed.
    pub events: u64,
    /// Alerts raised: logged, then handed to storage.
    pub alerts: u64,
    /// Alerts storage could no longer take, because it had stopped; each is in its log line.
    pub not_handed_over: u64,
    /// Alerts of rules the rate limits held back: counted in a later alert, not raised.
    pub held_back: u64,
}

/// Where the engine thread reads the time.
pub trait Clock: Send + 'static {
    /// Wall-clock time: what the rules see as now, and when alerts are raised.
    fn wall(&self) -> Timestamp;
    /// Monotonic time: paces the alerts and reports, whatever the wall clock does.
    fn monotonic(&self) -> Instant;
}

/// The system's clocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn wall(&self) -> Timestamp {
        Timestamp::now()
    }

    fn monotonic(&self) -> Instant {
        Instant::now()
    }
}

/// The engine thread panicked.
#[derive(Debug, thiserror::Error)]
#[error("the engine thread panicked")]
pub struct EnginePanicked;

/// Handle on the running engine thread.
#[derive(Debug)]
pub struct EngineHandle {
    thread: JoinHandle<EngineReport>,
}

impl EngineHandle {
    /// Whether the thread has stopped.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Waits for the thread to stop: close the bus first, or this waits forever.
    ///
    /// # Errors
    ///
    /// Fails if the thread panicked.
    pub fn join(self) -> Result<EngineReport, EnginePanicked> {
        self.thread.join().map_err(|_| EnginePanicked)
    }
}

/// Starts the engine thread on the events of `events`, on the system's clocks; `bus` gives its
/// drop count, and alerts go to `alerts`.
///
/// # Errors
///
/// Fails if the thread cannot be created.
pub fn spawn(
    events: Subscriber<Event>,
    bus: BusMonitor<Event>,
    setup: EngineSetup,
    alerts: SyncSender<Alert>,
) -> io::Result<EngineHandle> {
    spawn_with_clock(events, bus, setup, alerts, SystemClock)
}

/// As [`spawn`], reading the time from `clock`.
///
/// # Errors
///
/// Fails if the thread cannot be created.
pub fn spawn_with_clock(
    events: Subscriber<Event>,
    bus: BusMonitor<Event>,
    setup: EngineSetup,
    alerts: SyncSender<Alert>,
    clock: impl Clock,
) -> io::Result<EngineHandle> {
    let thread = thread::Builder::new()
        .name("tw-engine".to_owned())
        .spawn(move || run(&events, &bus, setup, alerts, &clock))?;
    Ok(EngineHandle { thread })
}

fn run(
    events: &Subscriber<Event>,
    bus: &BusMonitor<Event>,
    setup: EngineSetup,
    alerts: SyncSender<Alert>,
    clock: &dyn Clock,
) -> EngineReport {
    let mut next_check = clock.monotonic();
    let mut engine = Engine::new(setup, alerts, next_check, clock.wall());
    loop {
        match events.recv_timeout(TICK) {
            Recv::Message(event) => engine.observe(&event, clock.monotonic(), clock.wall()),
            Recv::Timeout => {}
            Recv::Closed => break,
        }
        let now = clock.monotonic();
        if now >= next_check {
            engine.check_drops(bus, now, clock.wall());
            let held = engine.limits.due(now);
            engine.report_held(held, clock.wall());
            next_check = now + TICK;
        }
    }
    let held = engine.limits.rest();
    engine.report_held(held, clock.wall());
    engine.report
}

struct Engine {
    rules: Vec<(RuleState, RuleInfo)>,
    host: Hostname,
    limits: Limits,
    drops: DropReporter,
    alerts: SyncSender<Alert>,
    report: EngineReport,
}

impl Engine {
    fn new(setup: EngineSetup, alerts: SyncSender<Alert>, now: Instant, wall: Timestamp) -> Self {
        let EngineSetup {
            rules,
            rules_dir,
            host,
        } = setup;
        let loaded: Vec<(RuleState, RuleInfo)> = rules
            .rules
            .into_iter()
            .filter_map(|loaded| {
                let info = RuleInfo::of(&loaded, &rules_dir)?;
                Some((RuleState::new(loaded.rule), info))
            })
            .collect();
        tracing::info!(
            rules = loaded.len(),
            refused = rules.refused.len(),
            "detection rules loaded"
        );
        let mut engine = Self {
            limits: Limits::new(loaded.len(), now),
            rules: loaded,
            host,
            drops: DropReporter::default(),
            alerts,
            report: EngineReport::default(),
        };
        if !rules.refused.is_empty() {
            let alert = alerts::rules_refused(
                &engine.host,
                wall,
                engine.rules.len(),
                &rules.refused,
                &rules_dir,
            );
            engine.raise(alert);
        }
        engine
    }

    /// Runs every rule on `event`; the clocks are read once, for all of them.
    fn observe(&mut self, event: &Event, now: Instant, wall: Timestamp) {
        self.report.events += 1;
        let mut raised = Vec::new();
        for (rule, (state, info)) in self.rules.iter_mut().enumerate() {
            for signal in state.observe(event, wall) {
                raised.push(match signal {
                    Signal::Fired(firing) => {
                        match self
                            .limits
                            .admit(rule, firing.severity, &firing.key, now, wall)
                        {
                            Verdict::Pass(suppressed) => {
                                let alert = alerts::detection(&self.host, wall, info, &firing);
                                Some(Alert {
                                    suppressed,
                                    ..alert
                                })
                            }
                            Verdict::HeldBack => {
                                // Its key must not count as reported for an hour.
                                state.take_back();
                                self.report.held_back += 1;
                                None
                            }
                        }
                    }
                    Signal::StateFull(full) => alerts::state_full(
                        &self.host,
                        wall,
                        info,
                        full.dropped,
                        state.counters().evicted,
                    ),
                });
            }
        }
        for alert in raised {
            self.raise(alert);
        }
    }

    /// Reports the events the bus dropped for the engine, if it is time to.
    fn check_drops(&mut self, bus: &BusMonitor<Event>, now: Instant, wall: Timestamp) {
        let dropped = bus
            .subscriber_stats()
            .and_then(|all| all.into_iter().find(|s| s.name == "engine"))
            .map(|stats| stats.dropped);
        if let Some(report) = dropped.and_then(|total| self.drops.check(total, now)) {
            let alert = alerts::events_dropped(&self.host, wall, report);
            self.raise(alert);
        }
    }

    /// Raises a suppression alert for each count of alerts held back.
    fn report_held(&mut self, held: Vec<Held>, wall: Timestamp) {
        for held in held {
            let alert = self
                .rules
                .get(held.rule)
                .map(|(_, info)| alerts::suppression(&self.host, wall, info, held));
            self.raise(alert);
        }
    }

    /// Logs the alert, then hands it to storage.
    fn raise(&mut self, alert: Option<Alert>) {
        let Some(alert) = alert else {
            return;
        };
        self.report.alerts += 1;
        // Attacker text (usernames, file names) is in fields, which the logger escapes.
        tracing::warn!(
            id = %alert.id,
            feature = %alert.feature,
            severity = %alert.severity,
            title = %alert.title,
            detail = %alerts::summary(&alert),
            "alert"
        );
        if self.alerts.send(alert).is_err() {
            self.report.not_handed_over += 1;
            if self.report.not_handed_over.is_power_of_two() {
                tracing::error!(
                    lost = self.report.not_handed_over,
                    "storage has stopped: alerts reach the log only"
                );
            }
        }
    }
}

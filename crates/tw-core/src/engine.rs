//! The engine thread: every event of the bus goes through every rule, and what they report
//! becomes alerts (ADR 0013).
//!
//! - The thread reads `tw-core`'s clock once per event and passes that time to every rule.
//! - A firing becomes a `detection` alert, unless the rate limits hold it back; those held back
//!   are counted in the rule's next alert, or in a `suppression` alert a minute later that
//!   names a sample of their keys.
//! - A firing that names an address may have it banned ([`crate::bans`]), for now in words only: a
//!   `ban` alert follows the one that says why.
//! - A firing of TW-FIL-007 may have a process paused ([`crate::pauses`]): a `pause` alert follows once `tw-act` answered.
//! - Rules that follow others (ADR 0047) are told of every firing of those, whatever the limits say.
//! - Refused rule files raise TW-SELF-009 at start; a rule that drops keys, and events the bus
//!   dropped for the engine (checked every second, reported at most once an hour, and when the
//!   engine stops), raise TW-SELF-008. A journal found tampered with at start raises
//!   TW-SELF-006.
//! - Every alert raised is logged once at warn level, then handed to the storage thread over a
//!   bounded channel; the engine waits when the channel is full.
//!
//! The thread stops once the bus is closed and its queue drained, and drops its end of the
//! channel, which lets storage finish.
//!
//! The thread reads the time from a [`Clock`]: the system's in production, one a test moves by
//! hand to check what happens an hour later.

pub(crate) mod alerts;
mod drops;
mod limits;
mod sample;
mod view;

use std::io;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_api::RuleStatus;
use tw_engine::{RuleId, RuleState, Signal};
use tw_schema::alert::{Alert, Ban, EventsDropped, JournalRestarted};
use tw_schema::{Event, Hostname, Timestamp};

use crate::bans::{Bans, BansView};
use crate::bus::{Recv, Subscriber};
use crate::config::Allowed;
use crate::pauses::{Pauses, PausesView};
use crate::rules::RulesLoad;
use alerts::RuleInfo;
use drops::DropReporter;
use limits::{Held, Limits, Verdict};
pub use view::RulesView;

/// How often the engine checks its drop count and the alerts held back, and shows its rules.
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
    /// The tampering found when the journal was opened, if any.
    pub tampered: Option<JournalRestarted>,
    /// Whom to ban.
    pub bans: Bans,
    /// Which processes to pause.
    pub pauses: Pauses,
    /// Who may open secrets, the webcam and the microphone, besides those the rules know.
    pub allowed: Allowed,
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
    rules: RulesView,
    bans: BansView,
    pauses: PausesView,
}

impl EngineHandle {
    /// A view of the rules and their counters, kept up to date by the thread.
    #[must_use]
    pub fn rules(&self) -> RulesView {
        self.rules.clone()
    }

    /// A view of the bans, kept up to date by the thread.
    #[must_use]
    pub fn bans(&self) -> BansView {
        self.bans.clone()
    }

    /// A view of the pauses, kept up to date by the thread.
    #[must_use]
    pub fn pauses(&self) -> PausesView {
        self.pauses.clone()
    }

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

/// Starts the engine thread on the events of `events`, on the system's clocks; alerts go to
/// `alerts`.
///
/// # Errors
///
/// Fails if the thread cannot be created.
pub fn spawn(
    events: Subscriber<Event>,
    setup: EngineSetup,
    alerts: SyncSender<Alert>,
) -> io::Result<EngineHandle> {
    spawn_with_clock(events, setup, alerts, SystemClock)
}

/// As [`spawn`], reading the time from `clock`.
///
/// # Errors
///
/// Fails if the thread cannot be created.
pub fn spawn_with_clock(
    events: Subscriber<Event>,
    setup: EngineSetup,
    alerts: SyncSender<Alert>,
    clock: impl Clock,
) -> io::Result<EngineHandle> {
    let (rules, bans) = (RulesView::default(), BansView::default());
    let pauses = PausesView::default();
    let shown = (rules.clone(), bans.clone(), pauses.clone());
    let thread = thread::Builder::new()
        .name("tw-engine".to_owned())
        .spawn(move || run(&events, setup, alerts, &clock, &shown))?;
    Ok(EngineHandle {
        thread,
        rules,
        bans,
        pauses,
    })
}

fn run(
    events: &Subscriber<Event>,
    setup: EngineSetup,
    alerts: SyncSender<Alert>,
    clock: &dyn Clock,
    (shown, shown_bans, shown_pauses): &(RulesView, BansView, PausesView),
) -> EngineReport {
    let mut next_check = clock.monotonic();
    let mut engine = Engine::new(setup, alerts, next_check, clock.wall());
    shown.show(engine.status());
    shown_bans.show(engine.bans.status(clock.wall()));
    shown_pauses.show(engine.pauses.status());
    loop {
        match events.recv_timeout(TICK) {
            Recv::Message(event) => engine.observe(&event, clock.monotonic(), clock.wall()),
            Recv::Timeout => {}
            Recv::Closed => break,
        }
        engine.report_pauses(clock.wall());
        let now = clock.monotonic();
        if now >= next_check {
            let missed = engine.drops.check(events.dropped(), now);
            engine.report_missed(missed, clock.wall());
            let held = engine.limits.due(now);
            engine.report_held(held, clock.wall());
            engine.bans.save_from_time_to_time(now, clock.wall());
            shown.show(engine.status());
            shown_bans.show(engine.bans.status(clock.wall()));
            shown_pauses.show(engine.pauses.status());
            next_check = now + TICK;
        }
    }
    // The bus is closed: these counts are final.
    let missed = engine.drops.rest(events.dropped());
    engine.report_missed(missed, clock.wall());
    let held = engine.limits.rest();
    engine.report_held(held, clock.wall());
    engine.bans.save(clock.wall());
    shown.show(engine.status());
    shown_bans.show(engine.bans.status(clock.wall()));
    shown_pauses.show(engine.pauses.status());
    engine.report
}

/// A rule at work.
struct Running {
    state: RuleState,
    info: RuleInfo,
    /// Alerts raised, suppression alerts included.
    alerts: u64,
    held_back: u64,
}

/// What the rules said of an event.
#[derive(Default)]
struct Said {
    /// Those that fired.
    fired: Vec<RuleId>,
    raised: Vec<Option<Alert>>,
    banned: Vec<Ban>,
}

struct Engine {
    rules: Vec<Running>,
    host: Hostname,
    limits: Limits,
    drops: DropReporter,
    bans: Bans,
    pauses: Pauses,
    allowed: Allowed,
    alerts: SyncSender<Alert>,
    report: EngineReport,
}

impl Engine {
    fn new(setup: EngineSetup, alerts: SyncSender<Alert>, now: Instant, wall: Timestamp) -> Self {
        let EngineSetup {
            rules,
            rules_dir,
            host,
            tampered,
            bans,
            pauses,
            allowed,
        } = setup;
        let loaded: Vec<Running> = rules
            .rules
            .into_iter()
            .filter_map(|loaded| {
                let info = RuleInfo::of(&loaded, &rules_dir)?;
                Some(Running {
                    state: RuleState::new(loaded.rule),
                    info,
                    alerts: 0,
                    held_back: 0,
                })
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
            bans,
            pauses,
            allowed,
            alerts,
            report: EngineReport::default(),
        };
        if let Some(restarted) = tampered {
            let alert = alerts::journal_restarted(&engine.host, wall, restarted);
            engine.raise(alert);
        }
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
        self.bans.observe(event, wall);
        if self.allowed.allows(event) {
            return;
        }
        self.pauses.observe(event, wall);
        let mut said = Said::default();
        for position in 0..self.rules.len() {
            let signals = self.rules[position].state.observe(event, wall);
            self.take(position, signals, now, wall, &mut said);
        }
        let fired = std::mem::take(&mut said.fired);
        for position in 0..self.rules.len() {
            let state = &mut self.rules[position].state;
            if state.follows(&fired) {
                let signals = state.observe_cause(event, wall);
                self.take(position, signals, now, wall, &mut said);
            }
        }
        for alert in said.raised {
            self.raise(alert);
        }
        // After the alert that says why.
        for ban in said.banned {
            let alert = alerts::ban(&self.host, wall, ban);
            self.raise(alert);
        }
    }

    /// Decides what comes of the signals of the rule at `position`.
    fn take(
        &mut self,
        position: usize,
        signals: Vec<Signal>,
        now: Instant,
        wall: Timestamp,
        said: &mut Said,
    ) {
        let rule = &mut self.rules[position];
        for signal in signals {
            said.raised.push(match signal {
                Signal::Fired(firing) => {
                    said.fired.push(firing.rule.clone());
                    // Whatever the limits say: they are about how much is said.
                    let ban = self.bans.decide(&rule.info.feature, &firing.key, wall);
                    said.banned.extend(ban);
                    self.pauses.fired(&rule.info.feature, &firing.key, wall);
                    match self
                        .limits
                        .admit(position, firing.severity, &firing.key, now, wall)
                    {
                        Verdict::Pass(suppressed) => {
                            let alert = alerts::detection(&self.host, wall, &rule.info, &firing);
                            rule.alerts += 1;
                            Some(Alert {
                                suppressed,
                                ..alert
                            })
                        }
                        Verdict::HeldBack => {
                            // Its key must not count as reported for an hour.
                            rule.state.take_back();
                            rule.held_back += 1;
                            self.report.held_back += 1;
                            None
                        }
                    }
                }
                Signal::StateFull(full) => alerts::state_full(
                    &self.host,
                    wall,
                    &rule.info,
                    full.dropped,
                    rule.state.counters().evicted,
                ),
            });
        }
    }

    /// What status shows of each rule.
    fn status(&self) -> Vec<RuleStatus> {
        let shown = |rule: &Running| {
            let counters = rule.state.counters();
            RuleStatus {
                id: rule.info.feature.to_string(),
                sha256: rule.info.file.sha256.to_string(),
                alerts: rule.alerts,
                held_back: rule.held_back,
                keys: rule.state.keys() as u64,
                ahead: counters.ahead,
                too_old: counters.too_old,
                late: counters.late,
                evicted: counters.evicted,
                clock_reset: counters.clock_reset,
            }
        };
        self.rules.iter().map(shown).collect()
    }

    /// Reports the events the engine missed, if there is something to report.
    fn report_missed(&mut self, missed: Option<EventsDropped>, wall: Timestamp) {
        if let Some(missed) = missed {
            let alert = alerts::events_dropped(&self.host, wall, missed);
            self.raise(alert);
        }
    }

    /// Raises an alert for each process that was paused, or would have been.
    fn report_pauses(&mut self, wall: Timestamp) {
        for pause in self.pauses.answers(wall) {
            let alert = alerts::pause(&self.host, wall, pause);
            self.raise(alert);
        }
    }

    /// Raises a suppression alert for each count of alerts held back.
    fn report_held(&mut self, held: Vec<Held>, wall: Timestamp) {
        for held in held {
            let Some(rule) = self.rules.get_mut(held.rule) else {
                continue;
            };
            rule.alerts += 1;
            let alert = alerts::suppression(&self.host, wall, &rule.info, held);
            self.raise(Some(alert));
        }
    }

    /// Logs the alert, then hands it to storage.
    fn raise(&mut self, alert: Option<Alert>) {
        let Some(alert) = alert else {
            return;
        };
        self.report.alerts += 1;
        alerts::log(&alert);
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

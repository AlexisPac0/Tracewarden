//! The engine thread: every event of the bus goes through every rule, and what they report
//! becomes alerts (ADR 0013).
//!
//! - The thread reads `tw-core`'s clock once per event and passes that time to every rule.
//! - A firing becomes a `detection` alert, unless the rate limits hold it back; those held back
//!   are counted in the rule's next alert, or in a `suppression` alert a minute later that
//!   names a sample of their keys.
//! - A firing that names an address may have it banned ([`crate::bans`]), for now in words only: a
//!   `ban` alert follows the one that says why.
//! - A firing of TW-FIL-007 or of TW-NET-024 may have a process paused ([`crate::pauses`]): a `pause` alert follows once `tw-act` answered.
//! - The network that was cut or given back is told too ([`crate::network`]), and so is a program that its owner had stopped ([`crate::named`]).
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
mod approvals;
mod drops;
mod limits;
mod process;
mod sample;
mod view;

use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_api::{AskedStatus, ProcessStatus, RuleStatus};
use tw_engine::approve::Verdict as Judged;
use tw_engine::{RuleId, RuleState, Signal};
use tw_schema::alert::{Alert, Ban, Body, EventsDropped, JournalRestarted};
use tw_schema::{Event, Hostname, Timestamp};

use crate::bans::{Bans, BansView};
use crate::bus::{Recv, Subscriber};
use crate::config::Allowed;
use crate::named::Stopper;
use crate::network::NetworkWatch;
use crate::pauses::{Pauses, PausesView};
use crate::rules::RulesLoad;
use crate::story::Stories;
use alerts::RuleInfo;
pub use approvals::ApprovalsView;
use approvals::Approved;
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
    /// Whether the network is cut.
    pub network: NetworkWatch,
    /// What people have stopped.
    pub stopper: Stopper,
    /// Who may open secrets, the webcam and the microphone, besides those the rules know.
    pub allowed: Allowed,
    /// The file of what the owner said is normal.
    pub approvals: PathBuf,
    /// What each program did, for the stories of the alerts.
    pub stories: Stories,
}

/// An alert on its way to storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raised {
    /// The alert, as the journal keeps it.
    pub alert: Alert,
    /// What the owner can say is normal, for the applications: the journal has the event.
    pub asked: Option<AskedStatus>,
    /// The process that can be stopped from it.
    pub process: Option<ProcessStatus>,
}

impl From<Alert> for Raised {
    fn from(alert: Alert) -> Self {
        Self {
            alert,
            asked: None,
            process: None,
        }
    }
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
    approvals: ApprovalsView,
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

    /// A view of what the owner said is normal, kept up to date by the thread.
    #[must_use]
    pub fn approvals(&self) -> ApprovalsView {
        self.approvals.clone()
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
    alerts: SyncSender<Raised>,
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
    alerts: SyncSender<Raised>,
    clock: impl Clock,
) -> io::Result<EngineHandle> {
    let (rules, bans) = (RulesView::default(), BansView::default());
    let pauses = PausesView::default();
    let approvals = ApprovalsView::default();
    let shown = (
        rules.clone(),
        bans.clone(),
        pauses.clone(),
        approvals.clone(),
    );
    let thread = thread::Builder::new()
        .name("tw-engine".to_owned())
        .spawn(move || run(&events, setup, alerts, &clock, &shown))?;
    Ok(EngineHandle {
        thread,
        rules,
        bans,
        pauses,
        approvals,
    })
}

fn run(
    events: &Subscriber<Event>,
    setup: EngineSetup,
    alerts: SyncSender<Raised>,
    clock: &dyn Clock,
    (shown, shown_bans, shown_pauses, shown_approvals): &(
        RulesView,
        BansView,
        PausesView,
        ApprovalsView,
    ),
) -> EngineReport {
    let mut next_check = clock.monotonic();
    let mut engine = Engine::new(setup, alerts, next_check, clock.wall());
    engine.pauses.look(next_check, clock.wall());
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
        engine.report_network(clock.wall());
        if engine.report_named(clock.wall()) {
            // Whoever asked for it looks at once.
            shown_pauses.show(engine.pauses.status());
        }
        let now = clock.monotonic();
        engine.pauses.look(now, clock.wall());
        engine.approved.look(now);
        if let Some(approvals) = engine.approved.news() {
            shown_approvals.show(approvals);
        }
        if now >= next_check {
            engine.stop_those_left(now, clock.wall());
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
    /// Whether another rule can be told in its place.
    can_be_replaced: bool,
    /// Alerts raised, suppression alerts included.
    alerts: u64,
    held_back: u64,
}

/// What the rules said of an event.
#[derive(Default)]
struct Said {
    /// Those that fired.
    fired: Vec<RuleId>,
    /// The alerts, each with whether its rule follows others.
    raised: Vec<(bool, Option<Alert>)>,
    banned: Vec<Ban>,
}

/// The rules that fired, among these signals.
fn fired_in(signals: &[Signal]) -> impl Iterator<Item = RuleId> {
    signals.iter().filter_map(|signal| match signal {
        Signal::Fired(firing) => Some(firing.rule.clone()),
        Signal::Again(_) | Signal::StateFull(_) => None,
    })
}

struct Engine {
    rules: Vec<Running>,
    host: Hostname,
    limits: Limits,
    drops: DropReporter,
    bans: Bans,
    pauses: Pauses,
    network: NetworkWatch,
    stopper: Stopper,
    allowed: Allowed,
    approved: Approved,
    stories: Stories,
    alerts: SyncSender<Raised>,
    report: EngineReport,
}

impl Engine {
    fn new(setup: EngineSetup, alerts: SyncSender<Raised>, now: Instant, wall: Timestamp) -> Self {
        let EngineSetup {
            rules,
            rules_dir,
            host,
            tampered,
            bans,
            pauses,
            network,
            stopper,
            allowed,
            approvals,
            stories,
        } = setup;
        let replaceable: HashSet<RuleId> = rules
            .rules
            .iter()
            .flat_map(|loaded| loaded.rule.instead_of().iter().cloned())
            .collect();
        let loaded: Vec<Running> = rules
            .rules
            .into_iter()
            .filter_map(|loaded| {
                let info = RuleInfo::of(&loaded, &rules_dir)?;
                Some(Running {
                    can_be_replaced: replaceable.contains(loaded.rule.id()),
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
            network,
            stopper,
            allowed,
            approved: Approved::new(approvals),
            stories,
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
        if !self.stories.observe(event) {
            return;
        }
        self.bans.observe(event, wall);
        if self.allowed.allows(event) {
            return;
        }
        // As fresh as can be: whoever just said that it is normal may start it again at once.
        self.approved.look(now);
        let verdict = self.approved.judge(event);
        if verdict == Judged::Normal {
            return;
        }
        self.pauses.observe(event, wall);
        let mut said = Said::default();
        // Those that may not be told depend on what the others say.
        let mut waiting = Vec::new();
        for position in 0..self.rules.len() {
            let rule = &mut self.rules[position];
            let signals = rule.state.observe(event, wall);
            if rule.can_be_replaced {
                said.fired.extend(fired_in(&signals));
                waiting.push((position, signals));
            } else {
                self.take(position, signals, false, now, wall, &mut said);
            }
        }
        let fired = std::mem::take(&mut said.fired);
        let mut followers = Vec::new();
        let mut replaced: Vec<RuleId> = Vec::new();
        for (position, rule) in self.rules.iter_mut().enumerate() {
            if rule.state.follows(&fired) {
                let signals = rule.state.observe_cause(event, wall);
                if fired_in(&signals).next().is_some() {
                    replaced.extend_from_slice(rule.state.rule().instead_of());
                }
                followers.push((position, signals));
            }
        }
        for (position, signals) in waiting {
            let is_replaced = replaced.contains(self.rules[position].state.rule().id());
            self.take(position, signals, is_replaced, now, wall, &mut said);
        }
        for (position, signals) in followers {
            self.take(position, signals, false, now, wall, &mut said);
        }
        for (follows, alert) in said.raised {
            let Some(alert) = alert else {
                continue;
            };
            let mut raised = Raised::from(alert);
            if matches!(raised.alert.body, Body::Detection(_)) {
                raised.asked = approvals::asked(event, verdict, follows);
                raised.process = process::of(event);
                if let Some(process) = &raised.process {
                    let feature = raised.alert.feature.as_str();
                    self.stories
                        .alerted(process, feature, &raised.alert.title, event.time);
                }
            }
            self.hand_over(raised);
        }
        // After the alert that says why.
        for ban in said.banned {
            let alert = alerts::ban(&self.host, wall, ban);
            self.raise(alert);
        }
    }

    /// Decides what comes of the signals of the rule at `position`. One that `is_replaced` says nothing: another rule says more of the same event.
    fn take(
        &mut self,
        position: usize,
        signals: Vec<Signal>,
        is_replaced: bool,
        now: Instant,
        wall: Timestamp,
        said: &mut Said,
    ) {
        let rule = &mut self.rules[position];
        for signal in signals {
            let alert = match signal {
                Signal::Fired(firing) => {
                    said.fired.push(firing.rule.clone());
                    // Whatever the limits say: they are about how much is said.
                    let ban = self.bans.decide(&rule.info.feature, &firing.key, wall);
                    said.banned.extend(ban);
                    self.pauses
                        .fired(&rule.info.feature, &firing.key, &firing.who, wall);
                    if is_replaced {
                        continue;
                    }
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
                // It was told lately: there is nothing to say, and something to stop.
                Signal::Again(again) => {
                    self.pauses
                        .fired_again(&rule.info.feature, &again.who, wall);
                    continue;
                }
                Signal::StateFull(full) => alerts::state_full(
                    &self.host,
                    wall,
                    &rule.info,
                    full.dropped,
                    rule.state.counters().evicted,
                ),
            };
            said.raised.push((rule.info.follows, alert));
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

    /// Has the tools stopped that `tw-act` could not be asked for before, unless their owner allowed them since.
    fn stop_those_left(&mut self, now: Instant, wall: Timestamp) {
        for start in self.pauses.left(wall) {
            self.approved.look(now);
            if self.approved.judge(&start) != Judged::Normal {
                self.pauses.observe(&start, wall);
            }
        }
    }

    /// Raises an alert for each process that was paused, or would have been.
    fn report_pauses(&mut self, wall: Timestamp) {
        for pause in self.pauses.answers(wall) {
            self.stories.note_stopped(&pause, wall);
            let alert = alerts::pause(&self.host, wall, pause);
            self.raise(alert);
        }
    }

    /// Raises an alert each time that the network was cut, or is back.
    fn report_network(&mut self, wall: Timestamp) {
        for change in self.network.news(Instant::now()) {
            let alert = alerts::network(&self.host, wall, change);
            self.raise(alert);
        }
    }

    /// Raises an alert for each program that its owner had stopped, and takes note of those that were spared. Returns whether there was one.
    fn report_named(&mut self, wall: Timestamp) -> bool {
        let news = self.stopper.news();
        let is_any = !news.is_empty();
        for named in news {
            if let Some(pause) = self.pauses.named(named, wall) {
                self.stories.note_stopped(&pause, wall);
                let alert = alerts::pause(&self.host, wall, pause);
                self.raise(alert);
            }
        }
        is_any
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
        if let Some(alert) = alert {
            self.hand_over(alert.into());
        }
    }

    fn hand_over(&mut self, raised: Raised) {
        self.report.alerts += 1;
        alerts::log(&raised.alert);
        if self.alerts.send(raised).is_err() {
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

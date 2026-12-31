//! Pausing ransomware (TW-RSP-005, ADR 0030), thieves of passwords (TW-RSP-007, ADR 0050) and tools that let someone else control this machine
//! (TW-RSP-009, ADR 0052): which processes `tw-core` asks `tw-act` to pause, or to say that it would.
//!
//! The engine thread owns a [`Pauses`]. It shows it every file turned to noise, and every firing. Once TW-FIL-007 fired for a user, and
//! for ten minutes after the last such file, each process of that user is asked for that turned two files to noise, and so is
//! the parent of two processes that did. For a theft, the firing names the processes (`theft`). A tool is stopped as soon as it is seen (`control`). `tw-act`
//! checks, and answers.

mod choice;
pub(crate) mod control;
mod theft;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use tw_api::{PauseStatus, PausesStatus};
use tw_engine::{Did, KeyValue};
use tw_schema::act::{Answer, Ask, Outcome, Request, Role};
use tw_schema::alert::{FeatureId, Pause};
use tw_schema::{Body, Event, FilePath, Target, Timestamp, ToolName};

use crate::actor::ActorLink;
use crate::named::Named;
pub use choice::Choice;
pub use control::ControlSection;
use control::Controllers;
use theft::Thieves;

/// The only rule that has a ransomware paused.
const RULE: &str = "TW-FIL-007";

/// The field of its key that names a user.
const USER: &str = "actor.uid";

/// How long a file counts.
const WINDOW: Duration = Duration::from_secs(60);

/// How long a user is watched closely after the last file.
const ALARM: Duration = Duration::from_secs(600);

/// How many files make a process a writer, and how many writers make their parent one.
const LEAST: usize = 2;

/// Most files remembered for a user, users, and requests without an answer yet.
const MAX_FILES: usize = 256;
const MAX_USERS: usize = 256;
const MAX_WAITING: usize = 256;

/// Most shown.
const MAX_SHOWN: usize = 32;

/// What is shown when nobody could be asked.
const NOT_THERE: &str = "tw-act is not there";

/// `mode` in `[ransomware]`, `[theft]` and `[control]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum PauseMode {
    /// Nothing.
    Off,
    /// Finds whom to pause, and says so.
    #[default]
    Simulate,
    /// Pauses them: on Linux only.
    Pause,
    /// Ends them: on Windows, which cannot pause (ADR 0035).
    End,
}

impl PauseMode {
    /// The one that stops a program on this system.
    pub(crate) const REAL: Self = if cfg!(windows) {
        Self::End
    } else {
        Self::Pause
    };

    /// Refuses what this system cannot do.
    pub(crate) fn check(self) -> Result<(), &'static str> {
        match self {
            Self::Pause if cfg!(windows) => Err(
                "`mode = \"pause\"`: Windows cannot pause a program; \"end\" closes it, and \"simulate\" says which",
            ),
            Self::End if !cfg!(windows) => Err(
                "`mode = \"end\"` is for Windows; \"pause\" stops a program here, and can be undone",
            ),
            _ => Ok(()),
        }
    }

    /// Whether nothing is done but to say what would be.
    fn simulates(self) -> bool {
        !matches!(self, Self::Pause | Self::End)
    }

    /// Its name, as in the configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Simulate => "simulate",
            Self::Pause => "pause",
            Self::End => "end",
        }
    }
}

/// `[ransomware]`: what to do when files are being encrypted (ADR 0030).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct RansomwareSection {
    /// What to do. Without it, `tracewarden stopping` says: until then, simulate (ADR 0066).
    pub mode: Option<PauseMode>,
    /// The socket `tw-act` connects to (default `/run/tracewarden/act.sock`), for all that it does.
    pub socket: PathBuf,
    /// The only user it may be (default 0: it runs as root).
    pub allowed_uid: u32,
}

impl Default for RansomwareSection {
    fn default() -> Self {
        Self {
            mode: None,
            socket: PathBuf::from(tw_os::places::ACT_SOCKET),
            allowed_uid: 0,
        }
    }
}

/// `[theft]`: what to do when a program takes passwords away (ADR 0050).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct TheftSection {
    /// What to do. Without it, `tracewarden stopping` says: until then, simulate (ADR 0066).
    pub mode: Option<PauseMode>,
}

/// A file turned to noise.
#[derive(Debug, Clone)]
struct Wrote {
    time: Timestamp,
    path: FilePath,
    pid: u32,
    parent: Option<u32>,
}

/// What a user's processes did lately.
#[derive(Debug, Default)]
struct Trail {
    files: VecDeque<Wrote>,
    /// Until when each process is asked for.
    alarm: Option<Timestamp>,
    asked: HashSet<(u32, Role)>,
    /// Those that could not be asked for, as `tw-act` was not there: said once, tried at each file.
    missed: HashSet<(u32, Role)>,
}

/// A request without an answer yet.
#[derive(Debug)]
struct Waiting {
    pid: u32,
    uid: u32,
    role: Role,
    /// The rule that fired.
    rule: FeatureId,
    /// The tool that it is, if it lets someone control this machine.
    tool: Option<ToolName>,
    /// How that tool started, to ask for it again.
    start: Option<Event>,
}

/// Whom `tw-core` has paused, or would have.
#[derive(Debug)]
pub struct Pauses {
    /// For ransomware.
    mode: PauseMode,
    /// Who says the modes, if it is not whoever made this.
    choice: Option<Choice>,
    /// Whether an event came since the last look.
    is_heard: bool,
    thieves: Thieves,
    controllers: Controllers,
    /// The way to `tw-act` and its answers; `None` when the socket could not be set up.
    actor: Option<(ActorLink, Receiver<Answer>)>,
    users: HashMap<u32, Trail>,
    waiting: HashMap<u64, Waiting>,
    next_id: u64,
    total: u64,
    /// The last ones, newest last.
    latest: VecDeque<PauseStatus>,
}

impl Pauses {
    /// As `ransomware`, `theft` and `control` say, through `actor`.
    #[must_use]
    pub fn new(
        ransomware: PauseMode,
        theft: PauseMode,
        control: PauseMode,
        actor: Option<(ActorLink, Receiver<Answer>)>,
    ) -> Self {
        Self {
            mode: ransomware,
            choice: None,
            is_heard: false,
            thieves: Thieves::new(theft),
            controllers: Controllers::new(control),
            actor,
            users: HashMap::new(),
            waiting: HashMap::new(),
            next_id: 0,
            total: 0,
            latest: VecDeque::new(),
        }
    }

    /// Takes into account a file turned to noise, or a tool that starts.
    pub fn observe(&mut self, event: &Event, now: Timestamp) {
        self.is_heard = true;
        self.stop_controller(event, now);
        let Body::Act {
            actor,
            target: Target::File(file),
        } = &event.body
        else {
            return;
        };
        if !file.scrambled || self.mode == PauseMode::Off {
            return;
        }
        if self.users.len() >= MAX_USERS && !self.users.contains_key(&actor.uid) {
            self.users
                .retain(|_, trail| trail.alarm.is_some_and(|until| now < until));
            if self.users.len() >= MAX_USERS {
                return;
            }
        }
        let trail = self.users.entry(actor.uid).or_default();
        let is_over = trail.alarm.is_some_and(|until| now >= until);
        if is_over {
            *trail = Trail::default();
        }
        let oldest = before(now, WINDOW);
        trail.files.retain(|file| file.time >= oldest);
        if trail.files.len() >= MAX_FILES {
            trail.files.pop_front();
        }
        trail.files.push_back(Wrote {
            time: event.time,
            path: file.path.clone(),
            pid: actor.pid,
            parent: actor.ppid,
        });
        if trail.alarm.is_some() {
            trail.alarm = Some(after(now, ALARM));
            self.ask(actor.uid, now);
        }
    }

    /// Takes a firing into account: that of TW-FIL-007 raises the alarm for its user, and that of a theft names `who` to stop.
    pub fn fired(
        &mut self,
        rule: &FeatureId,
        key: &[(&'static str, KeyValue)],
        who: &[Did],
        now: Timestamp,
    ) {
        self.stop_thieves(rule, who, now);
        if self.mode == PauseMode::Off || rule.as_str() != RULE {
            return;
        }
        let user = key.iter().find_map(|(field, value)| match value {
            KeyValue::Integer(user) if *field == USER => u32::try_from(*user).ok(),
            _ => None,
        });
        if let Some(trail) = user.and_then(|user| self.users.get_mut(&user)) {
            trail.alarm = Some(after(now, ALARM));
        }
        if let Some(user) = user {
            self.ask(user, now);
        }
    }

    /// Takes into account a firing that is not told again (ADR 0050): a thief can be started twice.
    pub fn fired_again(&mut self, rule: &FeatureId, who: &[Did], now: Timestamp) {
        self.stop_thieves(rule, who, now);
    }

    /// Asks for each process of `user` that has to be paused and was not asked for yet.
    fn ask(&mut self, user: u32, now: Timestamp) {
        let Some(trail) = self.users.get(&user) else {
            return;
        };
        let Ok(rule) = FeatureId::new(RULE) else {
            return;
        };
        for (pid, role, seen) in culprits(&trail.files) {
            let is_new = |trail: &Trail| !trail.asked.contains(&(pid, role));
            if !self.users.get(&user).is_some_and(is_new) {
                continue;
            }
            let waiting = Waiting {
                pid,
                uid: user,
                role,
                rule: rule.clone(),
                tool: None,
                start: None,
            };
            let shown = status(&waiting, now, None, NOT_THERE);
            let left = self.send(waiting, seen, self.mode.simulates());
            let Some(trail) = self.users.get_mut(&user) else {
                return;
            };
            if left {
                trail.asked.insert((pid, role));
            } else if trail.missed.insert((pid, role)) {
                tracing::error!(pid, "tw-act is not there: this process goes on encrypting");
                show(&mut self.latest, shown);
            }
        }
    }

    /// Sends the request; whether it left.
    fn send(&mut self, waiting: Waiting, seen: Timestamp, simulate: bool) -> bool {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request::Stop(Ask {
            id,
            pid: waiting.pid,
            seen,
            role: waiting.role,
            simulate,
        });
        let left = self.waiting.len() < MAX_WAITING
            && self
                .actor
                .as_ref()
                .is_some_and(|(link, _)| link.ask(&request));
        if left {
            self.waiting.insert(id, waiting);
        }
        left
    }

    /// The pauses that `tw-act` answered about since the last time, those that were made or would have been.
    pub fn answers(&mut self, now: Timestamp) -> Vec<Pause> {
        let Some((_, answers)) = &self.actor else {
            return Vec::new();
        };
        let answers: Vec<Answer> = answers.try_iter().collect();
        let mut paused = Vec::new();
        for answer in answers {
            // One that was not asked is not told.
            let Some(mut asked) = self.waiting.remove(&answer.id) else {
                continue;
            };
            let exe = answer.process.as_ref().map(|process| &process.exe);
            let mut shown = status(&asked, now, exe, answer.outcome.reason());
            shown.paused = answer.outcome == Outcome::Paused;
            shown.closed = answer.closed;
            shown.shut_out = answer.shut_out && !answer.outcome.is_simulated();
            show(&mut self.latest, shown);
            if let (Outcome::TooMany, Some(start)) = (answer.outcome, asked.start.take()) {
                self.controllers.put_off(start, now);
            }
            if let (true, Some(process)) = (answer.outcome.is_done(), answer.process) {
                self.total += 1;
                if asked.role.is_theft() {
                    self.thieves.stopped(asked.pid);
                    if answer.outcome == Outcome::Ended {
                        // It can be started again at once, and has to be ended again.
                        self.tell_again();
                    }
                }
                if answer.outcome.is_simulated() {
                    self.would_stop(asked.role, &process.exe, now);
                }
                // A tool has several processes: one alert says it all.
                let tool = asked.tool.as_ref();
                if tool.is_some_and(|tool| !self.controllers.is_news(tool, now)) {
                    continue;
                }
                paused.push(Pause {
                    pid: asked.pid,
                    uid: process.uid,
                    exe: process.exe,
                    role: asked.role,
                    by: asked.rule,
                    simulated: answer.outcome.is_simulated(),
                    ended: matches!(answer.outcome, Outcome::Ended | Outcome::WouldEnd),
                    closed: answer.closed,
                    shut_out: answer.shut_out,
                    tool: asked.tool,
                    alert: None,
                    others: 0,
                });
            }
        }
        paused
    }

    /// Takes in what was done because its owner asked for it (ADR 0061), and gives what to tell of it, if something was.
    pub(crate) fn named(&mut self, named: Named, now: Timestamp) -> Option<Pause> {
        let Named { about, answer } = named;
        let outcome = answer.outcome;
        let process = answer.process?;
        show(
            &mut self.latest,
            PauseStatus {
                time: now,
                pid: about.pid,
                uid: process.uid,
                exe: Some(process.exe.clone()),
                role: Role::Named.as_str().to_owned(),
                rule: about.by.to_string(),
                paused: outcome == Outcome::Paused,
                closed: answer.closed,
                shut_out: answer.shut_out,
                outcome: outcome.reason().to_owned(),
                tool: None,
                alert: Some(about.alert),
                others: answer.others,
            },
        );
        if !outcome.is_done() {
            return None;
        }
        self.total += 1;
        // Nothing more is to be done about it, if it is a thief too.
        self.thieves.stopped(about.pid);
        Some(Pause {
            pid: about.pid,
            uid: process.uid,
            exe: process.exe,
            role: Role::Named,
            by: about.by,
            simulated: false,
            ended: outcome == Outcome::Ended,
            closed: answer.closed,
            shut_out: answer.shut_out,
            tool: None,
            alert: Some(about.alert),
            others: answer.others,
        })
    }

    /// What status shows, the latest first.
    pub(crate) fn status(&self) -> PausesStatus {
        PausesStatus {
            mode: self.mode.as_str().to_owned(),
            theft: self.thieves.mode().as_str().to_owned(),
            control: self.controllers.mode.as_str().to_owned(),
            connected: self.is_connected(),
            total: self.total,
            latest: self.latest.iter().rev().cloned().collect(),
            threats: self.threats(),
            trouble: self.trouble(),
        }
    }

    /// Whether `tw-act` is there.
    fn is_connected(&self) -> bool {
        let actor = self.actor.as_ref();
        actor.is_some_and(|(link, _)| link.is_connected())
    }
}

/// The processes to pause, with when each was first seen at work: those that wrote [`LEAST`] files, then the parents of as many writers.
fn culprits(files: &VecDeque<Wrote>) -> Vec<(u32, Role, Timestamp)> {
    let mut found = Vec::new();
    let mut known = HashSet::new();
    // Without a number, it is not known who it was (ADR 0034).
    for file in files.iter().filter(|file| file.pid != 0) {
        if known.insert((file.pid, Role::Writer)) {
            let paths: HashSet<&str> = files
                .iter()
                .filter(|other| other.pid == file.pid)
                .map(|other| other.path.as_str())
                .collect();
            if paths.len() >= LEAST {
                found.push((file.pid, Role::Writer, file.time));
            }
        }
        let Some(parent) = file.parent else {
            continue;
        };
        if known.insert((parent, Role::Parent)) {
            let children: HashSet<u32> = files
                .iter()
                .filter(|other| other.parent == Some(parent) && other.pid != 0)
                .map(|other| other.pid)
                .collect();
            if children.len() >= LEAST {
                found.push((parent, Role::Parent, file.time));
            }
        }
    }
    found
}

fn status(asked: &Waiting, now: Timestamp, exe: Option<&FilePath>, outcome: &str) -> PauseStatus {
    PauseStatus {
        time: now,
        pid: asked.pid,
        uid: asked.uid,
        exe: exe.cloned(),
        role: asked.role.as_str().to_owned(),
        rule: asked.rule.to_string(),
        paused: false,
        closed: 0,
        shut_out: false,
        outcome: outcome.to_owned(),
        tool: asked.tool.as_ref().map(ToString::to_string),
        alert: None,
        others: 0,
    }
}

fn show(latest: &mut VecDeque<PauseStatus>, pause: PauseStatus) {
    if latest.len() >= MAX_SHOWN {
        latest.pop_front();
    }
    latest.push_back(pause);
}

fn after(time: Timestamp, duration: Duration) -> Timestamp {
    shifted(time, i128::try_from(duration.as_nanos()).unwrap_or(0))
}

fn before(time: Timestamp, duration: Duration) -> Timestamp {
    shifted(time, -i128::try_from(duration.as_nanos()).unwrap_or(0))
}

fn shifted(time: Timestamp, by: i128) -> Timestamp {
    Timestamp::from_unix_nanos(time.as_unix_nanos().saturating_add(by)).unwrap_or(time)
}

/// The pauses as the engine thread last showed them, for status.
#[derive(Debug, Clone, Default)]
pub struct PausesView(Arc<Mutex<PausesStatus>>);

impl PausesView {
    /// The latest state.
    #[must_use]
    pub fn read(&self) -> PausesStatus {
        // Replaced as a whole, so valid even if a writer panicked while holding the lock.
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn show(&self, pauses: PausesStatus) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = pauses;
    }
}

#[cfg(test)]
mod tests;

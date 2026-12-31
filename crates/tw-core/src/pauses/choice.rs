//! What is stopped for real and what is only said (ADR 0066), and how the simulation goes.
//!
//! What the configuration says comes first. Without a word there, the owner chose with `tracewarden stopping` or the application, in a file that only an
//! administrator writes and that is read again when it changes. Without that file, nothing is stopped: the days without a mistake are counted, for the owner to
//! know when to choose.

use std::path::PathBuf;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tw_api::{LastStop, ThreatStatus, TrialStatus};
use tw_os::kept::Followed;
use tw_schema::act::Role;
use tw_schema::stopping::{Stopping, Threat};
use tw_schema::{FilePath, Timestamp};

use super::{PauseMode, Pauses};
use crate::{keep, winlog};

/// How many days without a mistake are advised before anything is stopped.
const ADVISED: u32 = 14;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Format {
    #[default]
    #[serde(rename = "tw.trial/1")]
    V1,
}

/// How the simulation of each threat goes, kept from one run to the next.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Trials {
    format: Format,
    ransomware: Option<Trial>,
    theft: Option<Trial>,
}

/// One of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Trial {
    since: Timestamp,
    /// The last day on which something was heard, in days since 1970.
    day: i128,
    /// How many days came after the one of the start, or of the last stop. Those on which this machine was off, or `tw-act` was not there, do not count.
    quiet_days: u32,
    /// What would have been stopped.
    would: u32,
    last: Option<LastStop>,
}

impl Trials {
    fn of(&mut self, threat: Threat) -> &mut Option<Trial> {
        match threat {
            Threat::Ransomware => &mut self.ransomware,
            Threat::Theft => &mut self.theft,
        }
    }

    /// Takes into account that something was heard at `now`; returns whether that changed anything.
    fn hear(&mut self, threat: Threat, mode: PauseMode, now: Timestamp) -> bool {
        let trial = self.of(threat);
        if mode != PauseMode::Simulate {
            return trial.take().is_some();
        }
        let today = day(now);
        let Some(trial) = trial else {
            *trial = Some(Trial {
                since: now,
                day: today,
                quiet_days: 0,
                would: 0,
                last: None,
            });
            return true;
        };
        if trial.day == today {
            return false;
        }
        // The clock can go back: that is no new day.
        if today > trial.day {
            trial.quiet_days = trial.quiet_days.saturating_add(1);
        }
        trial.day = today;
        true
    }

    /// Takes into account that `exe` would have been stopped.
    fn stop(&mut self, threat: Threat, exe: &FilePath, now: Timestamp) {
        if let Some(trial) = self.of(threat) {
            trial.would = trial.would.saturating_add(1);
            trial.quiet_days = 0;
            trial.day = day(now);
            trial.last = Some(LastStop {
                time: now,
                exe: exe.clone(),
            });
        }
    }
}

fn day(time: Timestamp) -> i128 {
    const NANOS: i128 = 24 * 3600 * 1_000_000_000;
    time.as_unix_nanos().div_euclid(NANOS)
}

/// Who says what is stopped for real.
#[derive(Debug)]
pub struct Choice {
    /// What the configuration says of ransomware and of thieves. Nothing else changes it.
    written: (Option<PauseMode>, Option<PauseMode>),
    file: Followed<Stopping>,
    trials: Trials,
    /// Where they are kept.
    memory: PathBuf,
    /// Whether the last write failed, so that it is said once.
    is_lost: bool,
    /// What tells an opening once in a while on Windows: a thief that was only told would not be told again, nor stopped.
    records: winlog::Parser,
}

impl Choice {
    /// What the configuration says of `ransomware` and of `theft`, or else the file at `file`. The simulation goes on from what is at `memory`.
    #[must_use]
    pub fn open(
        ransomware: Option<PauseMode>,
        theft: Option<PauseMode>,
        file: PathBuf,
        memory: PathBuf,
    ) -> Self {
        let trials = keep::load(&memory).unwrap_or_else(|error| {
            tracing::error!(path = %memory.display(), %error, "cannot read how the simulation goes: it starts again");
            None
        });
        Self {
            written: (ransomware, theft),
            file: Followed::new(file),
            trials: trials.unwrap_or_default(),
            memory,
            is_lost: false,
            records: winlog::Parser::default(),
        }
    }

    /// The same, that has `records` tell again what goes on, each time that something is stopped for real from then on.
    #[must_use]
    pub fn hearing(self, records: winlog::Parser) -> Self {
        Self { records, ..self }
    }

    fn written(&self, threat: Threat) -> Option<PauseMode> {
        match threat {
            Threat::Ransomware => self.written.0,
            Threat::Theft => self.written.1,
        }
    }

    fn mode(&self, threat: Threat) -> PauseMode {
        let chosen = self.file.kept().since(threat);
        self.written(threat).unwrap_or(match chosen {
            Some(_) => PauseMode::REAL,
            None => PauseMode::Simulate,
        })
    }

    fn save(&mut self) {
        let saved = keep::save(&self.memory, &self.trials);
        if let (Err(error), false) = (&saved, self.is_lost) {
            tracing::error!(path = %self.memory.display(), %error, "cannot write how the simulation goes: a restart loses it");
        }
        self.is_lost = saved.is_err();
    }

    fn status(&self, threat: Threat) -> ThreatStatus {
        let written = self.written(threat);
        let trial = match threat {
            Threat::Ransomware => &self.trials.ransomware,
            Threat::Theft => &self.trials.theft,
        };
        ThreatStatus {
            threat: threat.as_str().to_owned(),
            is_written: written.is_some(),
            real_since: written.map_or_else(|| self.file.kept().since(threat), |_| None),
            trial: trial.as_ref().map(|trial| TrialStatus {
                since: trial.since,
                quiet_days: trial.quiet_days,
                advised: ADVISED,
                would: trial.would,
                last: trial.last.clone(),
            }),
        }
    }
}

impl Pauses {
    /// The same, that does what `choice` says from the first [`Pauses::look`].
    #[must_use]
    pub fn chosen_by(self, choice: Choice) -> Self {
        Self {
            choice: Some(choice),
            ..self
        }
    }

    /// Reads the choice of the owner again if it changed, and counts the days of the simulation.
    pub fn look(&mut self, now: Instant, wall: Timestamp) {
        let is_heard = std::mem::take(&mut self.is_heard) && self.is_connected();
        let Some(choice) = &mut self.choice else {
            return;
        };
        let is_news = choice.file.look(now);
        if let (true, Some(why)) = (is_news, choice.file.trouble()) {
            tracing::error!(why, "what is stopped for real cannot be read");
        }
        let modes = Threat::ALL.map(|threat| (threat, choice.mode(threat)));
        if is_heard {
            let changed = modes.map(|(threat, mode)| choice.trials.hear(threat, mode, wall));
            if changed.contains(&true) {
                choice.save();
            }
        }
        for (threat, mode) in modes {
            self.set_mode(threat, mode);
        }
    }

    /// Whoever was asked for in a simulation is asked for again.
    fn set_mode(&mut self, threat: Threat, mode: PauseMode) {
        let was = match threat {
            Threat::Ransomware => std::mem::replace(&mut self.mode, mode),
            Threat::Theft => self.thieves.set_mode(mode),
        };
        if was == mode {
            return;
        }
        tracing::info!(
            threat = threat.as_str(),
            mode = mode.as_str(),
            "what is done about it changed"
        );
        if !mode.simulates() {
            self.tell_again();
        }
        if threat == Threat::Ransomware {
            for trail in self.users.values_mut() {
                trail.asked.clear();
                trail.missed.clear();
            }
        }
    }

    /// Has the openings of files told again on Windows, even those that were told a moment ago.
    pub(super) fn tell_again(&self) {
        if let Some(choice) = &self.choice {
            choice.records.tell_again();
        }
    }

    /// Takes into account that `exe` would have been stopped for what a process in `role` does.
    pub(super) fn would_stop(&mut self, role: Role, exe: &FilePath, now: Timestamp) {
        let threat = match role {
            Role::Writer | Role::Parent => Threat::Ransomware,
            _ if role.is_theft() => Threat::Theft,
            _ => return,
        };
        if let Some(choice) = &mut self.choice {
            choice.trials.stop(threat, exe, now);
            choice.save();
        }
    }

    pub(super) fn threats(&self) -> Vec<ThreatStatus> {
        let choice = self.choice.iter();
        choice
            .flat_map(|choice| Threat::ALL.map(|threat| choice.status(threat)))
            .collect()
    }

    pub(super) fn trouble(&self) -> String {
        let trouble = self
            .choice
            .as_ref()
            .and_then(|choice| choice.file.trouble());
        trouble.unwrap_or_default().to_owned()
    }
}

#[cfg(test)]
mod tests;

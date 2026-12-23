//! Bans (TW-RSP-001), simulated for now (TW-RSP-004, ADR 0019): whom `tw-core` would have blocked, for
//! how long, what that would have stopped and what it would have cost. Nothing is blocked.
//!
//! The engine thread owns a [`Bans`]. It shows it every event, asks it about every firing, and has it
//! written to disk from time to time. An address goes through `allow` first: some are never banned.

mod address;
mod allow;
mod config;
mod memory;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tw_api::{BanStatus, BansStatus, SparedStatus};
use tw_engine::KeyValue;
use tw_schema::alert::{Ban, FeatureId};
use tw_schema::{Body, Event, Outcome, Target, Timestamp};

use crate::keep;
use address::Address;
use allow::Allow;
pub use config::{BansConfig, BansConfigError, Mode};
use memory::{Memory, Record};

/// The field of a firing that names an address.
const SOURCE_IP: &str = "target.source_ip";

/// How much longer each ban of an address is than the one before.
const GROWTH: u32 = 6;

/// How long after its last ban an address starts again as if it were new.
const FORGET_AFTER: Duration = Duration::from_secs(30 * 24 * 3600);

/// How long an address from which a key opened a session is spared.
const TRUST_A_KEY_FOR: Duration = Duration::from_secs(7 * 24 * 3600);

/// Least time between two writes of what is remembered.
const SAVE_INTERVAL: Duration = Duration::from_secs(10);

/// Most spared addresses shown.
const MAX_SPARED: usize = 16;

/// Whom `tw-core` bans, or would.
#[derive(Debug)]
pub struct Bans {
    mode: Mode,
    allow: Allow,
    first: Duration,
    longest: Duration,
    /// Where `memory` is kept; `None` to keep it nowhere.
    file: Option<PathBuf>,
    memory: Memory,
    /// Whether `memory` is not on disk as it is here.
    unsaved: bool,
    last_save: Option<Instant>,
    /// Whether the last write failed, so the failure is reported once.
    save_failed: bool,
    /// Bans since `tw-core` started.
    total: u64,
    spared: u64,
    /// The last addresses spared, newest last.
    latest_spared: Vec<SparedStatus>,
}

impl Bans {
    /// Bans as `config` says, with what is remembered from before. What cannot be read is reported and
    /// forgotten: it must not stop detection.
    #[must_use]
    pub fn open(config: &BansConfig) -> Self {
        let memory = match config.mode {
            Mode::Off => Memory::default(),
            Mode::Simulate => memory::load(&config.file),
        };
        Self {
            file: (config.mode != Mode::Off).then(|| config.file.clone()),
            memory,
            ..Self::without_memory(config)
        }
    }

    /// Bans as `config` says, remembered nowhere.
    #[must_use]
    pub fn without_memory(config: &BansConfig) -> Self {
        Self {
            mode: config.mode,
            allow: Allow::new(config.allow.clone(), config.ban_private),
            first: config.first,
            longest: config.longest,
            file: None,
            memory: Memory::default(),
            unsaved: false,
            last_save: None,
            save_failed: false,
            total: 0,
            spared: 0,
            latest_spared: Vec::new(),
        }
    }

    /// Takes `event` into account: it may come from an address that is banned, or that a key opened.
    pub fn observe(&mut self, event: &Event, now: Timestamp) {
        if self.mode == Mode::Off {
            return;
        }
        let Some((address, login)) = origin(event) else {
            return;
        };
        if login == Login::WithAKey {
            self.memory.trust(address, now);
            self.unsaved = true;
        }
        if let Some(record) = self.memory.active(address, now) {
            record.events += 1;
            record.logins += u64::from(login != Login::No);
            self.unsaved = true;
        }
    }

    /// The ban that a firing of `rule` for `key` calls for, if it does: the key names an address, which is
    /// not spared, nor banned already.
    pub fn decide(
        &mut self,
        rule: &FeatureId,
        key: &[(&'static str, KeyValue)],
        now: Timestamp,
    ) -> Option<Ban> {
        if self.mode == Mode::Off {
            return None;
        }
        let address = key.iter().find_map(|(field, value)| match value {
            KeyValue::Ip(ip) if *field == SOURCE_IP => Some(Address::of(*ip)),
            KeyValue::Ipv6Network(network) if *field == SOURCE_IP => {
                Some(Address::of((*network).into()))
            }
            _ => None,
        })?;
        if self.memory.active(address, now).is_some() {
            return None;
        }
        let by_key = self
            .memory
            .trusted_since(address)
            .is_some_and(|at| now < after(at, TRUST_A_KEY_FOR));
        if let Some(reason) = self.allow.spares(address, by_key) {
            self.spare(address, rule, reason);
            return None;
        }
        let before = self.memory.get(address);
        let times = before
            .filter(|record| now < after(record.until, FORGET_AFTER))
            .map_or(1, |record| record.times.saturating_add(1));
        let until = after(now, self.lasts(times));
        self.memory.insert(
            address,
            Record {
                rule: rule.clone(),
                since: now,
                until,
                times,
                events: 0,
                logins: 0,
            },
        );
        self.unsaved = true;
        self.total += 1;
        Some(Ban {
            address: address.value(),
            by: rule.clone(),
            until,
            times,
            simulated: true,
        })
    }

    /// How long the ban number `times` of an address lasts.
    fn lasts(&self, times: u32) -> Duration {
        GROWTH
            .checked_pow(times.saturating_sub(1))
            .and_then(|factor| self.first.checked_mul(factor))
            .map_or(self.longest, |time| time.min(self.longest))
    }

    fn spare(&mut self, address: Address, rule: &FeatureId, reason: &'static str) {
        self.spared += 1;
        let spared = SparedStatus {
            address: address.to_string(),
            rule: rule.to_string(),
            reason: reason.to_owned(),
        };
        // Each address once, where it was seen last.
        self.latest_spared
            .retain(|other| other.address != spared.address);
        if self.latest_spared.len() >= MAX_SPARED {
            self.latest_spared.remove(0);
        }
        self.latest_spared.push(spared);
    }

    /// Writes what is remembered, if it changed and was not written a moment ago.
    pub(crate) fn save_from_time_to_time(&mut self, now: Instant, wall: Timestamp) {
        let due = self
            .last_save
            .is_none_or(|last| now.saturating_duration_since(last) >= SAVE_INTERVAL);
        if due && self.unsaved {
            self.last_save = Some(now);
            self.save(wall);
        }
    }

    /// Writes what is remembered, if it changed. A failure is reported once, and tried again later.
    pub(crate) fn save(&mut self, now: Timestamp) {
        let Some(file) = self.file.as_ref().filter(|_| self.unsaved) else {
            return;
        };
        self.memory
            .forget(|record| now < after(record.until, FORGET_AFTER));
        self.memory
            .forget_trust(|at| now < after(at, TRUST_A_KEY_FOR));
        match keep::save(file, &self.memory) {
            Ok(()) => {
                self.unsaved = false;
                self.save_failed = false;
            }
            Err(error) => {
                if !self.save_failed {
                    tracing::error!(path = %file.display(), %error, "cannot write the bans");
                }
                self.save_failed = true;
            }
        }
    }

    /// What status shows: the bans that last, then the others, the latest first.
    pub(crate) fn status(&self, now: Timestamp) -> BansStatus {
        let mut all: Vec<(Address, &Record)> = self.memory.records().collect();
        all.sort_by_key(|(_, record)| {
            std::cmp::Reverse((record.until > now, record.since.as_unix_nanos()))
        });
        let active = all.iter().filter(|(_, record)| record.until > now).count();
        let shown = |(address, record): &(Address, &Record)| BanStatus {
            address: address.to_string(),
            rule: record.rule.to_string(),
            since: record.since,
            until: record.until,
            active: record.until > now,
            times: record.times,
            events: record.events,
            logins: record.logins,
        };
        BansStatus {
            mode: self.mode.as_str().to_owned(),
            active: active as u64,
            total: self.total,
            remembered: all.len() as u64,
            // Status shows a few: no need to write thousands down each second.
            latest: all.iter().take(MAX_SHOWN).map(shown).collect(),
            spared: self.spared,
            latest_spared: self.latest_spared.iter().rev().cloned().collect(),
        }
    }
}

/// Most bans given to status, which keeps as many as fit in its answer.
const MAX_SHOWN: usize = 64;

/// What an event says of a login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Login {
    /// It is not one, or it failed.
    No,
    /// It worked, with something that can be guessed.
    Worked,
    /// It worked, with a key over SSH.
    WithAKey,
}

/// Where `event` comes from, and whether it is a login that worked.
fn origin(event: &Event) -> Option<(Address, Login)> {
    match &event.body {
        Body::Act {
            target: Target::Authentication(target),
            ..
        } => {
            let with_a_key = || {
                target.service.as_str() == "sshd"
                    && target
                        .method
                        .as_ref()
                        .is_some_and(|method| method.as_str() == "publickey")
            };
            let login = match target.outcome {
                Outcome::Failure => Login::No,
                Outcome::Success if with_a_key() => Login::WithAKey,
                Outcome::Success => Login::Worked,
            };
            Some((Address::of(target.source?.ip()), login))
        }
        Body::WebRequest(request) => Some((Address::of(request.source.ip()), Login::No)),
        _ => None,
    }
}

/// `time` and `duration` later; the last time there is if it is past it.
fn after(time: Timestamp, duration: Duration) -> Timestamp {
    let nanos = i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX);
    Timestamp::from_unix_nanos(time.as_unix_nanos().saturating_add(nanos)).unwrap_or(time)
}

/// The bans as the engine thread last showed them, at most a second ago, for status.
#[derive(Debug, Clone, Default)]
pub struct BansView(Arc<Mutex<BansStatus>>);

impl BansView {
    /// The latest state.
    #[must_use]
    pub fn read(&self) -> BansStatus {
        // Replaced as a whole, so valid even if a writer panicked while holding the lock.
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn show(&self, bans: BansStatus) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = bans;
    }
}

#[cfg(test)]
mod tests;

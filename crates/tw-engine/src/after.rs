//! The `[after]` table: a rule about what a program does once another rule fired on it (ADR 0047).
//!
//! A program that reads the passwords of a browser is one event, and one that goes to the Internet another. Both are told apart, and it is together
//! that they say what happened. Such a rule names the others, and reads its own events: it fires when the same process has one of each. The honest
//! programs that the others leave out are left out here too, without a second list.
//!
//! Events come from several sources, one often late: either can be first.

use std::collections::VecDeque;
use std::time::Duration;

use serde::Deserialize;
use toml::Spanned;
use tw_schema::{Category, Event, EventId, FilePath, Process, Timestamp};

use crate::count::parse_within;
use crate::error::Refusal;
use crate::meta::RuleId;
use crate::state::{Collected, CollectedValue, Did, KeyValue, MAX_AGE, MAX_COLLECTED, nanos};

/// Most rules that one names.
pub const MAX_AFTER: usize = 16;

/// Most events on which one of these rules fired that are remembered: as many alerts, within one window.
const MAX_CAUSES: usize = 256;

/// Most events of its own that are remembered.
const MAX_OWN: usize = 1024;

/// `[after]` as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawAfter {
    rules: Spanned<Vec<Spanned<String>>>,
    within: Spanned<String>,
}

/// A checked `[after]` table: the rule fires on an event of a process on which one of `rules` fired, or of one that it started, `within` apart.
#[derive(Debug, Clone)]
pub struct After {
    rules: Vec<RuleId>,
    pub(crate) within: Duration,
}

impl After {
    /// Checks `raw` for the rule `id`, which reads `category` events.
    pub(crate) fn from_raw(
        id: &RuleId,
        category: Category,
        raw: &Spanned<RawAfter>,
    ) -> Result<Self, Refusal> {
        let start = |span: std::ops::Range<usize>| Some(span.start);
        if !has_actor(category) {
            let message =
                "`after` follows a program: the events of this category have none".to_owned();
            return Err((start(raw.span()), message));
        }
        let table = raw.get_ref();
        let rules = others(id, "rules", &table.rules)?;
        let within = parse_within(table.within.get_ref())
            .and_then(|within| {
                // Older events never enter a window.
                (within <= MAX_AGE)
                    .then_some(within)
                    .ok_or_else(|| "`within` is at most 1h in `after`".to_owned())
            })
            .map_err(|message| (start(table.within.span()), message))?;
        Ok(Self { rules, within })
    }

    /// The rules that it follows.
    #[must_use]
    pub fn rules(&self) -> &[RuleId] {
        &self.rules
    }
}

/// The other rules that the rule `id` names in its list `list`.
pub(crate) fn others(
    id: &RuleId,
    list: &str,
    names: &Spanned<Vec<Spanned<String>>>,
) -> Result<Vec<RuleId>, Refusal> {
    let count = names.get_ref().len();
    if count == 0 || count > MAX_AFTER {
        let message = format!("`{list}` has 1 to {MAX_AFTER} IDs, found {count}");
        return Err((Some(names.span().start), message));
    }
    let mut rules: Vec<RuleId> = Vec::with_capacity(count);
    for name in names.get_ref() {
        let at = Some(name.span().start);
        let rule = RuleId::new(name.get_ref()).map_err(|message| (at, message))?;
        if rule == *id || rules.contains(&rule) {
            let message = format!("{rule} is this rule, or is already in `{list}`");
            return Err((at, message));
        }
        rules.push(rule);
    }
    Ok(rules)
}

/// Whether the events of this category say who acted.
fn has_actor(category: Category) -> bool {
    matches!(
        category,
        Category::Process
            | Category::File
            | Category::Authentication
            | Category::Port
            | Category::Connection
            | Category::Control
            | Category::Skill
            | Category::Package
    )
}

/// An event, as far as it is remembered.
#[derive(Clone)]
pub(crate) struct Seen {
    pub(crate) id: EventId,
    pub(crate) time: Timestamp,
    actor: Process,
    /// For the rule's own events: what its alert is about.
    pub(crate) key: Vec<(&'static str, KeyValue)>,
    /// For the others: the file that was read, or changed.
    path: Option<CollectedValue>,
}

impl Seen {
    pub(crate) fn new(
        event: &Event,
        key: Vec<(&'static str, KeyValue)>,
        path: Option<CollectedValue>,
    ) -> Option<Self> {
        Some(Self {
            id: event.id,
            time: event.time,
            actor: event.actor()?.clone(),
            key,
            path,
        })
    }

    /// Whether the process of `own` is this one, or was started by it.
    fn is_followed_by(&self, own: &Self) -> bool {
        own.actor.is_or_comes_from(&self.actor)
    }
}

/// What such a rule remembers.
#[derive(Default)]
pub(crate) struct Memory {
    /// Events on which one of the rules that it follows fired, as they came.
    causes: VecDeque<Seen>,
    /// Its own, as they came.
    own: VecDeque<Seen>,
    told: VecDeque<Told>,
}

/// What was told. Another process of the same program that does the same, again and again, says nothing more.
struct Told {
    pid: u32,
    exe: FilePath,
    /// What the alert was about, and what was read.
    key: Vec<(&'static str, KeyValue)>,
    read: Vec<CollectedValue>,
    at: i128,
}

impl Told {
    fn says(&self, who: &Process, key: &[(&'static str, KeyValue)], read: &Collected) -> bool {
        let is_same_process = self.pid == who.pid && self.exe == who.exe;
        let is_again = self.key == key
            && !key.is_empty()
            && read.others == 0
            && read.values.iter().all(|path| self.read.contains(path));
        is_same_process || is_again
    }
}

/// A process that did both.
pub(crate) struct Both {
    /// The event of the rule itself.
    pub(crate) own: Seen,
    /// The first of the others, by time.
    pub(crate) cause: Seen,
    /// What it read.
    pub(crate) read: Collected,
    /// The process of `own`, then those of the others that are not the same.
    pub(crate) who: Vec<Did>,
    /// Whether it was told lately: nothing more is to be said.
    pub(crate) is_again: bool,
}

impl Memory {
    /// How many events are waited for.
    pub(crate) fn len(&self) -> usize {
        self.causes.len()
    }

    /// Forgets what is too old at `now`, and what is dated after it: the clock stepped back.
    pub(crate) fn forget(&mut self, now: i128, within: Duration, told_for: Duration) {
        let is_near =
            |time: i128, for_: Duration| (now - time).abs() <= nanos(for_).max(nanos(within));
        for list in [&mut self.causes, &mut self.own] {
            list.retain(|seen| is_near(seen.time.as_unix_nanos(), MAX_AGE));
        }
        self.told.retain(|told| is_near(told.at, told_for));
    }

    /// Takes an event in; `is_cause` when it is one of another rule. Returns how many were dropped to make room, and a process that did both.
    pub(crate) fn take(
        &mut self,
        seen: Seen,
        is_cause: bool,
        within: Duration,
        now: i128,
    ) -> (u64, Option<Both>) {
        let (list, most) = if is_cause {
            (&mut self.causes, MAX_CAUSES)
        } else {
            (&mut self.own, MAX_OWN)
        };
        // Two of the rules may have fired on the same event.
        if list.iter().rev().any(|before| before.id == seen.id) {
            return (0, None);
        }
        let dropped = u64::from(list.len() >= most);
        if dropped > 0 {
            list.pop_front();
        }
        list.push_back(seen.clone());
        let is_near = |a: &Seen, b: &Seen| {
            (a.time.as_unix_nanos() - b.time.as_unix_nanos()).abs() <= nanos(within)
        };
        let own = if is_cause {
            // Its latest one says best where it goes.
            let of_it = |own: &&Seen| seen.is_followed_by(own) && is_near(own, &seen);
            self.own.iter().rev().find(of_it).cloned()
        } else {
            Some(seen)
        };
        let Some(own) = own else {
            return (dropped, None);
        };
        let mut causes: Vec<&Seen> = self
            .causes
            .iter()
            .filter(|cause| cause.is_followed_by(&own) && is_near(cause, &own))
            .collect();
        causes.sort_by_key(|cause| cause.time);
        let Some(cause) = causes.first().map(|cause| (*cause).clone()) else {
            return (dropped, None);
        };
        let reader = &cause.actor;
        let read = paths(&causes);
        let who = processes(&own, &causes);
        let is_again = self
            .told
            .iter()
            .any(|told| told.says(reader, &own.key, &read));
        if !is_again {
            if self.told.len() >= MAX_CAUSES {
                self.told.pop_front();
            }
            self.told.push_back(Told {
                pid: reader.pid,
                exe: reader.exe.clone(),
                key: own.key.clone(),
                read: read.values.clone(),
                at: now,
            });
        }
        let both = Both {
            own,
            cause,
            read,
            who,
            is_again,
        };
        (dropped, Some(both))
    }

    /// Takes back the last one told: its alert was not raised.
    pub(crate) fn take_back(&mut self) {
        self.told.pop_back();
    }
}

/// The process of `own`, then each other one of `causes`, with the first time that it was seen.
fn processes(own: &Seen, causes: &[&Seen]) -> Vec<Did> {
    let mut who: Vec<Did> = Vec::new();
    for seen in std::iter::once(&own).chain(causes) {
        // A process that turned into another program is still the same.
        if who.iter().all(|did| did.process.pid != seen.actor.pid) {
            who.push(Did {
                process: seen.actor.clone(),
                time: seen.time,
            });
        }
    }
    who
}

/// Each file of `causes` once.
fn paths(causes: &[&Seen]) -> Collected {
    let mut values: Vec<CollectedValue> = Vec::new();
    let mut others = 0;
    for path in causes.iter().filter_map(|cause| cause.path.as_ref()) {
        if values.contains(path) {
            continue;
        }
        if values.len() < MAX_COLLECTED {
            values.push(path.clone());
        } else {
            others += 1;
        }
    }
    Collected {
        field: "target.path",
        values,
        others,
    }
}

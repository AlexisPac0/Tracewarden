//! What a rule remembers across events, and what it reports (ADR 0012).
//!
//! A rule without a window fires on each event it matches. A count rule keeps, for each key
//! (the values of its `by` fields), the times of its latest `at_least` events, and fires when
//! they fall within `within` of each other; with `distinct`, it keeps the latest event of each value
//! of that field instead. A sequence rule keeps its first-step events the
//! same way, and fires on a final-step event that falls within `within` of the latest
//! `at_least` of them; a final event never changes the key. A rule with `[after]` keeps the events
//! on which the rules that it follows fired, and its own (ADR 0047). Time is the event's own; the
//! caller passes its own clock as `now`, used only to leave out events too far ahead or too
//! old and to pace reports, so the state is deterministic and testable without any privilege.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tw_schema::{Event, EventId, Process, Timestamp};

use crate::after::{Both, Memory, Seen};
use crate::count::Count;
use crate::field::{Field, Value};
use crate::meta::{RuleId, Severity};
use crate::rule::Rule;
use crate::sequence::Sequence;

/// Most keys one rule tracks; past it, the key whose newest event is oldest is dropped.
pub const MAX_KEYS: usize = 4096;

/// Most distinct values `collect` keeps per field and key.
pub const MAX_COLLECTED: usize = 32;

/// Longest collected value, in bytes; a longer one is cut.
pub const MAX_COLLECTED_BYTES: usize = 128;

/// Most event IDs a firing lists.
pub const MAX_FIRING_EVENTS: usize = 32;

/// How far ahead of the caller's clock an event may be and still enter a window.
pub const MAX_AHEAD: Duration = Duration::from_secs(5 * 60);

/// How old an event may be and still enter a window.
pub const MAX_AGE: Duration = Duration::from_secs(3600);

/// While a key's burst lasts, how long before it fires again.
pub const REPEAT_EVERY: Duration = Duration::from_secs(3600);

/// How long before a rule reports dropped keys again.
pub const REPORT_EVERY: Duration = Duration::from_secs(3600);

/// One value of a key or of a collected field.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeyValue {
    /// The event does not have the field.
    Absent,
    /// Text, as the event's bytes.
    Bytes(Vec<u8>),
    /// A number.
    Integer(u64),
    /// An address: IPv4 in keys, either family in collected values.
    Ip(IpAddr),
    /// The /64 network of an IPv6 address, which is how keys group IPv6 sources.
    Ipv6Network(Ipv6Addr),
}

/// A value `collect` kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedValue {
    /// The value, at most [`MAX_COLLECTED_BYTES`] of it.
    pub value: KeyValue,
    /// Whether the value was longer and cut.
    pub cut: bool,
}

/// The values of one `collect` field seen in a key's burst.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collected {
    /// The field, as named in the rule.
    pub field: &'static str,
    /// The first [`MAX_COLLECTED`] distinct values, in the order they came.
    pub values: Vec<CollectedValue>,
    /// How many more events had a value that was not kept.
    pub others: u32,
}

/// A process that did something, and when it was first seen at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Did {
    /// The process.
    pub process: Process,
    /// The time of its event.
    pub time: Timestamp,
}

/// A rule fired: the data an alert is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firing {
    /// The rule.
    pub rule: RuleId,
    /// How serious it is, after a sequence's `raise`.
    pub severity: Severity,
    /// The key that fired, field by field; for a rule without a window, what the event is about.
    pub key: Vec<(&'static str, KeyValue)>,
    /// Time of the first event counted.
    pub first: Timestamp,
    /// Time of the last event counted.
    pub last: Timestamp,
    /// How many events this firing counts: `at_least`, or for a repeat the events since the
    /// key last fired. For a sequence, these are first-step events; the final one is not
    /// counted.
    pub count: u64,
    /// Whether the key fired before in the same burst.
    pub repeat: bool,
    /// The key's latest events, at most [`MAX_FIRING_EVENTS`], oldest first; for a sequence,
    /// the final event comes last.
    pub events: Vec<EventId>,
    /// The values of the rule's `collect` fields.
    pub collected: Vec<Collected>,
    /// The event that made the rule fire.
    pub trigger: EventId,
    /// Who did it, if the events say so: the process of the last event. For a rule that follows others, the one of its own event, then those of the
    /// others.
    pub who: Vec<Did>,
}

/// A rule that follows others fired on something that was told lately. There is no new alert, but whoever acts on a firing acts on this one too: a thief can be
/// started twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Again {
    /// The rule.
    pub rule: RuleId,
    /// Who did it, as in [`Firing::who`].
    pub who: Vec<Did>,
}

/// A rule dropped keys to stay within [`MAX_KEYS`]: detections may have been missed. `tw-core`
/// turns it into a TW-SELF-008 alert (detection state saturation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateFull {
    /// The rule.
    pub rule: RuleId,
    /// Keys dropped since the rule last reported.
    pub dropped: u64,
    /// The caller's clock when it reported.
    pub at: Timestamp,
}

/// What observing an event produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// The rule fired.
    Fired(Firing),
    /// It would have, and it was told lately.
    Again(Again),
    /// The rule dropped keys; at most once per [`REPORT_EVERY`].
    StateFull(StateFull),
}

/// Events a rule left out, and keys it dropped, since it was created.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Events more than [`MAX_AHEAD`] ahead of the caller's clock.
    pub ahead: u64,
    /// Events more than [`MAX_AGE`] old.
    pub too_old: u64,
    /// Events older than their key's newest event by more than `within`.
    pub late: u64,
    /// Keys dropped to stay within the cap.
    pub evicted: u64,
    /// Keys reset because their newest event was more than [`MAX_AHEAD`] ahead of the caller's
    /// clock: the clock stepped back, and their times could no longer be trusted.
    pub clock_reset: u64,
}

/// A key: the values of the `by` fields, shared by the key table and the eviction order.
type Key = Arc<[KeyValue]>;

/// The state of one key.
struct KeyState {
    /// Tells keys with the same newest time apart in the eviction order.
    seq: u64,
    /// Time of the key's newest event, in nanoseconds.
    newest: i128,
    /// The latest `at_least` events, oldest first; the latest of each value, for a rule that counts values.
    recent: VecDeque<Counted>,
    /// One per `collect` field.
    collected: Vec<Gathered>,
    /// Set once the key fired, until it goes quiet.
    burst: Option<Burst>,
}

/// An event that counts.
#[derive(Clone, Copy)]
struct Counted {
    time: Timestamp,
    id: EventId,
    /// A hash of the value of the rule's `distinct` field; `None` when there is no such field, or no value.
    value: Option<u64>,
}

impl KeyState {
    /// Counts an event, and keeps the latest `most`. With `by_value`, one of each value.
    fn count(&mut self, event: Counted, by_value: bool, most: u32) {
        if by_value {
            let before = self.recent.iter().position(|e| e.value == event.value);
            if let Some(before) = before {
                if self.recent[before].time > event.time {
                    return;
                }
                self.recent.remove(before);
            }
        }
        let at = self.recent.partition_point(|e| e.time <= event.time);
        self.recent.insert(at, event);
        if self.recent.len() > most as usize {
            self.recent.pop_front();
        }
    }

    /// Forgets the key's events, burst and collected values; it keeps its place in the table.
    fn restart(&mut self) {
        self.recent.clear();
        self.burst = None;
        self.collected
            .iter_mut()
            .for_each(|gathered| *gathered = Gathered::default());
    }
}

/// A key that fired and is still active.
#[derive(Clone, Copy)]
struct Burst {
    /// Time of the event that last made it fire, in nanoseconds.
    last_fire: i128,
    /// Events since then.
    since: u64,
    /// Time of the first of them.
    since_first: Option<Timestamp>,
    /// Severity of the last firing: a sequence that fires more severely is never held back.
    severity: Severity,
}

/// Values of one `collect` field, each with a hash of the whole value so that two values cut
/// to the same bytes stay distinct.
#[derive(Default)]
struct Gathered {
    values: Vec<(u64, CollectedValue)>,
    others: u32,
}

/// What a rule remembers across events. Feed it every event, in arrival order.
pub struct RuleState {
    rule: Rule,
    /// The window of a count rule, or the run of a sequence rule.
    window: Option<Arc<Count>>,
    sequence: Option<Arc<Sequence>>,
    /// For a rule that follows others.
    after: Memory,
    max_keys: usize,
    keys: HashMap<Key, KeyState>,
    /// Keys by newest event time: the first is the one to drop.
    order: BTreeMap<(i128, u64), Key>,
    next_seq: u64,
    counters: Counters,
    unreported: u64,
    last_report: Option<i128>,
    hasher: RandomState,
    /// The key the last event made fire, and its burst before that.
    fired: Option<(Key, Option<Burst>)>,
    /// Whether the last event made it fire, for a rule that follows others.
    fired_after: bool,
}

impl RuleState {
    /// The state of `rule`, tracking at most [`MAX_KEYS`] keys.
    #[must_use]
    pub fn new(rule: Rule) -> Self {
        Self::with_max_keys(rule, MAX_KEYS)
    }

    /// The state of `rule`, tracking at most `max_keys` keys (at least one).
    #[must_use]
    pub fn with_max_keys(rule: Rule, max_keys: usize) -> Self {
        Self {
            window: rule
                .count()
                .or_else(|| rule.sequence().map(|sequence| &sequence.run))
                .cloned()
                .map(Arc::new),
            sequence: rule.sequence().cloned().map(Arc::new),
            after: Memory::default(),
            rule,
            max_keys: max_keys.max(1),
            keys: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
            counters: Counters::default(),
            unreported: 0,
            last_report: None,
            hasher: RandomState::new(),
            fired: None,
            fired_after: false,
        }
    }

    /// The rule.
    #[must_use]
    pub fn rule(&self) -> &Rule {
        &self.rule
    }

    /// How many keys the rule tracks now.
    #[must_use]
    pub fn keys(&self) -> usize {
        self.keys.len() + self.after.len()
    }

    /// Events left out and keys dropped so far.
    #[must_use]
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// Takes `event` into account, `now` being the caller's clock. Returns what it caused: a
    /// firing, a report of dropped keys, both or nothing. For a sequence rule, an event that
    /// matches both steps counts as a first-step event.
    pub fn observe(&mut self, event: &Event, now: Timestamp) -> Vec<Signal> {
        self.fired = None;
        self.fired_after = false;
        // One that is told in the place of others waits for them.
        if !self.rule.instead_of().is_empty() || !self.rule.matches(event) {
            return Vec::new();
        }
        if self.rule.after().is_some() {
            return self.follow(event, false, now);
        }
        let Some(count) = self.window.as_ref().map(Arc::clone) else {
            return vec![self.fire_on(event)];
        };
        let sequence = self.sequence.as_ref().map(Arc::clone);
        let last_step = match &sequence {
            Some(steps) if steps.first.iter().all(|c| c.holds(event)) => false,
            Some(steps) if steps.last.iter().all(|c| c.holds(event)) => true,
            Some(_) => return Vec::new(),
            None => false,
        };
        let (time, now) = (event.time.as_unix_nanos(), now.as_unix_nanos());
        if time > now + nanos(MAX_AHEAD) {
            self.counters.ahead += 1;
            return Vec::new();
        }
        if time < now - nanos(MAX_AGE) {
            self.counters.too_old += 1;
            return Vec::new();
        }
        let within = nanos(count.within);
        let key: Key = count
            .by
            .iter()
            .map(|field| key_value(*field, event))
            .collect();
        if let (true, Some(sequence)) = (last_step, &sequence) {
            return self
                .finish(sequence, &key, event, now)
                .map(Signal::Fired)
                .into_iter()
                .collect();
        }
        let mut signals = Vec::new();
        if !self.keys.contains_key(&key) {
            if self.keys.len() >= self.max_keys {
                self.evict(now, &mut signals);
            }
            let state = KeyState {
                seq: self.next_seq,
                newest: time,
                recent: VecDeque::new(),
                collected: count.collect.iter().map(|_| Gathered::default()).collect(),
                burst: None,
            };
            self.order.insert((time, self.next_seq), Arc::clone(&key));
            self.next_seq += 1;
            self.keys.insert(Arc::clone(&key), state);
        }
        self.reset_if_ahead(&key, time, now);
        let Some(state) = self.keys.get_mut(&key) else {
            return signals;
        };
        if time < state.newest - within {
            self.counters.late += 1;
            return signals;
        }
        if time > state.newest + within {
            // Quiet for longer than the window: the burst is over.
            state.restart();
        }
        if time > state.newest {
            self.order.remove(&(state.newest, state.seq));
            state.newest = time;
            self.order.insert((time, state.seq), Arc::clone(&key));
        }
        let counted = Counted {
            time: event.time,
            id: event.id,
            value: count
                .distinct
                .and_then(|field| field.value(event))
                .map(|value| self.hasher.hash_one(value)),
        };
        state.count(counted, count.distinct.is_some(), count.at_least);
        for (field, gathered) in count.collect.iter().zip(&mut state.collected) {
            gather(&self.hasher, *field, event, gathered);
        }
        if sequence.is_some() {
            // A first-step event: the final one decides whether the rule fires.
            if let Some(burst) = &mut state.burst {
                burst.since += 1;
                burst.since_first.get_or_insert(event.time);
            }
            return signals;
        }
        let fire = |count_events: u64, first: Timestamp, repeat: bool, state: &KeyState| Firing {
            first,
            count: count_events,
            repeat,
            ..firing(&self.rule, &count, &key, state, event)
        };
        match &mut state.burst {
            None => {
                let full = state.recent.len() == count.at_least as usize;
                if let (true, Some(first), Some(last)) =
                    (full, state.recent.front(), state.recent.back())
                {
                    if last.time.as_unix_nanos() - first.time.as_unix_nanos() <= within {
                        let firing = fire(u64::from(count.at_least), first.time, false, state);
                        signals.push(Signal::Fired(firing));
                        self.fired = Some((Arc::clone(&key), None));
                        state.burst = Some(Burst {
                            last_fire: time,
                            since: 0,
                            since_first: None,
                            severity: self.rule.severity(),
                        });
                    }
                }
            }
            Some(burst) => {
                burst.since += 1;
                let first = *burst.since_first.get_or_insert(event.time);
                if time - burst.last_fire >= nanos(REPEAT_EVERY) {
                    let since = burst.since;
                    self.fired = Some((Arc::clone(&key), Some(*burst)));
                    *burst = Burst {
                        last_fire: time,
                        since: 0,
                        since_first: None,
                        severity: self.rule.severity(),
                    };
                    signals.push(Signal::Fired(fire(since, first, true, state)));
                }
            }
        }
        signals
    }

    /// A rule on single events fires on this one.
    fn fire_on(&self, event: &Event) -> Signal {
        Signal::Fired(Firing {
            rule: self.rule.id().clone(),
            severity: self.rule.severity(),
            key: about(&self.rule, event),
            first: event.time,
            last: event.time,
            count: 1,
            repeat: false,
            events: vec![event.id],
            collected: Vec::new(),
            trigger: event.id,
            who: who(event),
        })
    }

    /// Whether this rule follows one of `fired`, or is told in its place.
    #[must_use]
    pub fn follows(&self, fired: &[RuleId]) -> bool {
        let after = self.rule.after().map_or(&[][..], |after| after.rules());
        let mut named = after.iter().chain(self.rule.instead_of());
        named.any(|rule| fired.contains(rule))
    }

    /// Tells a rule with `[after]` or `instead_of` that one of the rules that it names fired on `event`, `now` being the caller's clock. It may be what it was waiting
    /// for: returns what it caused, as [`observe`](Self::observe) does. Nothing for another rule.
    pub fn observe_cause(&mut self, event: &Event, now: Timestamp) -> Vec<Signal> {
        self.fired_after = false;
        if !self.rule.instead_of().is_empty() {
            let is_one = self.rule.matches(event);
            return is_one.then(|| self.fire_on(event)).into_iter().collect();
        }
        if self.rule.after().is_none() {
            return Vec::new();
        }
        self.follow(event, true, now)
    }

    fn follow(&mut self, event: &Event, is_cause: bool, now: Timestamp) -> Vec<Signal> {
        let Some(within) = self.rule.after().map(|after| after.within) else {
            return Vec::new();
        };
        let (time, now) = (event.time.as_unix_nanos(), now.as_unix_nanos());
        if time > now + nanos(MAX_AHEAD) {
            self.counters.ahead += 1;
            return Vec::new();
        }
        if time < now - nanos(MAX_AGE) {
            self.counters.too_old += 1;
            return Vec::new();
        }
        let key = if is_cause {
            Vec::new()
        } else {
            about(&self.rule, event)
        };
        let path = is_cause
            .then(|| Field::TargetPath.value(event).and_then(collected))
            .flatten();
        let Some(seen) = Seen::new(event, key, path) else {
            return Vec::new();
        };
        self.after.forget(now, within, REPEAT_EVERY);
        let (dropped, both) = self.after.take(seen, is_cause, within, now);
        let mut signals = Vec::new();
        for _ in 0..dropped {
            self.report_dropped(now, &mut signals);
        }
        if let Some(Both {
            own,
            cause,
            read,
            who,
            is_again,
        }) = both
        {
            if is_again {
                signals.push(Signal::Again(Again {
                    rule: self.rule.id().clone(),
                    who,
                }));
                return signals;
            }
            self.fired_after = true;
            let mut both = [(cause.time, cause.id), (own.time, own.id)];
            both.sort();
            signals.push(Signal::Fired(Firing {
                rule: self.rule.id().clone(),
                severity: self.rule.severity(),
                key: own.key,
                first: both[0].0,
                last: both[1].0,
                count: 1,
                repeat: false,
                events: both.iter().map(|(_, id)| *id).collect(),
                collected: vec![read],
                trigger: event.id,
                who,
            }));
        }
        signals
    }

    /// Takes back the firing the last [`observe`](Self::observe) returned, if any, because its
    /// alert was not raised: the key counts as not having fired, so its next event that meets
    /// the rule fires instead of waiting for [`REPEAT_EVERY`].
    pub fn take_back(&mut self) {
        if std::mem::take(&mut self.fired_after) {
            self.after.take_back();
        }
        if let Some((key, burst)) = self.fired.take() {
            if let Some(state) = self.keys.get_mut(&key) {
                state.burst = burst;
            }
        }
    }

    /// Takes a final-step event of `sequence` for `key`: it fires when it and the key's latest
    /// `at_least` first-step events are at most `within` apart. It never changes the key's
    /// events, so a success never erases the failures before it; only a clock that stepped
    /// back resets them.
    fn finish(
        &mut self,
        sequence: &Sequence,
        key: &Key,
        event: &Event,
        now: i128,
    ) -> Option<Firing> {
        let time = event.time.as_unix_nanos();
        self.reset_if_ahead(key, time, now);
        let run = &sequence.run;
        let state = self.keys.get(key)?;
        let (Some(oldest), Some(newest)) = (state.recent.front(), state.recent.back()) else {
            return None;
        };
        let span = newest.time.as_unix_nanos().max(time) - oldest.time.as_unix_nanos().min(time);
        if state.recent.len() < run.at_least as usize || span > nanos(run.within) {
            return None;
        }
        let oldest = oldest.time;
        let severity = sequence
            .raises
            .iter()
            .filter(|raise| {
                raise.same.iter().all(|(field, at)| {
                    let hash = field.value(event).map(|value| self.hasher.hash_one(value));
                    state.collected.get(*at).is_some_and(|gathered| {
                        // When values were not kept, the final one may be among them.
                        gathered.others > 0
                            || hash.is_some_and(|h| gathered.values.iter().any(|(s, _)| *s == h))
                    })
                })
            })
            .map(|raise| raise.severity)
            .fold(self.rule.severity(), Ord::max);
        let mut events: Vec<EventId> = state.recent.iter().map(|event| event.id).collect();
        events.push(event.id);
        events.drain(..events.len().saturating_sub(MAX_FIRING_EVENTS));
        let base = Firing {
            severity,
            first: oldest,
            count: u64::from(run.at_least),
            events,
            ..firing(&self.rule, run, key, state, event)
        };
        let state = self.keys.get_mut(key)?;
        let next = Burst {
            last_fire: time,
            since: 0,
            since_first: None,
            severity,
        };
        match &mut state.burst {
            None => {
                self.fired = Some((Arc::clone(key), None));
                state.burst = Some(next);
                Some(base)
            }
            Some(burst) => {
                if time - burst.last_fire < nanos(REPEAT_EVERY) && severity <= burst.severity {
                    return None;
                }
                let firing = Firing {
                    first: burst.since_first.unwrap_or(oldest),
                    count: burst.since,
                    repeat: true,
                    ..base
                };
                self.fired = Some((Arc::clone(key), Some(*burst)));
                *burst = next;
                Some(firing)
            }
        }
    }

    /// Restarts `key` if its newest event is dated past what the clock now allows: the clock
    /// stepped back. Its times cannot be trusted, and every new event would look late, so the
    /// key starts again from the event at `time`.
    fn reset_if_ahead(&mut self, key: &Key, time: i128, now: i128) {
        let Some(state) = self.keys.get_mut(key) else {
            return;
        };
        if state.newest > now + nanos(MAX_AHEAD) {
            self.counters.clock_reset += 1;
            self.order.remove(&(state.newest, state.seq));
            state.newest = time;
            self.order.insert((time, state.seq), Arc::clone(key));
            state.restart();
        }
    }

    /// Drops a key, and reports it unless the rule reported less than [`REPORT_EVERY`] ago. The
    /// key dropped is one dated more than [`MAX_AHEAD`] ahead of the clock if there is one (its
    /// times are no longer trusted, and it would otherwise never be the oldest), else the key
    /// whose newest event is oldest.
    fn evict(&mut self, now: i128, signals: &mut Vec<Signal>) {
        let ahead = self
            .order
            .last_key_value()
            .is_some_and(|((newest, _), _)| *newest > now + nanos(MAX_AHEAD));
        let dropped = if ahead {
            self.order.pop_last()
        } else {
            self.order.pop_first()
        };
        let Some((_, key)) = dropped else {
            return;
        };
        self.keys.remove(&key);
        self.report_dropped(now, signals);
    }

    /// Counts something dropped, and says so unless the rule did less than [`REPORT_EVERY`] ago.
    fn report_dropped(&mut self, now: i128, signals: &mut Vec<Signal>) {
        self.counters.evicted += 1;
        self.unreported += 1;
        if self
            .last_report
            .is_none_or(|last| now - last >= nanos(REPORT_EVERY))
        {
            if let Ok(at) = Timestamp::from_unix_nanos(now) {
                signals.push(Signal::StateFull(StateFull {
                    rule: self.rule.id().clone(),
                    dropped: self.unreported,
                    at,
                }));
                self.unreported = 0;
                self.last_report = Some(now);
            }
        }
    }
}

/// A firing of `rule` for `key` on `event`, with `window`'s collected values: the parts every
/// firing shares. The caller sets `first`, `count`, `repeat` and, for a sequence, `severity`
/// and `events`.
fn firing(rule: &Rule, window: &Count, key: &Key, state: &KeyState, event: &Event) -> Firing {
    Firing {
        rule: rule.id().clone(),
        severity: rule.severity(),
        key: window
            .by
            .iter()
            .map(|field| field.name())
            .zip(key.iter().cloned())
            .collect(),
        first: event.time,
        last: event.time,
        count: 0,
        repeat: false,
        events: latest_ids(&state.recent),
        collected: window
            .collect
            .iter()
            .zip(&state.collected)
            .map(|(field, gathered)| Collected {
                field: field.name(),
                values: gathered.values.iter().map(|(_, v)| v.clone()).collect(),
                others: gathered.others,
            })
            .collect(),
        trigger: event.id,
        who: who(event),
    }
}

/// Who did it, if the event says so.
fn who(event: &Event) -> Vec<Did> {
    let did = |process: &Process| Did {
        process: process.clone(),
        time: event.time,
    };
    event.actor().map(did).into_iter().collect()
}

/// What an alert of `rule` on a single event is about.
fn about(rule: &Rule, event: &Event) -> Vec<(&'static str, KeyValue)> {
    rule.about()
        .iter()
        .map(|field| (field.name(), key_value(*field, event)))
        .collect()
}

/// The key value of `field` in `event`: absent fields are a value of their own, and IPv6
/// addresses are grouped by /64.
fn key_value(field: Field, event: &Event) -> KeyValue {
    match field.value(event) {
        // No key is made of a flag: `by` and `about` refuse them.
        None | Some(Value::True) => KeyValue::Absent,
        Some(Value::Bytes(bytes)) => KeyValue::Bytes(bytes.to_vec()),
        Some(Value::Integer(number)) => KeyValue::Integer(number),
        Some(Value::Id(id)) => KeyValue::Bytes(id.to_string().into_bytes()),
        Some(Value::Ip(IpAddr::V6(ip))) => {
            KeyValue::Ipv6Network(Ipv6Addr::from(u128::from(ip) & !(u128::MAX >> 64)))
        }
        Some(Value::Ip(ip)) => KeyValue::Ip(ip),
    }
}

/// Adds the value of `field` in `event`, if it has one, to `gathered`.
fn gather(hasher: &RandomState, field: Field, event: &Event, gathered: &mut Gathered) {
    let Some(value) = field.value(event) else {
        return;
    };
    let hash = hasher.hash_one(value);
    if gathered.values.iter().any(|(seen, _)| *seen == hash) {
        return;
    }
    if gathered.values.len() == MAX_COLLECTED {
        gathered.others = gathered.others.saturating_add(1);
        return;
    }
    if let Some(kept) = collected(value) {
        gathered.values.push((hash, kept));
    }
}

/// `value` as an alert keeps it, cut if it is long.
fn collected(value: Value<'_>) -> Option<CollectedValue> {
    Some(match value {
        Value::Bytes(bytes) => CollectedValue {
            value: KeyValue::Bytes(bytes[..bytes.len().min(MAX_COLLECTED_BYTES)].to_vec()),
            cut: bytes.len() > MAX_COLLECTED_BYTES,
        },
        Value::Integer(number) => CollectedValue {
            value: KeyValue::Integer(number),
            cut: false,
        },
        Value::Id(id) => CollectedValue {
            value: KeyValue::Bytes(id.to_string().into_bytes()),
            cut: false,
        },
        Value::Ip(ip) => CollectedValue {
            value: KeyValue::Ip(ip),
            cut: false,
        },
        // Nor is it gathered.
        Value::True => return None,
    })
}

/// The IDs of the latest [`MAX_FIRING_EVENTS`] events, oldest first.
fn latest_ids(recent: &VecDeque<Counted>) -> Vec<EventId> {
    let skip = recent.len().saturating_sub(MAX_FIRING_EVENTS);
    recent.iter().skip(skip).map(|event| event.id).collect()
}

/// A duration in nanoseconds.
pub(crate) fn nanos(duration: Duration) -> i128 {
    i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX)
}

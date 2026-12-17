//! What a rule remembers across events, and what it reports (ADR 0012).
//!
//! A rule without `[count]` fires on each event it matches. A count rule keeps, for each key
//! (the values of its `by` fields), the times of its latest `at_least` events, and fires when
//! they fall within `within` of each other. Time is the event's own; the caller passes its own
//! clock as `now`, used only to leave out events too far ahead or too old and to pace reports,
//! so the state is deterministic and testable without any privilege.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tw_schema::{Event, EventId, Timestamp};

use crate::count::Count;
use crate::field::{Field, Value};
use crate::meta::{RuleId, Severity};
use crate::rule::Rule;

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

/// A rule fired: the data an alert is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firing {
    /// The rule.
    pub rule: RuleId,
    /// How serious it is.
    pub severity: Severity,
    /// The key that fired, field by field; empty for a rule without `[count]`.
    pub key: Vec<(&'static str, KeyValue)>,
    /// Time of the first event counted.
    pub first: Timestamp,
    /// Time of the last event counted.
    pub last: Timestamp,
    /// How many events this firing counts: `at_least`, or for a repeat the events since the
    /// key last fired.
    pub count: u64,
    /// Whether the key fired before in the same burst.
    pub repeat: bool,
    /// The key's latest events, at most [`MAX_FIRING_EVENTS`], oldest first.
    pub events: Vec<EventId>,
    /// The values of the rule's `collect` fields.
    pub collected: Vec<Collected>,
    /// The event that made the rule fire.
    pub trigger: EventId,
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
    /// The latest `at_least` events, oldest first.
    recent: VecDeque<(Timestamp, EventId)>,
    /// One per `collect` field.
    collected: Vec<Gathered>,
    /// Set once the key fired, until it goes quiet.
    burst: Option<Burst>,
}

impl KeyState {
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
struct Burst {
    /// Time of the event that last made it fire, in nanoseconds.
    last_fire: i128,
    /// Events since then.
    since: u64,
    /// Time of the first of them.
    since_first: Option<Timestamp>,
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
    count: Option<Arc<Count>>,
    max_keys: usize,
    keys: HashMap<Key, KeyState>,
    /// Keys by newest event time: the first is the one to drop.
    order: BTreeMap<(i128, u64), Key>,
    next_seq: u64,
    counters: Counters,
    unreported: u64,
    last_report: Option<i128>,
    hasher: RandomState,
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
            count: rule.count().cloned().map(Arc::new),
            rule,
            max_keys: max_keys.max(1),
            keys: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
            counters: Counters::default(),
            unreported: 0,
            last_report: None,
            hasher: RandomState::new(),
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
        self.keys.len()
    }

    /// Events left out and keys dropped so far.
    #[must_use]
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// Takes `event` into account, `now` being the caller's clock. Returns what it caused: a
    /// firing, a report of dropped keys, both or nothing.
    pub fn observe(&mut self, event: &Event, now: Timestamp) -> Vec<Signal> {
        if !self.rule.matches(event) {
            return Vec::new();
        }
        let Some(count) = self.count.as_ref().map(Arc::clone) else {
            return vec![Signal::Fired(Firing {
                rule: self.rule.id().clone(),
                severity: self.rule.severity(),
                key: Vec::new(),
                first: event.time,
                last: event.time,
                count: 1,
                repeat: false,
                events: vec![event.id],
                collected: Vec::new(),
                trigger: event.id,
            })];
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
        let Some(state) = self.keys.get_mut(&key) else {
            return signals;
        };
        if state.newest > now + nanos(MAX_AHEAD) {
            // The key's newest event is dated past what the clock now allows: the clock stepped
            // back. Its times cannot be trusted, and every new event would look late, so the key
            // starts again from this event.
            self.counters.clock_reset += 1;
            self.order.remove(&(state.newest, state.seq));
            state.newest = time;
            self.order.insert((time, state.seq), Arc::clone(&key));
            state.restart();
        }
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
        let at = state.recent.partition_point(|(t, _)| *t <= event.time);
        state.recent.insert(at, (event.time, event.id));
        if state.recent.len() > count.at_least as usize {
            state.recent.pop_front();
        }
        for (field, gathered) in count.collect.iter().zip(&mut state.collected) {
            gather(&self.hasher, *field, event, gathered);
        }
        let fire = |count_events: u64, first: Timestamp, repeat: bool, state: &KeyState| Firing {
            rule: self.rule.id().clone(),
            severity: self.rule.severity(),
            key: count
                .by
                .iter()
                .map(|f| f.name())
                .zip(key.iter().cloned())
                .collect(),
            first,
            last: event.time,
            count: count_events,
            repeat,
            events: latest_ids(&state.recent),
            collected: count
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
        };
        match &mut state.burst {
            None => {
                let full = state.recent.len() == count.at_least as usize;
                if let (true, Some((first, _)), Some((last, _))) =
                    (full, state.recent.front(), state.recent.back())
                {
                    if last.as_unix_nanos() - first.as_unix_nanos() <= within {
                        let firing = fire(u64::from(count.at_least), *first, false, state);
                        signals.push(Signal::Fired(firing));
                        state.burst = Some(Burst {
                            last_fire: time,
                            since: 0,
                            since_first: None,
                        });
                    }
                }
            }
            Some(burst) => {
                burst.since += 1;
                let first = *burst.since_first.get_or_insert(event.time);
                if time - burst.last_fire >= nanos(REPEAT_EVERY) {
                    let since = burst.since;
                    *burst = Burst {
                        last_fire: time,
                        since: 0,
                        since_first: None,
                    };
                    signals.push(Signal::Fired(fire(since, first, true, state)));
                }
            }
        }
        signals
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

/// The key value of `field` in `event`: absent fields are a value of their own, and IPv6
/// addresses are grouped by /64.
fn key_value(field: Field, event: &Event) -> KeyValue {
    match field.value(event) {
        None => KeyValue::Absent,
        Some(Value::Bytes(bytes)) => KeyValue::Bytes(bytes.to_vec()),
        Some(Value::Integer(number)) => KeyValue::Integer(number),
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
    let kept = match value {
        Value::Bytes(bytes) => CollectedValue {
            value: KeyValue::Bytes(bytes[..bytes.len().min(MAX_COLLECTED_BYTES)].to_vec()),
            cut: bytes.len() > MAX_COLLECTED_BYTES,
        },
        Value::Integer(number) => CollectedValue {
            value: KeyValue::Integer(number),
            cut: false,
        },
        Value::Ip(ip) => CollectedValue {
            value: KeyValue::Ip(ip),
            cut: false,
        },
    };
    gathered.values.push((hash, kept));
}

/// The IDs of the latest [`MAX_FIRING_EVENTS`] events, oldest first.
fn latest_ids(recent: &VecDeque<(Timestamp, EventId)>) -> Vec<EventId> {
    let skip = recent.len().saturating_sub(MAX_FIRING_EVENTS);
    recent.iter().skip(skip).map(|(_, id)| *id).collect()
}

/// A duration in nanoseconds.
fn nanos(duration: Duration) -> i128 {
    i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX)
}

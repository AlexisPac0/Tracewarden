//! A bounded sample of the keys whose alerts the rate limits held back (ADR 0013).
//!
//! Decoys can take every token of a rule, so the suppression alert names some of the keys held
//! back. Which ones must not be up to the attacker: each key gets a hash under a secret drawn
//! for this sample, and the [`MAX_HELD_KEYS`] smallest hashes are kept. Every distinct key has
//! the same chance, however often it was held back, so only more distinct keys, not more
//! events, make a given one less likely to be named.
//!
//! Once the sample is full, its largest hash only decreases: a key left out never comes back,
//! so the count of a key kept is exact.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher as _;

use tw_engine::KeyValue;
use tw_schema::alert::{HeldKey, MAX_HELD_KEYS};

use super::alerts;

/// The keys of one count of alerts held back.
#[derive(Debug, Default)]
pub(crate) struct KeySample {
    secret: RandomState,
    kept: BTreeMap<u64, HeldKey>,
}

impl KeySample {
    /// Counts an alert held back for `key`, which is empty for a rule without a window.
    pub(crate) fn add(&mut self, key: &[(&'static str, KeyValue)]) {
        if key.is_empty() {
            return;
        }
        let hash = self.secret.hash_one(key);
        if let Some(kept) = self.kept.get_mut(&hash) {
            kept.count += 1;
            return;
        }
        if self.kept.len() == MAX_HELD_KEYS {
            if self
                .kept
                .last_key_value()
                .is_none_or(|(max, _)| hash > *max)
            {
                return;
            }
            self.kept.pop_last();
        }
        self.kept.insert(hash, alerts::held_key(key));
    }

    /// Whether there is no key to name.
    pub(crate) fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// The keys kept, in no meaningful order.
    pub(crate) fn into_keys(self) -> Vec<HeldKey> {
        self.kept.into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u64) -> Vec<(&'static str, KeyValue)> {
        vec![("actor.uid", KeyValue::Integer(n))]
    }

    fn named(sample: KeySample) -> Vec<(u64, u64)> {
        let keys = sample.into_keys();
        let mut named: Vec<(u64, u64)> = keys
            .iter()
            .map(|held| match held.key[0].value {
                tw_schema::alert::Value::Integer(n) => (n, held.count),
                _ => panic!("not a number"),
            })
            .collect();
        named.sort_unstable();
        named
    }

    #[test]
    fn up_to_32_keys_are_all_named_with_their_count() {
        let mut sample = KeySample::default();
        assert!(sample.is_empty());
        for n in 0..32 {
            for _ in 0..=n {
                sample.add(&key(n));
            }
        }
        assert!(!sample.is_empty());
        let expected: Vec<(u64, u64)> = (0..32).map(|n| (n, n + 1)).collect();
        assert_eq!(named(sample), expected);
    }

    #[test]
    fn a_rule_without_a_window_has_no_key_to_name() {
        let mut sample = KeySample::default();
        sample.add(&[]);
        assert!(sample.is_empty());
    }

    #[test]
    fn past_32_keys_a_key_kept_has_its_exact_count() {
        let mut sample = KeySample::default();
        for round in 0..3 {
            for n in 0..500 {
                sample.add(&key(n));
            }
            assert_eq!(sample.kept.len(), 32, "round {round}");
        }
        assert!(named(sample).iter().all(|(_, count)| *count == 3));
    }

    #[test]
    fn a_key_is_as_likely_to_be_named_first_or_last_and_whatever_the_decoys_repeat() {
        // 1 real key and 63 decoys, each decoy held back 10 times: named half of the time. Over
        // 2000 samples the standard deviation is 22, so 850 to 1150 never fails by chance.
        for real_first in [true, false] {
            let mut times = 0;
            for _ in 0..2000 {
                let mut sample = KeySample::default();
                if real_first {
                    sample.add(&key(0));
                }
                for _ in 0..10 {
                    (1..64).for_each(|n| sample.add(&key(n)));
                }
                if !real_first {
                    sample.add(&key(0));
                }
                times += usize::from(named(sample)[0].0 == 0);
            }
            assert!((850..=1150).contains(&times), "{real_first}: {times}");
        }
    }
}

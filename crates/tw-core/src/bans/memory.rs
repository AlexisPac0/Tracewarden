//! What is remembered of the bans, and the file that keeps it from one run to the next.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tw_schema::Timestamp;
use tw_schema::alert::FeatureId;

use super::address::Address;
use crate::keep;

/// Most bans remembered.
const MAX_RECORDS: usize = 8192;

/// Most addresses with a key remembered.
const MAX_TRUSTED: usize = 1024;

/// The last ban of an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) rule: FeatureId,
    pub(super) since: Timestamp,
    pub(super) until: Timestamp,
    /// Which ban of this address it is, from 1.
    pub(super) times: u32,
    /// Events from the address while it lasted.
    pub(super) events: u64,
    /// Logins from it that worked, among them.
    pub(super) logins: u64,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Memory {
    format: Format,
    bans: HashMap<Address, Record>,
    /// When a key last opened a session, by address.
    keys: HashMap<Address, Timestamp>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Format {
    #[default]
    #[serde(rename = "tw.bans/1")]
    V1,
}

impl Memory {
    pub(super) fn get(&self, address: Address) -> Option<&Record> {
        self.bans.get(&address)
    }

    /// The ban of `address`, if it lasts at `now`.
    pub(super) fn active(&mut self, address: Address, now: Timestamp) -> Option<&mut Record> {
        self.bans
            .get_mut(&address)
            .filter(|record| now < record.until)
    }

    pub(super) fn insert(&mut self, address: Address, record: Record) {
        if self.bans.len() >= MAX_RECORDS && !self.bans.contains_key(&address) {
            let ends_first = self.bans.iter().min_by_key(|(_, record)| record.until);
            if let Some(address) = ends_first.map(|(address, _)| *address) {
                self.bans.remove(&address);
            }
        }
        self.bans.insert(address, record);
    }

    pub(super) fn trust(&mut self, address: Address, now: Timestamp) {
        if self.keys.len() >= MAX_TRUSTED && !self.keys.contains_key(&address) {
            let oldest = self.keys.iter().min_by_key(|(_, at)| **at);
            if let Some(address) = oldest.map(|(address, _)| *address) {
                self.keys.remove(&address);
            }
        }
        self.keys.insert(address, now);
    }

    pub(super) fn trusted_since(&self, address: Address) -> Option<Timestamp> {
        self.keys.get(&address).copied()
    }

    pub(super) fn records(&self) -> impl Iterator<Item = (Address, &Record)> {
        self.bans.iter().map(|(address, record)| (*address, record))
    }

    /// Keeps the bans that `keep` says to.
    pub(super) fn forget(&mut self, keep: impl Fn(&Record) -> bool) {
        self.bans.retain(|_, record| keep(record));
    }

    /// Keeps the addresses whose last login with a key `keep` says to.
    pub(super) fn forget_trust(&mut self, keep: impl Fn(Timestamp) -> bool) {
        self.keys.retain(|_, at| keep(*at));
    }
}

/// What `path` holds. A file that cannot be read, or that holds anything else, is reported, and nothing is
/// remembered.
pub(super) fn load(path: &Path) -> Memory {
    match keep::load(path) {
        Ok(memory) => memory.unwrap_or_default(),
        Err(error) => {
            tracing::error!(
                path = %path.display(), %error,
                "cannot read the bans from before: every address starts again as if it were new"
            );
            Memory::default()
        }
    }
}

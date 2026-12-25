//! Profiles: how serious each rule is on a PC, on a server or in a lab (TW-PRF-001, ADR 0043).
//!
//! A profile is a file in format `tw.profile/1`. It holds nothing but severities, each with its reason. **It can neither turn a rule off nor
//! allow a program**: one that comes from someone else cannot blind this machine. The owner can also choose the severity of a rule, and
//! that choice comes last (TW-PRF-002).
//!
//! What an alert says is never more severe because of a profile than because of what happened: a sequence that raises its severity still
//! does.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use tw_schema::escape::is_printable;

use crate::error::{escape_message, quote};
use crate::meta::{RuleId, Severity, check_title};
use crate::tree::LoadedRule;

/// The version of the format that this build reads.
pub const PROFILE_FORMAT: &str = "tw.profile/1";

/// Longest sentence, in bytes.
const MAX_SENTENCE_BYTES: usize = 240;

/// The profiles that come with Tracewarden.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileName {
    /// Someone works on it. The rules are written for this one.
    #[default]
    Pc,
    /// Others connect to it.
    Server,
    /// Its owner attacks it to learn.
    Lab,
}

impl ProfileName {
    /// All of them, the default first.
    pub const ALL: [Self; 3] = [Self::Pc, Self::Server, Self::Lab];

    /// The name, as in the configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pc => "pc",
            Self::Server => "server",
            Self::Lab => "lab",
        }
    }

    const fn text(self) -> &'static str {
        match self {
            Self::Pc => include_str!("../../../profiles/pc.toml"),
            Self::Server => include_str!("../../../profiles/server.toml"),
            Self::Lab => include_str!("../../../profiles/lab.toml"),
        }
    }

    /// The profile.
    ///
    /// # Errors
    ///
    /// Never for those of a build whose tests passed: they are read there.
    pub fn profile(self) -> Result<Profile, String> {
        Profile::from_toml(self.text())
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ProfileName {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        let found = Self::ALL.into_iter().find(|known| known.as_str() == name);
        found.ok_or_else(|| "one of pc, server, lab".to_owned())
    }
}

/// A profile, checked when it was read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    /// What it is for, in a few words: `A server`.
    pub title: String,
    /// What makes such a machine different.
    pub about: String,
    /// The rules that are not as serious there as their file says.
    pub changes: Vec<Change>,
}

/// How serious a rule is in a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The rule.
    pub rule: RuleId,
    /// Its severity there.
    pub severity: Severity,
    /// Why.
    pub why: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    format: String,
    #[serde(rename = "name")]
    _name: ProfileName,
    title: String,
    about: String,
    #[serde(default, rename = "change")]
    changes: Vec<RawChange>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChange {
    rule: String,
    severity: Severity,
    why: String,
}

impl Profile {
    /// Reads a profile.
    ///
    /// # Errors
    ///
    /// Fails if it is not TOML, has another format or an unknown key, names a rule twice, or holds a text that is not one plain line. The
    /// message is safe to print.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        let raw: RawProfile =
            toml::from_str(text).map_err(|error| escape_message(error.message()))?;
        if raw.format != PROFILE_FORMAT {
            return Err(format!(
                "`format` is {}, this build reads only \"{PROFILE_FORMAT}\"",
                quote(&raw.format)
            ));
        }
        check_title(&raw.title)?;
        check_sentence("about", &raw.about)?;
        let mut changes: Vec<Change> = Vec::with_capacity(raw.changes.len());
        for change in raw.changes {
            let rule = RuleId::new(&change.rule)?;
            if changes.iter().any(|known| known.rule == rule) {
                return Err(format!("{rule} is there twice"));
            }
            check_sentence("why", &change.why)?;
            changes.push(Change {
                rule,
                severity: change.severity,
                why: change.why,
            });
        }
        Ok(Self {
            title: raw.title,
            about: raw.about,
            changes,
        })
    }
}

fn check_sentence(key: &str, text: &str) -> Result<(), String> {
    if text.is_empty() || text.len() > MAX_SENTENCE_BYTES || !text.chars().all(is_printable) {
        return Err(format!(
            "`{key}` is one line of 1 to {MAX_SENTENCE_BYTES} bytes without control or invisible characters, found {}",
            quote(text)
        ));
    }
    Ok(())
}

/// The severities that the owner chose, by rule: `[severity]` of the configuration.
pub type OwnSeverities = BTreeMap<RuleId, Severity>;

/// A rule whose severity is not the one of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    /// The rule.
    pub rule: RuleId,
    /// What it is about, in one line.
    pub title: String,
    /// The severity in its file.
    pub from: Severity,
    /// The one it has.
    pub to: Severity,
    /// Whether the owner chose it, and not the profile.
    pub is_own: bool,
}

/// What [`apply`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    /// The rules whose severity changed, by ID.
    pub changed: Vec<Changed>,
    /// Those that the owner names and that are not loaded: a wrong number, or a rule that was refused.
    pub unknown: Vec<RuleId>,
}

/// Gives each of `rules` its severity: the one the owner chose, else the one of the profile, else the one of its file.
pub fn apply(rules: &mut [LoadedRule], profile: &Profile, own: &OwnSeverities) -> Applied {
    let mut applied = Applied::default();
    for loaded in rules.iter_mut() {
        let rule = &mut loaded.rule;
        let chosen = own.get(rule.id()).map(|&severity| (severity, true));
        let of_profile = || {
            let change = profile.changes.iter().find(|one| one.rule == *rule.id())?;
            Some((change.severity, false))
        };
        let Some((to, is_own)) = chosen.or_else(of_profile) else {
            continue;
        };
        let from = rule.severity();
        if to != from {
            rule.set_severity(to);
            applied.changed.push(Changed {
                rule: rule.id().clone(),
                title: rule.title().to_owned(),
                from,
                to,
                is_own,
            });
        }
    }
    applied.changed.sort_by(|a, b| a.rule.cmp(&b.rule));
    let is_loaded = |id: &RuleId| rules.iter().any(|loaded| loaded.rule.id() == id);
    applied.unknown = own.keys().filter(|id| !is_loaded(id)).cloned().collect();
    applied
}

/// The configuration `text` with the profile `name` chosen in it, and nothing else touched: comments and order stay.
///
/// # Errors
///
/// Fails if `text` is not TOML, since what is broken must be repaired by hand. The message is safe to print.
pub fn chosen_in(text: &str, name: ProfileName) -> Result<String, String> {
    let read = |text: &str| -> Result<toml::Table, String> {
        toml::from_str(text).map_err(|error| escape_message(error.message()))
    };
    read(text)?;
    let line = format!("profile = \"{name}\"\n");
    let is_ours = |line: &str| {
        let rest = line.trim_start().strip_prefix("profile");
        rest.is_some_and(|rest| rest.trim_start().starts_with('='))
    };
    // Below the first `[section]`, it would be a key of the section.
    let top = text
        .split_inclusive('\n')
        .take_while(|line| !line.trim_start().starts_with('['));
    let mut at = 0;
    let mut out = String::with_capacity(text.len() + line.len() + 1);
    let mut is_done = false;
    for known in top {
        at += known.len();
        if is_ours(known) {
            out.push_str(&line);
            is_done = true;
        } else {
            out.push_str(known);
        }
    }
    if !is_done {
        out.insert_str(0, &line);
        if !text.is_empty() {
            out.insert(line.len(), '\n');
        }
    }
    out.push_str(&text[at..]);
    // Whatever was written there, it must say this in the end.
    match read(&out)?.get("profile").and_then(toml::Value::as_str) {
        Some(found) if found == name.as_str() => Ok(out),
        _ => Err("`profile` is written in a way that only you can change".to_owned()),
    }
}

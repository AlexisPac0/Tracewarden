//! What a rule says about itself: its ID, severity, ATT&CK techniques and learning sheet.
//!
//! Each type is checked when it is built, so a [`crate::Rule`] always holds valid metadata.
//! The checks return a message for [`crate::RuleError`], with the refused value quoted.

use std::fmt;

use crate::error::{is_plain, quote};

/// A catalogue ID such as `TW-IDN-001`: `TW`, a domain of 2 to 5 capital letters, and 3 digits.
///
/// Numbers 900 to 999 are reserved in every domain for test fixtures (ADR 0012).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(String);

impl RuleId {
    pub(crate) fn new(value: &str) -> Result<Self, String> {
        let mut parts = value.split('-');
        let valid = parts.next() == Some("TW")
            && parts.next().is_some_and(|domain| {
                (2..=5).contains(&domain.len()) && domain.bytes().all(|b| b.is_ascii_uppercase())
            })
            && parts.next().is_some_and(|number| {
                number.len() == 3 && number.bytes().all(|b| b.is_ascii_digit())
            })
            && parts.next().is_none();
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(format!(
                "`id` must look like TW-IDN-001 (TW, 2 to 5 capital letters, 3 digits), found {}",
                quote(value)
            ))
        }
    }

    /// The ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the ID is reserved for test fixtures (numbers 900 to 999), which never appear in
    /// the catalogue or the shipped rules.
    #[must_use]
    pub fn is_fixture(&self) -> bool {
        self.0
            .rsplit('-')
            .next()
            .is_some_and(|number| number.starts_with('9'))
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How serious a match is, from `info` to `critical`; ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth recording, not worth a look on its own.
    Info,
    /// Worth a look when convenient.
    Low,
    /// Worth a look soon.
    Medium,
    /// Likely an attack in progress.
    High,
    /// An attack that probably succeeded.
    Critical,
}

impl Severity {
    /// The level, as written in a rule file.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A MITRE ATT&CK technique ID, such as `T1110` or the sub-technique `T1110.001`.
///
/// Only the shape is checked: there is no offline copy of ATT&CK to look IDs up in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Technique(String);

impl Technique {
    /// Most techniques one rule may list.
    pub const MAX_PER_RULE: usize = 8;

    pub(crate) fn new(value: &str) -> Result<Self, String> {
        let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
        let valid = value
            .strip_prefix('T')
            .is_some_and(|rest| match rest.split_once('.') {
                Some((technique, sub)) => digits(technique, 4) && digits(sub, 3),
                None => digits(rest, 4),
            });
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(format!(
                "`attack` holds technique IDs such as T1110 or T1110.001, found {}",
                quote(value)
            ))
        }
    }

    /// The ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The topic of a learning sheet, `learn/<topic>.md`: a name, never a path, so a rule cannot
/// point outside the `learn/` directory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LearnTopic(String);

impl LearnTopic {
    /// Longest topic, in bytes.
    pub const MAX_LEN: usize = 64;

    pub(crate) fn new(value: &str) -> Result<Self, String> {
        let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if !value.is_empty() && value.len() <= Self::MAX_LEN && value.bytes().all(allowed) {
            Ok(Self(value.to_owned()))
        } else {
            Err(format!(
                "`learn` is a topic name of 1 to {} lowercase ASCII letters, digits and '-' \
                 (learn/<topic>.md), found {}",
                Self::MAX_LEN,
                quote(value)
            ))
        }
    }

    /// The topic.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Longest title, in bytes.
pub(crate) const MAX_TITLE_BYTES: usize = 120;

/// Longest description, in bytes.
pub(crate) const MAX_DESCRIPTION_BYTES: usize = 4096;

/// Checks a title: one line of 1 to [`MAX_TITLE_BYTES`] bytes, every character plain.
pub(crate) fn check_title(title: &str) -> Result<(), String> {
    if title.is_empty() || title.len() > MAX_TITLE_BYTES || !title.chars().all(is_plain) {
        return Err(format!(
            "`title` is one line of 1 to {MAX_TITLE_BYTES} bytes without control or invisible \
             characters, found {}",
            quote(title)
        ));
    }
    Ok(())
}

/// Checks a description: at most [`MAX_DESCRIPTION_BYTES`] bytes, plain characters and newlines.
pub(crate) fn check_description(description: &str) -> Result<(), String> {
    if description.len() > MAX_DESCRIPTION_BYTES
        || !description.chars().all(|c| c == '\n' || is_plain(c))
    {
        return Err(format!(
            "`description` is at most {MAX_DESCRIPTION_BYTES} bytes, with newlines but no other \
             control or invisible characters"
        ));
    }
    Ok(())
}

//! The techniques of [MITRE ATT&CK](https://attack.mitre.org), that rules and sheets name by their number.
//!
//! Numbers change: version 19 gave new ones to two of ours. The list is a copy, in `xtask/data/attack.tsv`, so that a check needs no network.

/// The version of the list.
pub const VERSION: &str = "20.2";

const LIST: &str = include_str!("../data/attack.tsv");

/// A technique, or a sub-technique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Technique {
    /// `T1110`, or `T1110.001`.
    pub number: &'static str,
    /// What it is called.
    pub name: &'static str,
    /// What it is for, such as `credential-access`, separated by commas.
    pub tactics: &'static str,
    /// Whether it exists on Linux or on Windows. The others are for a cloud or a network.
    pub is_for_a_pc: bool,
}

/// All of them, in the order of their numbers.
pub fn techniques() -> impl Iterator<Item = Technique> {
    LIST.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split('\t');
            Some(Technique {
                number: fields.next()?,
                name: fields.next()?,
                tactics: fields.next()?,
                is_for_a_pc: fields.next()? != "-",
            })
        })
}

/// The one with this number, if it is in use.
#[must_use]
pub fn technique(number: &str) -> Option<Technique> {
    techniques().find(|one| one.number == number)
}

/// The numbers in `text`, such as a learning sheet.
pub fn numbers(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '.')
        .map(|word| word.trim_end_matches('.'))
        .filter(|word| {
            let digits = |text: &str, count| {
                text.len() == count && text.bytes().all(|byte| byte.is_ascii_digit())
            };
            word.strip_prefix('T').is_some_and(|rest| {
                rest.split_once('.')
                    .map_or(digits(rest, 4), |(technique, sub)| {
                        digits(technique, 4) && digits(sub, 3)
                    })
            })
        })
}

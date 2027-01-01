//! `tracewarden learn` (TW-LRN-002): prints a learning sheet.
//!
//! The sheets of `learn/` are part of the program, so they can be read on a machine without a
//! network or without the repository, and always match the rules of the same version.

use std::fmt::{self, Write as _};

use tw_schema::escape::quoted;

pub use crate::language::Language;

/// A learning sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sheet {
    /// Its topic, the name of its file in `learn/` and in `learn/fr/`.
    pub topic: &'static str,
    /// The features whose alerts it explains.
    pub features: &'static [&'static str],
    /// The sheet in English, in Markdown.
    pub english: &'static str,
    /// The same in French. A test checks that both have the same commands and the same links.
    pub french: &'static str,
}

macro_rules! sheet {
    ($topic:literal: $($feature:literal),+) => {
        Sheet {
            topic: $topic,
            features: &[$($feature),+],
            english: include_str!(concat!("../../../learn/", $topic, ".md")),
            french: include_str!(concat!("../../../learn/fr/", $topic, ".md")),
        }
    };
}

/// Every sheet, by topic. The tests check that none is missing.
pub const SHEETS: &[Sheet] = &[
    sheet!("accounts-changed": "TW-IDN-003", "TW-IDN-015"),
    sheet!("already-inside": "TW-AUD-005", "TW-EXE-006", "TW-EXE-007", "TW-IDN-005", "TW-KRN-002", "TW-KRN-006", "TW-KRN-007", "TW-NET-023", "TW-SUP-003"),
    sheet!("assistants-and-secrets": "TW-AI-003"),
    sheet!("bans": "TW-RSP-001", "TW-RSP-002", "TW-RSP-004"),
    sheet!("booby-trapped-projects": "TW-AI-002", "TW-EXE-022", "TW-NET-031"),
    sheet!("booby-trapped-skills": "TW-AI-004", "TW-AI-005", "TW-AI-006"),
    sheet!("browser-extensions": "TW-EXE-019", "TW-EXE-020", "TW-EXE-021"),
    sheet!("changed-programs": "TW-FIL-002"),
    sheet!("decoys": "TW-DEC-002", "TW-NET-030"),
    sheet!("developer-tokens": "TW-FIL-016", "TW-FIL-017", "TW-FIL-018", "TW-FIL-019", "TW-FIL-020"),
    sheet!("diverted-web": "TW-NET-032", "TW-NET-033", "TW-NET-034", "TW-NET-035"),
    sheet!("downloaded-programs": "TW-EXE-026"),
    sheet!("firewall": "TW-NET-028", "TW-NET-029"),
    sheet!("keyboard-screen-clipboard": "TW-PHY-015", "TW-PHY-016", "TW-PHY-017", "TW-PHY-018"),
    sheet!("local-password-guessing": "TW-IDN-012"),
    sheet!("malicious-packages": "TW-SUP-001", "TW-SUP-004"),
    sheet!("mining": "TW-EXE-013", "TW-EXE-023"),
    sheet!("network-cut": "TW-RSP-008"),
    sheet!("open-ports": "TW-NET-002", "TW-NET-017"),
    sheet!("outgoing-connections": "TW-NET-004", "TW-NET-018", "TW-NET-019", "TW-NET-020", "TW-NET-021", "TW-NET-022"),
    sheet!("pasted-commands": "TW-EXE-024", "TW-EXE-025"),
    sheet!("persistence": "TW-EXE-008", "TW-EXE-009"),
    sheet!("ransomware": "TW-FIL-007", "TW-RSP-005", "TW-RSP-013"),
    sheet!("remote-control": "TW-NET-026", "TW-NET-027", "TW-RSP-009"),
    sheet!("secrets-that-leave": "TW-NET-024", "TW-NET-025", "TW-RSP-007"),
    sheet!("setuid-programs": "TW-EXE-010", "TW-EXE-018"),
    sheet!("ssh-bruteforce": "TW-IDN-001", "TW-IDN-002", "TW-IDN-013"),
    sheet!("ssh-keys": "TW-IDN-004", "TW-IDN-014"),
    sheet!("stolen-secrets": "TW-FIL-004", "TW-FIL-014", "TW-FIL-015"),
    sheet!("stopped-programs": "TW-RSP-010"),
    sheet!("suspicious-programs": "TW-EXE-002", "TW-EXE-003", "TW-EXE-004", "TW-EXE-005", "TW-EXE-011"),
    sheet!("usb-devices": "TW-PHY-001", "TW-PHY-013", "TW-PHY-014"),
    sheet!("wallets-sessions": "TW-FIL-021", "TW-FIL-022"),
    sheet!("watched-files": "TW-FIL-001", "TW-IDN-009", "TW-SELF-011", "TW-SELF-012", "TW-SELF-013"),
    sheet!("web-attacks": "TW-SVC-001", "TW-SVC-002", "TW-SVC-009", "TW-SVC-010"),
    sheet!("web-login-guessing": "TW-SVC-011"),
    sheet!("webcam-microphone": "TW-PHY-006"),
    sheet!("windows-already-inside": "TW-AUD-005", "TW-EXE-007"),
    sheet!("windows-commands": "TW-WIN-009", "TW-WIN-011", "TW-WIN-012", "TW-WIN-016", "TW-WIN-019"),
    sheet!("windows-logins": "TW-WIN-005", "TW-WIN-015", "TW-WIN-018"),
    sheet!("windows-persistence": "TW-WIN-002", "TW-WIN-003"),
    sheet!("windows-protection": "TW-WIN-001", "TW-WIN-004", "TW-WIN-017"),
];

impl Sheet {
    /// Its Markdown.
    #[must_use]
    pub fn text(&self, language: Language) -> &'static str {
        match language {
            Language::English => self.english,
            Language::French => self.french,
        }
    }

    /// Its title: its first line, without the mark of a heading.
    #[must_use]
    pub fn title(&self, language: Language) -> &'static str {
        let first = self.text(language).lines().next().unwrap_or_default();
        first.trim_start_matches("# ")
    }
}

/// No sheet has this name. The message lists those that exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownTopic(String);

impl fmt::Display for UnknownTopic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = quoted(self.0.as_bytes()).at_most(80);
        write!(
            f,
            "no sheet about {name}. These exist:\n\n{}",
            list(Language::English)
        )
    }
}

impl std::error::Error for UnknownTopic {}

/// Finds a sheet by its topic, or by the ID an alert shows, such as `TW-IDN-002`; the case does
/// not matter. If an ID has one sheet for Linux and one for Windows, the one of this system.
///
/// # Errors
///
/// If there is none.
pub fn find(name: &str) -> Result<&'static Sheet, UnknownTopic> {
    let is = |candidate: &str| candidate.eq_ignore_ascii_case(name);
    let is_about = |sheet: &&Sheet| sheet.features.iter().any(|id| is(id));
    let is_ours = |sheet: &&Sheet| sheet.topic.starts_with("windows-") == cfg!(windows);
    SHEETS
        .iter()
        .find(|sheet| is(sheet.topic))
        .or_else(|| SHEETS.iter().filter(is_ours).find(is_about))
        .or_else(|| SHEETS.iter().find(is_about))
        .ok_or_else(|| UnknownTopic(name.to_owned()))
}

/// The topics, one per line, with the alerts each one explains.
#[must_use]
pub fn list(language: Language) -> String {
    let width = SHEETS.iter().map(|sheet| sheet.topic.len()).max();
    let width = width.unwrap_or_default();
    let mut out = String::new();
    for sheet in SHEETS {
        // Writing to a `String` cannot fail.
        let _ = writeln!(
            out,
            "{:width$}  {} ({})",
            sheet.topic,
            sheet.title(language),
            sheet.features.join(", ")
        );
    }
    out
}

/// A sheet for a terminal: its Markdown as it is, which reads well as text, with the headings in
/// bold when `bold` is set.
#[must_use]
pub fn render(sheet: &Sheet, language: Language, bold: bool) -> String {
    let text = sheet.text(language);
    let mut out = String::with_capacity(text.len() + 256);
    let mut in_code = false;
    for line in text.lines() {
        // Indented too: code inside a list.
        in_code ^= line.trim_start().starts_with("```");
        // A `#` in code is a comment.
        if bold && !in_code && line.starts_with('#') {
            let _ = writeln!(out, "\u{1b}[1m{line}\u{1b}[0m");
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

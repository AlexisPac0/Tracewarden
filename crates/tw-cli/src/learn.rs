//! `tracewarden learn` (TW-LRN-002): prints a learning sheet.
//!
//! The sheets of `learn/` are part of the program, so they can be read on a machine without a
//! network or without the repository, and always match the rules of the same version.

use std::fmt::{self, Write as _};

use tw_schema::escape::quoted;

/// A learning sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sheet {
    /// Its topic, the name of its file in `learn/`.
    pub topic: &'static str,
    /// The features whose alerts it explains.
    pub features: &'static [&'static str],
    /// The sheet, in Markdown.
    pub text: &'static str,
}

/// Every sheet, by topic. The tests check that none is missing.
pub const SHEETS: &[Sheet] = &[
    Sheet {
        topic: "accounts-changed",
        features: &["TW-IDN-003", "TW-IDN-015"],
        text: include_str!("../../../learn/accounts-changed.md"),
    },
    Sheet {
        topic: "bans",
        features: &["TW-RSP-001", "TW-RSP-002", "TW-RSP-004"],
        text: include_str!("../../../learn/bans.md"),
    },
    Sheet {
        topic: "changed-programs",
        features: &["TW-FIL-002"],
        text: include_str!("../../../learn/changed-programs.md"),
    },
    Sheet {
        topic: "local-password-guessing",
        features: &["TW-IDN-012"],
        text: include_str!("../../../learn/local-password-guessing.md"),
    },
    Sheet {
        topic: "open-ports",
        features: &["TW-NET-002", "TW-NET-017"],
        text: include_str!("../../../learn/open-ports.md"),
    },
    Sheet {
        topic: "persistence",
        features: &["TW-EXE-008", "TW-EXE-009"],
        text: include_str!("../../../learn/persistence.md"),
    },
    Sheet {
        topic: "setuid-programs",
        features: &["TW-EXE-010", "TW-EXE-018"],
        text: include_str!("../../../learn/setuid-programs.md"),
    },
    Sheet {
        topic: "ssh-bruteforce",
        features: &["TW-IDN-001", "TW-IDN-002", "TW-IDN-013"],
        text: include_str!("../../../learn/ssh-bruteforce.md"),
    },
    Sheet {
        topic: "ssh-keys",
        features: &["TW-IDN-004", "TW-IDN-014"],
        text: include_str!("../../../learn/ssh-keys.md"),
    },
    Sheet {
        topic: "stolen-secrets",
        features: &["TW-FIL-004", "TW-FIL-014", "TW-FIL-015"],
        text: include_str!("../../../learn/stolen-secrets.md"),
    },
    Sheet {
        topic: "suspicious-programs",
        features: &[
            "TW-EXE-002",
            "TW-EXE-003",
            "TW-EXE-004",
            "TW-EXE-005",
            "TW-EXE-011",
        ],
        text: include_str!("../../../learn/suspicious-programs.md"),
    },
    Sheet {
        topic: "usb-devices",
        features: &["TW-PHY-001", "TW-PHY-013", "TW-PHY-014"],
        text: include_str!("../../../learn/usb-devices.md"),
    },
    Sheet {
        topic: "watched-files",
        features: &["TW-FIL-001", "TW-IDN-009", "TW-SELF-011"],
        text: include_str!("../../../learn/watched-files.md"),
    },
    Sheet {
        topic: "web-attacks",
        features: &["TW-SVC-001", "TW-SVC-002", "TW-SVC-009", "TW-SVC-010"],
        text: include_str!("../../../learn/web-attacks.md"),
    },
    Sheet {
        topic: "web-login-guessing",
        features: &["TW-SVC-011"],
        text: include_str!("../../../learn/web-login-guessing.md"),
    },
    Sheet {
        topic: "webcam-microphone",
        features: &["TW-PHY-006"],
        text: include_str!("../../../learn/webcam-microphone.md"),
    },
];

impl Sheet {
    /// Its title: its first line, without the mark of a heading.
    #[must_use]
    pub fn title(&self) -> &'static str {
        let first = self.text.lines().next().unwrap_or_default();
        first.trim_start_matches("# ")
    }
}

/// No sheet has this name. The message lists those that exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownTopic(String);

impl fmt::Display for UnknownTopic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = quoted(self.0.as_bytes()).at_most(80);
        write!(f, "no sheet about {name}. These exist:\n\n{}", list())
    }
}

impl std::error::Error for UnknownTopic {}

/// Finds a sheet by its topic, or by the ID an alert shows, such as `TW-IDN-002`; the case does
/// not matter.
///
/// # Errors
///
/// If there is none.
pub fn find(name: &str) -> Result<&'static Sheet, UnknownTopic> {
    let is = |candidate: &str| candidate.eq_ignore_ascii_case(name);
    SHEETS
        .iter()
        .find(|sheet| is(sheet.topic) || sheet.features.iter().any(|id| is(id)))
        .ok_or_else(|| UnknownTopic(name.to_owned()))
}

/// The topics, one per line, with the alerts each one explains.
#[must_use]
pub fn list() -> String {
    let width = SHEETS.iter().map(|sheet| sheet.topic.len()).max();
    let width = width.unwrap_or_default();
    let mut out = String::new();
    for sheet in SHEETS {
        // Writing to a `String` cannot fail.
        let _ = writeln!(
            out,
            "{:width$}  {} ({})",
            sheet.topic,
            sheet.title(),
            sheet.features.join(", ")
        );
    }
    out
}

/// A sheet for a terminal: its Markdown as it is, which reads well as text, with the headings in
/// bold when `bold` is set.
#[must_use]
pub fn render(sheet: &Sheet, bold: bool) -> String {
    let mut out = String::with_capacity(sheet.text.len() + 256);
    let mut in_code = false;
    for line in sheet.text.lines() {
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

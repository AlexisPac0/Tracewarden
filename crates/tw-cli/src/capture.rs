//! `tracewarden capture` (TW-PHY-006, ADR 0023): who uses the webcam and the microphone now, and on Linux who records the screen (TW-PHY-016, ADR 0048).
//!
//! On Linux, `tw-sensor` tells who opens the devices. Behind PipeWire, that is PipeWire: only the user can ask it for whom. The screen is no device, and goes
//! through PipeWire too. So this runs in the session of the user, and the rules decide here too, with the same exceptions. Windows writes who uses the webcam and
//! the microphone in the registry of the user.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};

use serde::Serialize;
use tw_engine::approve::{Asked, Refusal};
use tw_schema::alert::Severity;
use tw_schema::approval::Right;
use tw_schema::{FilePath, Secret, Timestamp};

use crate::status::{escape, to_json};

#[cfg(unix)]
pub mod follow;
#[cfg(unix)]
pub mod graph;
mod judge;
#[cfg(unix)]
mod linux;
#[cfg(windows)]
mod windows;

pub use judge::{Judge, JudgeError};
#[cfg(unix)]
pub use linux::{AskError, Finder, PROGRAM, ask, now};
#[cfg(windows)]
pub use windows::{Follower, now};

/// Who uses the webcam and the microphone, and who records the screen, now.
#[derive(Debug)]
pub struct Now {
    /// The programs.
    pub users: BTreeSet<User>,
    /// Why PipeWire did not answer, if it did not: those that go through it are then not known. Windows has nothing like it.
    pub pipewire: Option<String>,
}

/// A program that uses the webcam or the microphone, or records the screen.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct User {
    /// `camera`, `microphone` or `screen`.
    pub device: &'static str,
    /// The path of the program, or what is known of it.
    pub program: String,
    /// The script that it runs, if it is Python, Node or the like.
    pub script: Option<String>,
    /// Its process, if it is known.
    pub pid: Option<u32>,
    /// Whether PipeWire stands between. Otherwise it has the device open.
    pub through_pipewire: bool,
    /// Whether it is only what the program says of itself.
    pub by_its_word: bool,
    /// Whether the rule leaves it out, or the owner allows it.
    pub expected: bool,
}

impl User {
    /// What it would need to be expected.
    ///
    /// # Errors
    ///
    /// Why it cannot be approved, for a person to read.
    pub fn asked(&self) -> Result<Asked, String> {
        let asked = self
            .needs()
            .ok_or_else(|| "its path is not known".to_owned())?;
        crate::approve::check(&asked)?;
        Ok(asked)
    }

    /// Why it cannot be approved, in one word; `None` if it can, or if it is expected already.
    #[must_use]
    pub fn refusal(&self) -> Option<&'static str> {
        if self.expected {
            return None;
        }
        let refusal = self
            .needs()
            .map_or(Some(Refusal::Place), |asked| asked.refusal());
        refusal.map(Refusal::as_str)
    }

    fn needs(&self) -> Option<Asked> {
        let script = self.script.as_ref().map(FilePath::new).transpose().ok()?;
        Some(Asked {
            right: Right::Capture,
            program: FilePath::new(&self.program).ok()?,
            script,
            tool: None,
        })
    }
}

/// What is heard in the session of the user.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Heard {
    /// A program that is not expected uses the webcam or the microphone, or records the screen.
    Spotted(Spotted),
    /// PipeWire is not followed, for the reason given.
    Deaf(String),
}

/// An alert of TW-PHY-006 or TW-PHY-016 that `tw-core` does not know of: it is not in the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spotted {
    /// When it was seen.
    pub time: Timestamp,
    /// The rule.
    pub feature: String,
    /// How serious the rule says it is.
    pub severity: Severity,
    /// What the rule says.
    pub title: String,
    /// Who it is.
    pub user: User,
}

/// What the users do. Windows does not say who records the screen now, `tw-sensor` hears when it starts.
const WHAT: &str = if cfg!(windows) {
    "uses the webcam or the microphone"
} else {
    "uses the webcam or the microphone, or records the screen,"
};

/// The users as JSON, ending with a newline.
#[must_use]
pub fn render_json(users: &BTreeSet<User>) -> String {
    to_json(users)
}

/// The users for a person to read, ending with a newline.
#[must_use]
pub fn render_text(users: &BTreeSet<User>) -> String {
    if users.is_empty() {
        return format!("Nothing {WHAT} now.\n");
    }
    let mut out = format!("What {WHAT} now:\n\n");
    for user in users {
        // Writing to a `String` cannot fail.
        let _ = write_user(&mut out, user);
    }
    let mut odd = users.iter().filter(|user| !user.expected).peekable();
    if odd.peek().is_some() {
        let is_screen = |user: &User| user.device == Secret::Screen.as_str();
        let sheet = if odd.all(is_screen) {
            "keyboard-screen-clipboard"
        } else {
            "webcam-microphone"
        };
        // Writing to a `String` cannot fail.
        let _ = writeln!(
            out,
            "\nNOT EXPECTED: not made to film or to record. See `tracewarden learn {sheet}`."
        );
    }
    out
}

fn write_user(out: &mut String, user: &User) -> fmt::Result {
    write!(out, "  {:<10}  ", user.device)?;
    write_who(out, user)?;
    if !user.expected {
        out.push_str("  NOT EXPECTED");
    }
    writeln!(out)
}

/// The program, and how it is known.
fn write_who(out: &mut String, user: &User) -> fmt::Result {
    if let Some(script) = &user.script {
        write!(out, "{}, run by ", escape(script))?;
    }
    out.push_str(&escape(&user.program));
    if let Some(pid) = user.pid {
        write!(out, " (process {pid})")?;
    }
    if user.through_pipewire {
        out.push_str(", through PipeWire");
    }
    if user.by_its_word {
        out.push_str(", by its own word");
    }
    Ok(())
}

/// What an alert says of a user, in one line.
pub(crate) fn detail(user: &User) -> String {
    let mut out = format!("{}: ", user.device);
    // Writing to a `String` cannot fail.
    let _ = write_who(&mut out, user);
    out
}

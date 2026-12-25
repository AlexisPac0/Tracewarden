//! `tracewarden hunt` (TW-AUD-005): shows the signs that someone is already inside.
//!
//! What it found is text of the machine's files, which an intruder may have written: it is escaped like everything the command line prints.

use std::fmt::{self, Write as _};
use std::io::{IsTerminal as _, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use tw_audit::{Hunted, Maker, Sign};

use crate::status::{escape, plural, to_json};

/// Most things shown for one sign, and in a list, unless all are asked for.
const MAX_SHOWN: usize = 6;
const MAX_LISTED: usize = 12;

/// The sheet that says what to do next.
#[cfg(unix)]
pub const SHEET: &str = "already-inside";
/// The sheet that says what to do next.
#[cfg(windows)]
pub const SHEET: &str = "windows-already-inside";

/// What the first list is: only the owner of the machine can recognise what is in it.
#[cfg(unix)]
pub const STARTS: &str = "STARTS BY ITSELF, and no package installed it. Do you know each one?";
/// What the first list is: only the owner of the machine can recognise what is in it.
#[cfg(windows)]
pub const STARTS: &str = "STARTS BY ITSELF, and Microsoft did not make it. Do you know each one?";

/// What is compared or checked while it is at work.
#[cfg(unix)]
const STEP: (&str, &str) = ("package compared", "packages compared");
#[cfg(windows)]
const STEP: (&str, &str) = ("signature checked", "signatures checked");

/// Time between two signs that it is still at work.
const PROGRESS: Duration = Duration::from_millis(500);

/// Hunts on the disk at `root`: this machine, with what runs on it, or another one.
#[cfg(unix)]
#[must_use]
pub fn hunt(root: &std::path::Path) -> Hunted {
    let machine = tw_audit::Machine::at(root);
    let is_live = root == std::path::Path::new("/");
    at_work(|done| tw_audit::hunt(&machine, is_live, done))
}

/// Hunts on this machine.
#[cfg(windows)]
#[must_use]
pub fn hunt() -> Hunted {
    at_work(|done| tw_audit::hunt(&tw_audit::Machine::this(), done))
}

/// Does it, and if someone is at the terminal, says that it is at work.
fn at_work(hunt: impl FnOnce(&AtomicU64) -> Hunted) -> Hunted {
    let done = AtomicU64::new(0);
    if !std::io::stderr().is_terminal() {
        return hunt(&done);
    }
    thread::scope(|scope| {
        let (finished, wait) = mpsc::channel::<()>();
        let done = &done;
        scope.spawn(move || {
            while wait.recv_timeout(PROGRESS) == Err(RecvTimeoutError::Timeout) {
                let steps = plural(done.load(Ordering::Relaxed), STEP.0, STEP.1);
                eprint!("\rlooking, {steps}...");
                let _ = std::io::stderr().flush();
            }
            // Leaves the line as it was.
            eprint!("\r{:50}\r", "");
        });
        let found = hunt(done);
        drop(finished);
        found
    })
}

/// What was found as JSON, ending with a newline.
#[must_use]
pub fn render_json(found: &Hunted) -> String {
    to_json(found)
}

/// What was found for a person to read, the most serious first, ending with a newline. `all` leaves nothing out.
#[must_use]
pub fn render_text(found: &Hunted, all: bool) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, found, all);
    out
}

fn write_text(out: &mut String, found: &Hunted, all: bool) -> fmt::Result {
    match found.signs.len() {
        0 => write!(out, "no sign of an intruder")?,
        signs => write!(out, "{} to look at", plural(signs as u64, "sign", "signs"))?,
    }
    let mut looked = Vec::new();
    for (count, one, many) in [
        (
            found.start_files,
            "file that starts something",
            "files that start something",
        ),
        (
            found.programs,
            "program of the system",
            "programs of the system",
        ),
        (
            found.begins,
            "thing that starts by itself",
            "things that start by themselves",
        ),
        (found.signatures, "signature", "signatures"),
        (found.processes, "process", "processes"),
        (found.files, "file on the disk", "files on the disk"),
    ] {
        if count > 0 {
            looked.push(plural(count, one, many));
        }
    }
    writeln!(out, ", in {}", looked.join(", "))?;
    for sign in &found.signs {
        writeln!(out)?;
        write_sign(out, sign, all)?;
    }
    write_known(out, found, all)?;
    if !found.unknown.is_empty() {
        writeln!(out, "\nNOT LOOKED AT")?;
        for what in &found.unknown {
            writeln!(out, "  {}", escape(what))?;
        }
    }
    if found.signs.is_empty() {
        writeln!(
            out,
            "\nThis is not a promise: someone careful leaves less. `tracewarden learn {SHEET}` says what this cannot see."
        )
    } else {
        writeln!(
            out,
            "\nA sign is not a proof: each says when it is honest. `tracewarden learn {SHEET}` says what to do if it is not."
        )
    }
}

fn write_sign(out: &mut String, sign: &Sign, all: bool) -> fmt::Result {
    writeln!(
        out,
        "{:<10}{} ({})",
        sign.severity.as_str(),
        sign.title,
        sign.feature
    )?;
    let max = if all { usize::MAX } else { MAX_SHOWN };
    for (at, found) in sign.found.iter().take(max).enumerate() {
        let label = if at == 0 { "found" } else { "" };
        writeln!(out, "          {label:<7}{}", escape(found))?;
    }
    if sign.found.len() > max {
        writeln!(
            out,
            "                 and {} more: --all lists them",
            sign.found.len() - max
        )?;
    }
    writeln!(out, "          why    {}", sign.why)?;
    writeln!(out, "          honest {}", sign.honest)?;
    writeln!(out, "          do     {}", sign.next)
}

/// What only the owner of the machine can recognise.
fn write_known(out: &mut String, found: &Hunted, all: bool) -> fmt::Result {
    let max = if all { usize::MAX } else { MAX_LISTED };
    let starts = found.starts.iter().map(|start| {
        let by = match &start.made_by {
            Some(Maker::Nobody) => " (nobody signed it)".to_owned(),
            Some(Maker::Gone) => " (the file is gone)".to_owned(),
            Some(Maker::Known(name)) => format!(" (made by {name})"),
            Some(Maker::Unknown) | None => String::new(),
        };
        (start.place.as_str(), format!("{}{by}", start.runs))
    });
    let keys = found
        .keys
        .iter()
        .map(|key| (key.place.as_str(), key.key.clone()));
    let unwatched = found
        .unwatched
        .iter()
        .map(|what| (what.as_str(), String::new()));
    let lists: [(&str, Vec<(&str, String)>); 3] = [
        (STARTS, starts.collect()),
        (
            "KEYS THAT OPEN THIS MACHINE. Do you know each one?",
            keys.collect(),
        ),
        (
            "THE ANTIVIRUS DOES NOT LOOK AT THIS. Did you ask for it?",
            unwatched.collect(),
        ),
    ];
    for (title, list) in lists {
        if list.is_empty() {
            continue;
        }
        writeln!(out, "\n{title}")?;
        for (place, what) in list.iter().take(max) {
            writeln!(out, "  {}", escape(place))?;
            if !what.is_empty() {
                writeln!(out, "      {}", escape(what))?;
            }
        }
        if list.len() > max {
            writeln!(out, "  and {} more: --all lists them", list.len() - max)?;
        }
    }
    Ok(())
}

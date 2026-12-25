//! `tracewarden hunt` (TW-AUD-005): shows the signs that someone is already inside.
//!
//! What it found is text of the machine's files, which an intruder may have written: it is escaped like everything the command line prints.

use std::fmt::{self, Write as _};
use std::io::{IsTerminal as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use tw_audit::{Hunted, Machine, Sign};

use crate::status::{escape, plural, to_json};

/// Most things shown for one sign, and in a list, unless all are asked for.
const MAX_SHOWN: usize = 6;
const MAX_LISTED: usize = 12;

/// Time between two signs that it is still at work.
const PROGRESS: Duration = Duration::from_millis(500);

/// Hunts on the disk at `root`: this machine, with what runs on it, or another one. If someone is at the terminal, says that it is at work.
#[must_use]
pub fn hunt(root: &Path) -> Hunted {
    let machine = Machine::at(root);
    let is_live = root == Path::new("/");
    let done = AtomicU64::new(0);
    if !std::io::stderr().is_terminal() {
        return tw_audit::hunt(&machine, is_live, &done);
    }
    thread::scope(|scope| {
        let (finished, wait) = mpsc::channel::<()>();
        let done = &done;
        scope.spawn(move || {
            while wait.recv_timeout(PROGRESS) == Err(RecvTimeoutError::Timeout) {
                let packages = plural(done.load(Ordering::Relaxed), "package", "packages");
                eprint!("\rlooking, {packages} compared...");
                let _ = std::io::stderr().flush();
            }
            // Leaves the line as it was.
            eprint!("\r{:50}\r", "");
        });
        let found = tw_audit::hunt(&machine, is_live, done);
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
    writeln!(
        out,
        "\n{}",
        if found.signs.is_empty() {
            "This is not a promise: someone careful leaves less. `tracewarden learn already-inside` says what this cannot see."
        } else {
            "A sign is not a proof: each says when it is honest. `tracewarden learn already-inside` says what to do if it is not."
        }
    )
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
    let starts = found
        .starts
        .iter()
        .map(|start| (&start.place, &start.runs))
        .collect();
    let keys = found
        .keys
        .iter()
        .map(|key| (&key.place, &key.key))
        .collect();
    let lists: [(&str, Vec<(&String, &String)>); 2] = [
        (
            "STARTS BY ITSELF, and no package installed it. Do you know each one?",
            starts,
        ),
        ("KEYS THAT OPEN THIS MACHINE. Do you know each one?", keys),
    ];
    for (title, list) in lists {
        if list.is_empty() {
            continue;
        }
        writeln!(out, "\n{title}")?;
        for (place, what) in list.iter().take(max) {
            writeln!(out, "  {}\n      {}", escape(place), escape(what))?;
        }
        if list.len() > max {
            writeln!(out, "  and {} more: --all lists them", list.len() - max)?;
        }
    }
    Ok(())
}

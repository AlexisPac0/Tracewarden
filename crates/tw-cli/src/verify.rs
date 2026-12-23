//! `tracewarden verify` (TW-FIL-002): the installed files that are not what their packages installed.

use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use tw_audit::{Change, Comparison, Difference, Machine, PackagesError, compare_packages};
use tw_schema::escape::escaped;

use crate::status::{escape, plural, to_json};

/// Most lines of a list, unless all are asked for.
const MAX_LINES: usize = 40;

/// Time between two signs that it is still at work.
const PROGRESS: Duration = Duration::from_millis(500);

/// Compares the files of the machine whose disk is at `root`. If someone is at the terminal, says how far
/// it got: it takes a minute or more.
///
/// # Errors
///
/// See [`PackagesError`].
pub fn compare(root: &Path) -> Result<Comparison, PackagesError> {
    let machine = Machine::at(root);
    let done = AtomicU64::new(0);
    if !std::io::stderr().is_terminal() {
        return compare_packages(&machine, &done);
    }
    thread::scope(|scope| {
        let (finished, wait) = mpsc::channel::<()>();
        let done = &done;
        scope.spawn(move || {
            while wait.recv_timeout(PROGRESS) == Err(RecvTimeoutError::Timeout) {
                let packages = plural(done.load(Ordering::Relaxed), "package", "packages");
                eprint!("\r{packages} compared...");
                let _ = std::io::stderr().flush();
            }
            // Leaves the line as it was.
            eprint!("\r{:40}\r", "");
        });
        let found = compare_packages(&machine, done);
        drop(finished);
        found
    })
}

/// The comparison as JSON, ending with a newline.
#[must_use]
pub fn render_json(found: &Comparison) -> String {
    to_json(found)
}

/// The comparison for a person to read, ending with a newline. `all` also lists the settings that changed, and
/// leaves no line out.
#[must_use]
pub fn render_text(found: &Comparison, all: bool) -> String {
    let mut out = format!(
        "{} of {} compared with what was installed\n",
        plural(found.files, "file", "files"),
        plural(found.packages, "package", "packages")
    );
    let max = if all { usize::MAX } else { MAX_LINES };
    if found.changed.is_empty() {
        out.push_str("\nNone changed, settings aside.\n");
    } else {
        list(&mut out, "CHANGED", &found.changed, max);
        out.push_str(
            "See `tracewarden learn changed-programs`: each has a reason, or it is serious.\n",
        );
    }
    list(&mut out, "missing", &found.missing, max);
    if all {
        list(&mut out, "settings changed", &found.settings, max);
    }
    let mut notes = Vec::new();
    if !all && !found.settings.is_empty() {
        notes.push(format!(
            "{} changed, which is what they are for: --all lists them",
            plural(found.settings.len() as u64, "setting", "settings")
        ));
    }
    if found.missing_documentation > 0 {
        notes.push(format!(
            "{} of documentation missing, as in a container",
            plural(found.missing_documentation, "file", "files")
        ));
    }
    if found.silent_packages > 0 {
        notes.push(format!(
            "{} not compared: they do not say what their files were",
            plural(found.silent_packages, "package", "packages")
        ));
    }
    if found.unreadable > 0 {
        notes.push(format!(
            "{} NOT COMPARED: run it as root",
            plural(found.unreadable, "file", "files")
        ));
    }
    if !notes.is_empty() {
        let _ = writeln!(out, "\n{}", notes.join("\n"));
    }
    out
}

fn list(out: &mut String, title: &str, files: &[Difference], max: usize) {
    if files.is_empty() {
        return;
    }
    // Writing to a `String` cannot fail.
    let _ = writeln!(out, "\n{title}: {}", files.len());
    for file in files.iter().take(max) {
        let changes: Vec<&str> = file.changes.iter().map(|change| say(*change)).collect();
        let _ = write!(
            out,
            "  {}  ({})",
            escaped(file.path.as_bytes()),
            escape(&file.package)
        );
        let _ = if changes.is_empty() {
            writeln!(out)
        } else {
            writeln!(out, "\n      {}", changes.join("; "))
        };
    }
    if files.len() > max {
        let _ = writeln!(out, "  and {} more: --all lists them", files.len() - max);
    }
}

fn say(change: Change) -> &'static str {
    match change {
        Change::Content => "not what the package installed",
        Change::Kind => "something else is in its place, such as a link",
        Change::Setuid => "RUNS AS ITS OWNER OR GROUP, whoever starts it (setuid)",
        Change::WritableByAll => "everyone can write it",
        Change::Owner => "root does not own it any more",
        // `Change` may grow.
        _ => "changed",
    }
}

//! `tracewarden pauses` (TW-RSP-005): the programs that were paused because files were being encrypted, or would have been, and what
//! to do with them.
//!
//! It reads the status, as `tracewarden status` does. Whether a process is still paused is asked to the kernel, here: whoever may end or
//! resume it needs nothing from `tw-core`.

use std::fmt::{self, Write as _};
use std::fs;

use tw_api::{PauseStatus, PausesStatus};
use tw_os::places::CONFIG;

use crate::status::{escape, to_json};

/// What is done here, the mode that does it, and how to look at who does it. Windows cannot pause (ADR 0035).
const STOPPED: &str = if cfg!(windows) { "ended" } else { "paused" };
const MODE: &str = if cfg!(windows) { "end" } else { "pause" };
const SERVICE: &str = if cfg!(windows) {
    "Get-Service TracewardenAct"
} else {
    "systemctl status tw-act"
};

/// The pauses as JSON, ending with a newline.
#[must_use]
pub fn render_json(pauses: &PausesStatus) -> String {
    to_json(pauses)
}

/// The pauses for a person to read, ending with a newline. `is_paused` says whether a process is paused now.
#[must_use]
pub fn render_text(pauses: &PausesStatus, is_paused: impl Fn(u32) -> bool) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, pauses, &is_paused);
    out
}

/// Whether the process `pid` is paused, as the kernel says it: `T` in its state.
#[must_use]
pub fn is_paused(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        // Its name comes before, in brackets, and may hold anything.
        stat.rsplit_once(") ")
            .is_some_and(|(_, state)| state.starts_with('T'))
    })
}

/// One line for `tracewarden status`.
pub(crate) fn summary(pauses: &PausesStatus) -> String {
    let there = if pauses.connected {
        ""
    } else {
        "; TW-ACT IS NOT THERE"
    };
    match pauses.mode.as_str() {
        "simulate" => format!(
            "simulated, nothing is {STOPPED}: {} since start{there}; see `tracewarden pauses`",
            pauses.total
        ),
        "pause" | "end" => format!(
            "ransomware is {STOPPED}: {} since start{there}; see `tracewarden pauses`",
            pauses.total
        ),
        "off" => "off".to_owned(),
        "" => "not in this version of tw-core".to_owned(),
        other => escape(other),
    }
}

fn write_text(
    out: &mut String,
    pauses: &PausesStatus,
    is_paused: &dyn Fn(u32) -> bool,
) -> fmt::Result {
    match pauses.mode.as_str() {
        "simulate" => writeln!(
            out,
            "SIMULATION: nothing is {STOPPED}. This is what would be done about ransomware.\n\
             For real: `mode = \"{MODE}\"` under [ransomware] in {CONFIG}."
        )?,
        "pause" | "end" => writeln!(out, "A program that encrypts your files is {STOPPED}.")?,
        "off" => {
            return writeln!(
                out,
                "Pauses are off: see `mode` under [ransomware] in {CONFIG}."
            );
        }
        _ => return writeln!(out, "{}", summary(pauses)),
    }
    if !pauses.connected {
        writeln!(
            out,
            "\nTW-ACT IS NOT THERE: nothing can be {STOPPED}. See `{SERVICE}`."
        )?;
    }
    if pauses.latest.is_empty() {
        return writeln!(out, "\nNo file was encrypted since tw-core started.");
    }
    writeln!(out)?;
    for pause in &pauses.latest {
        write_pause(out, pause, is_paused)?;
    }
    Ok(())
}

fn write_pause(
    out: &mut String,
    pause: &PauseStatus,
    is_paused: &dyn Fn(u32) -> bool,
) -> fmt::Result {
    let exe = pause.exe.as_ref().map(|exe| escape(exe.as_str()));
    writeln!(
        out,
        "{}  {} (process {} of user {})",
        pause.time,
        exe.as_deref().unwrap_or("unknown program"),
        pause.pid,
        pause.uid
    )?;
    let role = match pause.role.as_str() {
        "parent" => "started what encrypted the files",
        _ => "encrypted files",
    };
    writeln!(out, "    {role}: {}", escape(&pause.outcome))?;
    if !pause.paused {
        return Ok(());
    }
    let pid = pause.pid;
    if is_paused(pid) {
        writeln!(out, "    STILL PAUSED. If it was you: kill -CONT {pid}")?;
        writeln!(out, "    If it was not:           kill -KILL {pid}")
    } else {
        writeln!(out, "    not paused any more")
    }
}

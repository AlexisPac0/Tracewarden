//! `tracewarden pauses` (TW-RSP-005, TW-RSP-007): the programs that were paused because they encrypted files or took passwords away, or would have
//! been, and what to do with them.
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

/// What is done about one of the two: `mode` in the configuration.
fn how(mode: &str) -> String {
    match mode {
        "simulate" => "simulated".to_owned(),
        "pause" | "end" => STOPPED.to_owned(),
        "off" => "off".to_owned(),
        "" => "not in this version of tw-core".to_owned(),
        other => escape(other),
    }
}

/// One line for `tracewarden status`.
pub(crate) fn summary(pauses: &PausesStatus) -> String {
    let (files, theft) = (how(&pauses.mode), how(&pauses.theft));
    let said = if files == theft {
        format!("ransomware and thieves of passwords: {files}")
    } else {
        format!("ransomware: {files}; thieves of passwords: {theft}")
    };
    if !is_on(&pauses.mode) && !is_on(&pauses.theft) {
        return said;
    }
    let there = if pauses.connected {
        ""
    } else {
        "; TW-ACT IS NOT THERE"
    };
    format!(
        "{said}; {} since start{there}; see `tracewarden pauses`",
        pauses.total
    )
}

fn is_on(mode: &str) -> bool {
    !matches!(mode, "" | "off")
}

fn write_text(
    out: &mut String,
    pauses: &PausesStatus,
    is_paused: &dyn Fn(u32) -> bool,
) -> fmt::Result {
    let modes = [
        ("Programs that encrypt your files", &pauses.mode),
        (
            "Programs that read your passwords and take them away",
            &pauses.theft,
        ),
    ];
    for (what, mode) in modes {
        let how = match mode.as_str() {
            "simulate" => format!("SIMULATION, nothing is {STOPPED}"),
            _ => how(mode),
        };
        writeln!(out, "{what}: {how}.")?;
    }
    if modes.iter().any(|(_, mode)| *mode == "simulate") {
        writeln!(
            out,
            "For real: `mode = \"{MODE}\"` under [ransomware] or [theft] in {CONFIG}."
        )?;
    }
    if !modes.iter().any(|(_, mode)| is_on(mode)) {
        return Ok(());
    }
    if !pauses.connected {
        writeln!(
            out,
            "\nTW-ACT IS NOT THERE: nothing can be {STOPPED}. See `{SERVICE}`."
        )?;
    }
    if pauses.latest.is_empty() {
        return writeln!(out, "\nNothing of the kind since tw-core started.");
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
        "sender" => "went to the Internet after passwords were read",
        "reader" => "read passwords",
        _ => "encrypted files",
    };
    let connections = match pause.closed {
        0 => String::new(),
        1 => ", and 1 connection closed".to_owned(),
        number => format!(", and {number} connections closed"),
    };
    writeln!(out, "    {role}: {}{connections}", escape(&pause.outcome))?;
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

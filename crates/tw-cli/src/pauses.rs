//! `tracewarden pauses` (TW-RSP-005, TW-RSP-007): the programs that were paused because they encrypted files or took passwords away, or would have
//! been, and what to do with them.
//!
//! It reads the status, as `tracewarden status` does. Whether a process is still paused is asked to the kernel, here: whoever may end or
//! resume it needs nothing from `tw-core`.

use std::fmt::{self, Write as _};
use std::fs;

use tw_api::{PauseStatus, PausesStatus};
use tw_os::places::CONFIG;
use tw_schema::FilePath;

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

/// The pauses for a person to read, ending with a newline. `is_paused` says whether a process is paused now, and `shut_out` has the programs that are kept
/// out of the network: on Windows.
#[must_use]
pub fn render_text(
    pauses: &PausesStatus,
    is_paused: impl Fn(u32) -> bool,
    shut_out: &[FilePath],
) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, pauses, &is_paused);
    let _ = write_shut_out(&mut out, shut_out);
    out
}

fn write_shut_out(out: &mut String, programs: &[FilePath]) -> fmt::Result {
    if programs.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "\nKept out of the network, until an administrator lets them in with `tracewarden resume PROGRAM`:"
    )?;
    for program in programs {
        writeln!(out, "    {}", escape(program.as_str()))?;
    }
    Ok(())
}

/// Lets what was stopped go on: `what` is the number of a process that is paused. Gives what to print.
///
/// # Errors
///
/// Fails if it is not paused, or if it belongs to someone else.
#[cfg(unix)]
pub fn resume(what: &str) -> Result<String, String> {
    signal(what, nix::sys::signal::Signal::SIGCONT)?;
    Ok(format!("The process {what} goes on.\n"))
}

/// Ends what was stopped, as [`resume`] lets it go on.
///
/// # Errors
///
/// As [`resume`].
#[cfg(unix)]
pub fn end(what: &str) -> Result<String, String> {
    signal(what, nix::sys::signal::Signal::SIGKILL)?;
    Ok(format!("The process {what} is ended.\n"))
}

#[cfg(unix)]
fn signal(what: &str, signal: nix::sys::signal::Signal) -> Result<(), String> {
    use nix::errno::Errno;
    use nix::unistd::Pid;

    let not_one = || {
        format!(
            "{} is not the number of a process that is paused: see `tracewarden pauses`",
            escape(what)
        )
    };
    let pid = what
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 1 && is_paused(*pid));
    let pid = pid
        .and_then(|pid| i32::try_from(pid).ok())
        .ok_or_else(not_one)?;
    nix::sys::signal::kill(Pid::from_raw(pid), signal).map_err(|error| match error {
        Errno::EPERM => {
            format!("the process {pid} belongs to someone else: run this with sudo")
        }
        _ => format!("cannot send a signal to the process {pid}: {error}"),
    })
}

/// Lets a program that was shut out of the network go there again: `what` is its path. Gives what to print.
///
/// # Errors
///
/// Fails if it was not shut out, without the rights of an administrator, or if the system refuses.
#[cfg(windows)]
pub fn resume(what: &str) -> Result<String, String> {
    use tw_os::network;

    let program = shut_out(what)?;
    if !tw_os::is_admin() {
        return Err("only an administrator lets a program in again: run this as one".to_owned());
    }
    network::let_in(&program).map_err(|error| format!("cannot let it in: {error}"))?;
    Ok(format!(
        "{} may go to the network again.\n",
        escape(program.as_str())
    ))
}

/// The program that was shut out and that has this path.
///
/// # Errors
///
/// Fails if there is none.
#[cfg(windows)]
pub fn shut_out(what: &str) -> Result<FilePath, String> {
    let programs = tw_os::network::shut_out_programs()
        .map_err(|error| format!("cannot see who was shut out: {error}"))?;
    programs
        .into_iter()
        .map(|(program, _)| program)
        .find(|program| program.as_str().eq_ignore_ascii_case(what))
        .ok_or_else(|| {
            format!(
                "{} was not shut out of the network: see `tracewarden pauses`",
                escape(what)
            )
        })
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
        writeln!(
            out,
            "    STILL PAUSED. If it was you: tracewarden resume {pid}"
        )?;
        writeln!(out, "    If it was not:           kill -KILL {pid}")
    } else {
        writeln!(out, "    not paused any more")
    }
}

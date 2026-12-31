//! `tracewarden pauses` (TW-RSP-005, TW-RSP-007, TW-RSP-009, TW-RSP-010): the programs that were paused because they encrypted files, took passwords away or let someone
//! elsewhere control this machine, or because their owner asked for it, or that would have been, and what to do with them.
//!
//! It reads the status, as `tracewarden status` does. Whether a process is still paused is asked to the kernel, here: whoever may end or
//! resume it needs nothing from `tw-core`.

use std::fmt::{self, Write as _};
use std::fs;

use tw_api::{PauseStatus, PausesStatus};
use tw_os::network::KeptOut;
use tw_os::places::CONFIG;
use tw_schema::ToolName;

use crate::status::{escape, to_json};

/// What is done here, the mode that does it, and how to look at who does it. Windows cannot pause (ADR 0035).
const STOPPED: &str = if cfg!(windows) { "ended" } else { "paused" };
const MODE: &str = if cfg!(windows) { "end" } else { "pause" };
pub(crate) const SERVICE: &str = if cfg!(windows) {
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
    shut_out: &[KeptOut],
) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, pauses, &is_paused);
    let _ = write_shut_out(&mut out, shut_out);
    out
}

fn write_shut_out(out: &mut String, programs: &[KeptOut]) -> fmt::Result {
    if programs.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "\nKept out of the network, until an administrator lets them in with this command:"
    )?;
    for kept in programs {
        let path = escape(kept.program.as_str());
        let command = match &kept.tool {
            Some(tool) => format!("tracewarden approve --tool \"{tool}\""),
            None => format!("tracewarden resume \"{path}\""),
        };
        writeln!(out, "    {path}\n        {command}")?;
    }
    Ok(())
}

/// Lets `tool` go on, once it was approved: its processes that are paused. Gives what to print.
///
/// # Errors
///
/// Fails if the system refuses.
#[cfg(unix)]
pub fn let_go(tool: &ToolName) -> Result<String, String> {
    use tw_os::control;

    let processes = fs::read_dir("/proc").map_err(|error| error.to_string())?;
    let mut gone_on = 0_u64;
    for entry in processes.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let exe = fs::read_link(format!("/proc/{pid}/exe"));
        let is_it = exe
            .is_ok_and(|exe| control::tool_of(&exe.to_string_lossy(), &[]).as_ref() == Some(tool));
        if is_it && is_paused(pid) && resume(&pid.to_string()).is_ok() {
            gone_on += 1;
        }
    }
    Ok(if gone_on == 0 {
        String::new()
    } else {
        "It was stopped, and goes on.\n".to_owned()
    })
}

/// Lets `tool` go to the network again, once it was approved. Gives what to print.
///
/// # Errors
///
/// Fails if the system refuses.
#[cfg(windows)]
pub fn let_go(tool: &ToolName) -> Result<String, String> {
    use tw_os::network;

    let failed = |error: std::io::Error| format!("it is approved, and cannot be let in: {error}");
    let mut said = String::new();
    for kept in network::shut_out_programs().map_err(failed)? {
        if kept.tool.as_ref() == Some(tool) {
            network::let_in(&kept.program).map_err(failed)?;
            "It was closed, and may go to the network again: start it.\n".clone_into(&mut said);
        }
    }
    Ok(said)
}

/// Lets what was stopped go on: `what` is the number of a process that is paused. What it started, and that is paused too, goes on with it. Gives what to print.
///
/// # Errors
///
/// Fails if it is not paused, or if it belongs to someone else.
#[cfg(unix)]
pub fn resume(what: &str) -> Result<String, String> {
    let others = signal_all(what, nix::sys::signal::Signal::SIGCONT)?;
    Ok(format!("The process {what} goes on{others}.\n"))
}

/// Ends what was stopped, as [`resume`] lets it go on.
///
/// # Errors
///
/// As [`resume`].
#[cfg(unix)]
pub fn end(what: &str) -> Result<String, String> {
    let others = signal_all(what, nix::sys::signal::Signal::SIGKILL)?;
    Ok(format!("The process {what} is ended{others}.\n"))
}

/// Whether the process `pid`, and all that it started and that is paused, are of whoever runs this.
#[cfg(unix)]
#[must_use]
pub fn is_mine(pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let me = tw_os::user_id();
    let is_of_me = |pid: u32| fs::metadata(format!("/proc/{pid}")).is_ok_and(|it| it.uid() == me);
    let below = tw_os::family::below(pid);
    is_of_me(pid)
        && below
            .into_iter()
            .all(|pid| !is_paused(pid) || is_of_me(pid))
}

/// Sends `sent` to the process `what`, then to those that it started and that are paused too. Gives how many they were, to say it.
#[cfg(unix)]
fn signal_all(what: &str, sent: nix::sys::signal::Signal) -> Result<String, String> {
    // Looked for first: once it is over, nothing says any more what it started.
    let below = match what.parse() {
        Ok(pid) if is_mine(pid) || tw_os::is_admin() => tw_os::family::below(pid),
        // A part of them would go on, and the rest could not be reached any more from here.
        Ok(pid) if is_paused(pid) => {
            return Err(format!(
                "the process {pid}, or what it started, belongs to someone else: run this with sudo"
            ));
        }
        _ => Vec::new(),
    };
    signal(what, sent)?;
    let others = below
        .into_iter()
        .filter(|pid| is_paused(*pid) && signal(&pid.to_string(), sent).is_ok())
        .count();
    Ok(match others {
        0 => String::new(),
        1 => ", with 1 that it started".to_owned(),
        others => format!(", with {others} that it started"),
    })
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

    let KeptOut { program, .. } = shut_out(what)?;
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
pub fn shut_out(what: &str) -> Result<KeptOut, String> {
    let programs = tw_os::network::shut_out_programs()
        .map_err(|error| format!("cannot see who was shut out: {error}"))?;
    programs
        .into_iter()
        .find(|kept| kept.program.as_str().eq_ignore_ascii_case(what))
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
    let said = format!("{said}; remote control: {}", how(&pauses.control));
    if ![&pauses.mode, &pauses.theft, &pauses.control]
        .into_iter()
        .any(|mode| is_on(mode))
    {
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
        (
            "Tools that let someone elsewhere control this machine",
            &pauses.control,
        ),
    ];
    for (what, mode) in modes {
        let how = match mode.as_str() {
            "simulate" => format!("SIMULATION, nothing is {STOPPED}"),
            _ => how(mode),
        };
        writeln!(out, "{what}: {how}.")?;
    }
    if [&pauses.mode, &pauses.theft]
        .iter()
        .any(|mode| *mode == "simulate")
    {
        writeln!(
            out,
            "How the simulation goes, and to stop them for real: tracewarden stopping"
        )?;
    }
    if pauses.control == "simulate" {
        writeln!(
            out,
            "For real: `mode = \"{MODE}\"` under [control] in {CONFIG}."
        )?;
    }
    let is_on = modes.iter().any(|(_, mode)| is_on(mode));
    // What its owner had stopped is told whatever the modes are.
    if !is_on && pauses.latest.is_empty() {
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
    let exe = match (&pause.tool, exe) {
        (Some(tool), Some(exe)) => Some(format!("{}, {exe}", escape(tool))),
        (_, exe) => exe,
    };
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
        "controller" => "lets someone elsewhere control this machine",
        "named" => "you had it stopped",
        _ => "encrypted files",
    };
    let connections = match pause.closed {
        0 => String::new(),
        1 => ", and 1 connection closed".to_owned(),
        number => format!(", and {number} connections closed"),
    };
    let from = pause
        .alert
        .map(|alert| format!(" from the alert {alert}"))
        .unwrap_or_default();
    let others = match pause.others {
        0 => String::new(),
        1 => ", with 1 program that it started".to_owned(),
        number => format!(", with {number} programs that it started"),
    };
    writeln!(
        out,
        "    {role}{from}: {}{others}{connections}",
        escape(&pause.outcome)
    )?;
    if let Some(tool) = pause.tool.as_ref().filter(|_| pause.shut_out) {
        return writeln!(
            out,
            "    If it is yours: tracewarden approve --tool \"{}\"",
            escape(tool)
        );
    }
    if !pause.paused {
        return Ok(());
    }
    let pid = pause.pid;
    if is_paused(pid) {
        let command = match &pause.tool {
            Some(tool) => format!("sudo tracewarden approve --tool \"{}\"", escape(tool)),
            None => format!("tracewarden resume {pid}"),
        };
        writeln!(out, "    STILL PAUSED. If it was you: {command}")?;
        match pause.alert {
            Some(alert) => writeln!(
                out,
                "    If it was not:           tracewarden stop {alert} --end"
            ),
            None => writeln!(out, "    If it was not:           kill -KILL {pid}"),
        }
    } else {
        writeln!(out, "    not paused any more")
    }
}

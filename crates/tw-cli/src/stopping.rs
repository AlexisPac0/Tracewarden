//! `tracewarden stopping` (TW-RSP-013, ADR 0066): whether ransomware and thieves of passwords are stopped for real, or only told, how the simulation goes, and to
//! choose.
//!
//! Only an administrator can write the choice. The application runs this same command, with the password of one.

use std::fmt::{self, Write as _};
use std::path::Path;
use std::thread;
use std::time::Duration;

use tw_api::{PausesStatus, ThreatStatus, TrialStatus};
use tw_os::kept;
use tw_os::places::CONFIG;
use tw_schema::Timestamp;
use tw_schema::stopping::{Stopping, Threat};

use crate::pauses::SERVICE;
use crate::status::{escape, plural, to_json};

/// What is done here: Windows cannot pause (ADR 0035).
const STOPPED: &str = if cfg!(windows) { "ended" } else { "paused" };

const SUDO: &str = if cfg!(windows) { "" } else { "sudo " };

/// What is done about each threat as JSON, ending with a newline.
#[must_use]
pub fn render_json(pauses: &PausesStatus) -> String {
    to_json(&pauses.threats)
}

/// The same for a person to read, ending with a newline.
#[must_use]
pub fn render_text(pauses: &PausesStatus) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, pauses);
    out
}

fn write_text(out: &mut String, pauses: &PausesStatus) -> fmt::Result {
    if pauses.threats.is_empty() {
        return writeln!(
            out,
            "This tw-core is older than this command: restart it, or this machine."
        );
    }
    if !pauses.trouble.is_empty() {
        writeln!(
            out,
            "NOTHING IS STOPPED FOR REAL: what was chosen cannot be read ({}).\n",
            escape(&pauses.trouble)
        )?;
    }
    for threat in &pauses.threats {
        write_one(out, pauses, threat)?;
    }
    if !pauses.connected {
        writeln!(
            out,
            "TW-ACT IS NOT THERE: nothing can be {STOPPED}, nor tried. See `{SERVICE}`.\n"
        )?;
    }
    let can_choose = |is_real: bool| {
        let mut threats = pauses.threats.iter();
        threats.any(|one| !one.is_written && one.real_since.is_some() == is_real)
    };
    if can_choose(false) {
        writeln!(out, "To stop them for real: {SUDO}tracewarden stopping on")?;
    }
    if can_choose(true) {
        writeln!(
            out,
            "To only be told again: {SUDO}tracewarden stopping simulate"
        )?;
    }
    writeln!(
        out,
        "Add `ransomware` or `theft` for one of them. What was {STOPPED}, or would have been: tracewarden pauses"
    )
}

/// Programs that do it, as they are called here.
fn who(threat: &str) -> String {
    match threat {
        "ransomware" => "Programs that encrypt your files".to_owned(),
        "theft" => "Programs that read your passwords and take them away".to_owned(),
        other => escape(other),
    }
}

fn write_one(out: &mut String, pauses: &PausesStatus, threat: &ThreatStatus) -> fmt::Result {
    let mode = match &*threat.threat {
        "ransomware" => &pauses.mode,
        _ => &pauses.theft,
    };
    let is_real = matches!(&**mode, "pause" | "end");
    let how = match &**mode {
        "simulate" => format!("only told, nothing is {STOPPED}"),
        "off" => "off".to_owned(),
        _ if is_real => format!("{} FOR REAL", STOPPED.to_uppercase()),
        other => escape(other),
    };
    writeln!(out, "{}: {how}.", who(&threat.threat))?;
    if let Some(since) = threat.real_since {
        writeln!(out, "  Since {since}.")?;
    }
    if let Some(trial) = threat.trial.as_ref().filter(|_| !is_real) {
        write_trial(out, trial)?;
    }
    if threat.is_written {
        writeln!(
            out,
            "  Written in {CONFIG}: take `mode` away there to choose with this command."
        )?;
    }
    writeln!(out)
}

fn write_trial(out: &mut String, trial: &TrialStatus) -> fmt::Result {
    let quiet = plural(u64::from(trial.quiet_days), "quiet day", "quiet days");
    writeln!(
        out,
        "  {quiet} so far, {}.",
        if trial.is_enough() {
            "which is enough: you can stop them for real".to_owned()
        } else {
            format!("{} are advised before anything is {STOPPED}", trial.advised)
        }
    )?;
    if let Some(last) = &trial.last {
        writeln!(
            out,
            "  {} would have been {STOPPED} since {}, {} the last one, on {}. If it is yours, say that it is normal.",
            plural(u64::from(trial.would), "program", "programs"),
            trial.since,
            escape(last.exe.as_str()),
            last.time
        )?;
    }
    Ok(())
}

/// Chooses in the file at `path` whether `threats` are stopped for real, and says what that does. `status` is what `tw-core` said before, if it answered.
///
/// # Errors
///
/// Says why it cannot be chosen, or why the file could not be read or written.
pub fn choose(
    path: &Path,
    threats: &[Threat],
    is_real: bool,
    status: Option<&PausesStatus>,
) -> Result<String, String> {
    let of = |threat: Threat| {
        let mut all = status.into_iter().flat_map(|status| &status.threats);
        all.find(|one| one.threat == threat.as_str())
    };
    if let Some(written) = threats
        .iter()
        .find(|&&threat| of(threat).is_some_and(|one| one.is_written))
    {
        return Err(format!(
            "`mode` under [{}] in {CONFIG} already says what to do: change it there, or take it away",
            written.as_str()
        ));
    }
    let failed = |what: &str, error| format!("cannot {what} {}: {error}", path.display());
    let mut chosen: Stopping = kept::load(path).map_err(|error| failed("read", error))?;
    let now = Timestamp::now();
    for &threat in threats {
        // The first date stays: since then, it is stopped.
        let since = chosen.since(threat).unwrap_or(now);
        chosen.set(threat, is_real.then_some(since));
    }
    kept::save(path, &chosen).map_err(|error| failed("write", error))?;
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_chosen(&mut out, threats, is_real, &of, status);
    Ok(out)
}

fn write_chosen<'s>(
    out: &mut String,
    threats: &[Threat],
    is_real: bool,
    of: &dyn Fn(Threat) -> Option<&'s ThreatStatus>,
    status: Option<&PausesStatus>,
) -> fmt::Result {
    for &threat in threats {
        let who = who(threat.as_str());
        if !is_real {
            writeln!(
                out,
                "{who}: from now on, you are told, and nothing is {STOPPED}."
            )?;
            continue;
        }
        writeln!(out, "{who} are {STOPPED} from now on, by themselves.")?;
        let trial = of(threat).and_then(|one| one.trial.as_ref());
        if let Some(trial) = trial.filter(|trial| !trial.is_enough()) {
            writeln!(
                out,
                "  It was tried for {} only, and {} are advised: one of yours may be {STOPPED} too.",
                plural(u64::from(trial.quiet_days), "quiet day", "quiet days"),
                trial.advised
            )?;
        }
    }
    if is_real {
        writeln!(
            out,
            "{}",
            if cfg!(windows) {
                "What a program had not saved is lost when it is ended. If one of yours was: tracewarden pauses"
            } else {
                "If one of yours is: tracewarden pauses says how to have it go on, with all that it had"
            }
        )?;
    }
    match status {
        None => writeln!(
            out,
            "tw-core did not answer: this is for when it runs again."
        ),
        Some(status) if is_real && !status.connected => writeln!(
            out,
            "TW-ACT IS NOT THERE: nothing can be {STOPPED} until it is. See `{SERVICE}`."
        ),
        Some(_) => Ok(()),
    }
}

/// Waits until `tw-core` does what was chosen, as `ask` says: it reads the choice again within a second or two. Not for ever: it may not run.
pub fn wait_for(threats: &[Threat], is_real: bool, ask: impl Fn() -> Option<PausesStatus>) {
    const TRIES: u32 = 25;
    const PAUSE: Duration = Duration::from_millis(200);
    for _ in 0..TRIES {
        let Some(status) = ask() else {
            return;
        };
        let is_done = |threat: &Threat| {
            let mut all = status.threats.iter();
            all.any(|one| one.threat == threat.as_str() && one.real_since.is_some() == is_real)
        };
        if threats.iter().all(is_done) {
            return;
        }
        thread::sleep(PAUSE);
    }
}

#[cfg(test)]
mod tests {
    use tw_api::LastStop;
    use tw_schema::FilePath;

    use super::*;

    fn at(days: i128) -> Timestamp {
        Timestamp::from_unix_nanos(1_797_000_000_000_000_000 + days * 86_400_000_000_000).unwrap()
    }

    fn threat(threat: Threat, quiet_days: u32) -> ThreatStatus {
        ThreatStatus {
            threat: threat.as_str().to_owned(),
            is_written: false,
            real_since: None,
            trial: Some(TrialStatus {
                since: at(0),
                quiet_days,
                advised: 14,
                would: 0,
                last: None,
            }),
        }
    }

    fn pauses(ransomware: ThreatStatus, theft: ThreatStatus) -> PausesStatus {
        let mode = |one: &ThreatStatus| {
            let real = if cfg!(windows) { "end" } else { "pause" };
            one.real_since.map_or("simulate", |_| real).to_owned()
        };
        PausesStatus {
            mode: mode(&ransomware),
            theft: mode(&theft),
            connected: true,
            threats: vec![ransomware, theft],
            ..PausesStatus::default()
        }
    }

    #[test]
    fn how_the_simulation_goes_is_said_with_what_to_do() {
        let mut theft = threat(Threat::Theft, 0);
        let trial = theft.trial.as_mut().unwrap();
        trial.would = 1;
        trial.last = Some(LastStop {
            time: at(3),
            exe: FilePath::new("/usr/bin/restic\u{1b}[1m").unwrap(),
        });
        let said = render_text(&pauses(threat(Threat::Ransomware, 14), theft));
        for part in [
            format!("Programs that encrypt your files: only told, nothing is {STOPPED}.\n"),
            "  14 quiet days so far, which is enough: you can stop them for real.\n".to_owned(),
            format!("  0 quiet days so far, 14 are advised before anything is {STOPPED}.\n"),
            format!(
                "  1 program would have been {STOPPED} since 2026-12-11T14:40:00Z, /usr/bin/restic"
            ),
            format!("To stop them for real: {SUDO}tracewarden stopping on\n"),
        ] {
            assert!(said.contains(&part), "{part}\n{said}");
        }
        assert!(
            !said.contains('\u{1b}') && !said.contains("simulate"),
            "{said}"
        );
    }

    #[test]
    fn what_is_stopped_for_real_says_since_when() {
        let mut real = threat(Threat::Ransomware, 0);
        (real.trial, real.real_since) = (None, Some(at(20)));
        let mut written = threat(Threat::Theft, 2);
        written.is_written = true;
        let mut status = pauses(real, written);
        status.connected = false;
        let said = render_text(&status);
        let expected = format!(
            "Programs that encrypt your files: {} FOR REAL.\n  Since 2026-12-31T14:40:00Z.\n\n",
            STOPPED.to_uppercase()
        );
        assert!(said.starts_with(&expected), "{said}");
        assert!(said.contains("take `mode` away there"), "{said}");
        assert!(said.contains("TW-ACT IS NOT THERE"), "{said}");
        assert!(said.contains("tracewarden stopping simulate"), "{said}");
        assert!(!said.contains("tracewarden stopping on"), "{said}");
        let old = render_text(&PausesStatus::default());
        assert!(old.contains("older than this command"), "{old}");
    }

    #[test]
    fn a_choice_is_kept_and_can_be_taken_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stopping.json");
        let status = pauses(threat(Threat::Ransomware, 14), threat(Threat::Theft, 3));
        let said = choose(&path, &Threat::ALL, true, Some(&status)).unwrap();
        assert!(
            said.contains("Programs that encrypt your files are"),
            "{said}"
        );
        assert_eq!(said.matches("days only").count(), 1, "{said}");
        let first: Stopping = kept::load(&path).unwrap();
        assert!(Threat::ALL.iter().all(|&one| first.since(one).is_some()));
        // Once more changes no date.
        let said = choose(&path, &[Threat::Theft], true, None).unwrap();
        assert!(said.contains("tw-core did not answer"), "{said}");
        assert_eq!(kept::load::<Stopping>(&path).unwrap(), first);
        choose(&path, &[Threat::Theft], false, Some(&status)).unwrap();
        let left: Stopping = kept::load(&path).unwrap();
        assert_eq!((left.ransomware, left.theft), (first.ransomware, None));
    }

    #[test]
    fn what_the_configuration_says_is_not_changed_behind_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stopping.json");
        let mut written = threat(Threat::Theft, 2);
        written.is_written = true;
        let status = pauses(threat(Threat::Ransomware, 2), written);
        let why = choose(&path, &Threat::ALL, true, Some(&status)).unwrap_err();
        assert!(why.contains("[theft]"), "{why}");
        assert!(!path.exists());
        choose(&path, &[Threat::Ransomware], true, Some(&status)).unwrap();
        assert!(path.exists());
    }
}

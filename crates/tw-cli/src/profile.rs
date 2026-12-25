//! `tracewarden profile` (TW-PRF-001, ADR 0043): what this machine is said to be, what that changes, and how to choose another.
//!
//! What is chosen now comes from `tw-core`. Choosing writes one line of the configuration, which only an administrator can do.

use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use tw_api::ProfileStatus;
use tw_engine::profile::{Profile, ProfileName, chosen_in};

use crate::status::{escape, plural, to_json};

/// How to have `tw-core` read its configuration again.
const RESTART: &str = if cfg!(windows) {
    "Restart-Service TracewardenCore"
} else {
    "sudo systemctl restart tw-core"
};

/// What comes before a command that needs all rights.
const SUDO: &str = if cfg!(windows) { "" } else { "sudo " };

/// The profile and what it changes as JSON, ending with a newline.
#[must_use]
pub fn render_json(status: &ProfileStatus) -> String {
    to_json(status)
}

/// What this machine is said to be, for a person to read, ending with a newline. `is_server` says whether it looks like one.
///
/// # Errors
///
/// Never for a build whose tests passed.
pub fn render_now(status: &ProfileStatus, is_server: bool) -> Result<String, String> {
    let name: ProfileName = status
        .name
        .parse()
        .map_err(|_| "this tw-core does not know profiles: update it".to_owned())?;
    let profile = name.profile()?;
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_now(&mut out, name, &profile, status, is_server);
    Ok(out)
}

fn write_now(
    out: &mut String,
    name: ProfileName,
    profile: &Profile,
    status: &ProfileStatus,
    is_server: bool,
) -> fmt::Result {
    writeln!(out, "{name}: {}\n{}", profile.title, profile.about)?;
    if status.changes.is_empty() {
        writeln!(out, "\nEach rule is as serious as its file says.")?;
    } else {
        writeln!(out, "\nNOT AS SERIOUS AS THEIR FILE SAYS, OR MORE")?;
    }
    for change in &status.changes {
        let of_profile = profile
            .changes
            .iter()
            .find(|known| known.rule.as_str() == change.rule);
        let why = match of_profile {
            _ if change.own => "you chose it",
            Some(known) => &known.why,
            // An older or a newer tw-core.
            None => "",
        };
        let line = format!(
            "  {}  {:8} -> {:8}  {why}",
            escape(&change.rule),
            escape(&change.from),
            escape(&change.to)
        );
        writeln!(out, "{}", line.trim_end())?;
    }
    if status.changes_more > 0 {
        writeln!(out, "  and {} more", status.changes_more)?;
    }
    for rule in &status.unknown {
        writeln!(
            out,
            "\n[severity] names {}, and no such rule is loaded.",
            escape(rule)
        )?;
    }
    if is_server && name == ProfileName::Pc {
        writeln!(
            out,
            "\nThis machine looks like a server: see `tracewarden profile server`."
        )?;
    }
    let others: Vec<String> = ProfileName::ALL
        .into_iter()
        .filter(|&other| other != name)
        .map(|other| format!("`tracewarden profile {other}`"))
        .collect();
    writeln!(
        out,
        "\n{} say what they would change.",
        others.join(" and ")
    )
}

/// What the profile `name` changes, for a person to read, ending with a newline.
///
/// # Errors
///
/// Never for a build whose tests passed.
pub fn render_one(name: ProfileName) -> Result<String, String> {
    let profile = name.profile()?;
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_one(&mut out, name, &profile);
    Ok(out)
}

fn write_one(out: &mut String, name: ProfileName, profile: &Profile) -> fmt::Result {
    writeln!(out, "{name}: {}\n{}", profile.title, profile.about)?;
    if profile.changes.is_empty() {
        writeln!(
            out,
            "\nThe rules are written for it: each is as serious as its file says."
        )?;
    } else {
        let count = plural(profile.changes.len() as u64, "rule", "rules");
        writeln!(out, "\nIt changes how serious {count} are:")?;
    }
    for change in &profile.changes {
        writeln!(
            out,
            "  {}  {:8}  {}",
            change.rule,
            change.severity.as_str(),
            change.why
        )?;
    }
    writeln!(
        out,
        "\nNo rule is turned off. To choose it: {SUDO}tracewarden profile {name} --set"
    )
}

/// Chooses the profile `name` in the configuration at `path`, and says what is left to do.
///
/// # Errors
///
/// Why the configuration could not be read, understood or written.
pub fn set(path: &Path, name: ProfileName) -> Result<String, String> {
    let shown = path.display();
    let failed = |what: &str, error: &io::Error| match error.kind() {
        io::ErrorKind::PermissionDenied => {
            format!(
                "cannot {what} {shown}: run it {}",
                if cfg!(windows) {
                    "as an administrator"
                } else {
                    "with sudo"
                }
            )
        }
        _ => format!("cannot {what} {shown}: {error}"),
    };
    let before = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(failed("read", &error)),
    };
    let after = chosen_in(&before, name).map_err(|why| {
        format!("{shown} was left as it is: {why}. Write `profile = \"{name}\"` in its first line")
    })?;
    if after != before {
        replace(path, &after).map_err(|error| failed("write", &error))?;
    }
    Ok(format!(
        "{shown} says: profile = \"{name}\"\nIt counts once tw-core has started again: {RESTART}\n"
    ))
}

/// Writes `text` at `path` in one step, with the rights that the file had.
fn replace(path: &Path, text: &str) -> io::Result<()> {
    // A link stays one.
    let path: PathBuf = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut new = path.clone().into_os_string();
    new.push(".new");
    let new = PathBuf::from(new);
    // What a program that was stopped left there.
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let written = write_new(&new, &path, text).and_then(|()| fs::rename(&new, &path));
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written
}

fn write_new(new: &Path, old: &Path, text: &str) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(new)?;
    match fs::metadata(old) {
        Ok(known) => file.set_permissions(known.permissions())?,
        Err(_) => readable(&file)?,
    }
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// `tw-core` is not root: it must be able to read it, whatever the umask of who writes.
#[cfg(unix)]
fn readable(file: &fs::File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(fs::Permissions::from_mode(0o644))
}

/// The folder says who can read it.
#[cfg(windows)]
#[allow(clippy::unnecessary_wraps, reason = "the same as on Linux")]
fn readable(_: &fs::File) -> io::Result<()> {
    Ok(())
}

/// Whether this machine looks like a server: nothing starts a desktop.
#[cfg(unix)]
#[must_use]
pub fn is_server() -> bool {
    let target = |folder: &str| fs::read_link(Path::new(folder).join("default.target")).ok();
    let target = target("/etc/systemd/system").or_else(|| target("/usr/lib/systemd/system"));
    target.is_some_and(|target| target.ends_with("multi-user.target"))
}

/// Whether this machine looks like a server: Windows says it.
#[cfg(windows)]
#[must_use]
pub fn is_server() -> bool {
    let version = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let kind = tw_os::registry::Hive::Machine.text(version, "InstallationType");
    kind.is_ok_and(|kind| kind.is_some_and(|kind| kind.starts_with("Server")))
}

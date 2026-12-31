//! What Linux has: units of systemd, the table of cron of a person, and files whose owner says who may touch them.

use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tw_audit::At;

use super::aside::{self, Kept, Taken};
use super::{Asker, Thing, Who};

/// Where what a person set aside goes, in their home.
pub(super) const FOLDER: &str = ".local/share/tracewarden/aside";

pub(super) const ASK_AN_ADMIN: &str =
    "an administrator set this aside: run it with sudo to put it back";

/// Folders of a home where commands are looked for.
pub(super) const BIN: &[&str] = &["/.local/bin/", "/bin/", "/.cargo/bin/"];

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const CRONTAB: &str = "/usr/bin/crontab";

/// Longest wait for a unit to stop: a program that does not want to is ended by systemd later.
const PATIENCE: Duration = Duration::from_secs(12);

/// What is around a unit: what plans it, and what opens it.
const SIBLINGS: &[&str] = &["service", "timer", "path", "socket"];

/// Whether a program at `path` was put there by someone, and not by the system.
pub(super) fn is_dropped(path: &str) -> bool {
    let of_system = ["/usr/", "/bin/", "/sbin/", "/lib", "/etc/", "/proc/"];
    path.starts_with('/')
        && (path.starts_with("/usr/local/")
            || !of_system.iter().any(|folder| path.starts_with(folder)))
}

/// Who may set `thing` aside.
pub(super) fn whose(thing: &Thing, asker: &Asker) -> Who {
    let Some(path) = thing.file() else {
        return match thing {
            Thing::Cron(_) => Who::Mine,
            _ => Who::Nobody,
        };
    };
    let is_in = |folder: &str| {
        path.strip_prefix(folder)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    if is_in(&asker.home) {
        return Who::Mine;
    }
    if is_in("/home") || is_in("/root") {
        return Who::Other;
    }
    if let Thing::Program(_) = thing {
        // In a folder that everyone fills, a program is of whoever owns it.
        let owner = fs::symlink_metadata(path).map(|meta| meta.uid());
        if is_shared(path) {
            return match owner {
                Ok(uid) if uid == tw_os::user_id() => Who::Mine,
                _ => Who::Other,
            };
        }
    }
    Who::System
}

fn is_shared(path: &str) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"]
        .iter()
        .any(|folder| path.starts_with(folder))
}

/// When what the file holds, its name or its rights last changed: nobody but root can write it back.
pub(super) fn changed(path: &str) -> Option<i128> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some(i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()))
}

pub(super) fn mode(meta: &fs::Metadata) -> u32 {
    meta.mode() & 0o7777
}

pub(super) fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

pub(super) fn link(to: &str, path: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(to, path)
}

/// Makes the folder that holds all that is set aside. Whoever may read it sees what is there and not the files, which are their owner's alone.
pub(super) fn folder(base: &Path, of_system: bool) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(if of_system { 0o755 } else { 0o700 })
        .create(base)?;
    if of_system {
        check(base)?;
    }
    Ok(())
}

/// Refuses a path of the system that someone else than root could change on the way.
fn check(path: &Path) -> io::Result<()> {
    let real = fs::canonicalize(path)?;
    for part in real.ancestors() {
        let meta = fs::symlink_metadata(part)?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(io::Error::other(format!(
                "someone else than root can write in {}: do it by hand",
                part.display()
            )));
        }
    }
    Ok(())
}

/// The lines of the table of cron of whoever asks. Its file can only be read by root: `crontab` shows it.
pub(super) fn cron() -> Vec<String> {
    let lines = table().unwrap_or_default();
    let lines = lines.lines().map(str::trim);
    lines
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn table() -> io::Result<String> {
    let out = tool(CRONTAB).arg("-l").output()?;
    // It says so when there is none.
    if !out.status.success() {
        return Ok(String::new());
    }
    String::from_utf8(out.stdout).map_err(io::Error::other)
}

fn set_table(text: &str) -> io::Result<()> {
    let mut child = tool(CRONTAB)
        .arg("-")
        .stdin(Stdio::piped())
        // It says where it keeps the table that was there.
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(text.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    said(&out)
}

fn said(out: &std::process::Output) -> io::Result<()> {
    if out.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&out.stderr);
    Err(io::Error::other(why.trim().to_owned()))
}

/// A program of the system, by its full path, that reads nothing from us and speaks English.
fn tool(path: &str) -> Command {
    let mut command = Command::new(path);
    command.env("LC_ALL", "C").stdin(Stdio::null());
    command
}

/// systemd: the one of the system, or of whoever asks.
fn systemctl(of_system: bool) -> Command {
    let mut command = tool(SYSTEMCTL);
    if !of_system {
        command.arg("--user");
    }
    command
}

/// Runs it, for no longer than [`PATIENCE`]. That there is no systemd, or no session, is no trouble: the file is what matters.
fn quietly(mut command: Command) {
    let Ok(mut child) = command.stdout(Stdio::null()).stderr(Stdio::null()).spawn() else {
        return;
    };
    let end = Instant::now() + PATIENCE;
    while matches!(child.try_wait(), Ok(None)) {
        if Instant::now() > end {
            // It goes on without us.
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Takes `thing`, once `write` said how to put it back.
pub(super) fn take(
    thing: &Thing,
    folder: &Path,
    of_system: bool,
    write: &dyn Fn(Kept) -> io::Result<()>,
) -> io::Result<()> {
    if let Thing::Cron(line) = thing {
        let text = table()?;
        let (rest, lines) = aside::without(&text, line);
        if lines.is_empty() {
            return Err(io::Error::other("it is not there any more"));
        }
        write(Kept::Lines(lines))?;
        return set_table(&rest);
    }
    if let Some((file, line)) = aside::line_of(thing) {
        let file = safe(file, of_system)?;
        let text = fs::read_to_string(&file)?;
        let (rest, lines) = aside::without(&text, line);
        if lines.is_empty() {
            return Err(io::Error::other("it is not there any more"));
        }
        write(Kept::Lines(lines))?;
        return replace(&file, &rest);
    }
    let Some(path) = thing.file() else {
        return Err(io::Error::other("it cannot be set aside from here"));
    };
    if of_system {
        safe(path, true)?;
    }
    let names = match thing {
        Thing::Begin(At::Unit(_)) => units(path),
        _ => Vec::new(),
    };
    let mut paths = vec![path.to_owned()];
    if !names.is_empty() {
        paths = around(path, &names);
    }
    let taken: io::Result<Vec<Taken>> = paths
        .iter()
        .zip(1..)
        .map(|(path, number)| aside::describe(path, &format!("{number}.aside")))
        .collect();
    let taken = taken?;
    write(Kept::Files(taken.clone()))?;
    if !names.is_empty() {
        let mut stop = systemctl(of_system);
        stop.arg("stop").args(&names);
        quietly(stop);
    }
    for (done, one) in taken.iter().enumerate() {
        if let Err(error) = aside::move_in(one, folder) {
            // All or nothing.
            for back in &taken[..done] {
                aside::move_back(back, folder)?;
            }
            return Err(error);
        }
    }
    if matches!(thing, Thing::Begin(At::Unit(_))) {
        reload(of_system);
    }
    Ok(())
}

pub(super) fn put_back(
    thing: &Thing,
    kept: &Kept,
    folder: &Path,
    of_system: bool,
) -> io::Result<()> {
    match kept {
        Kept::Lines(lines) => match aside::line_of(thing) {
            Some((file, _)) => {
                let file = safe(file, of_system)?;
                let text = match fs::read_to_string(&file) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
                    text => text?,
                };
                replace(&file, &aside::with(&text, lines))
            }
            None => set_table(&aside::with(&table()?, lines)),
        },
        Kept::Files(taken) => {
            for one in taken {
                if of_system {
                    let parent = Path::new(&one.path).parent().unwrap_or(Path::new("/"));
                    check(parent)?;
                }
                if fs::symlink_metadata(&one.path).is_ok() {
                    return Err(io::Error::other(format!(
                        "something else is at {} now: move it first",
                        one.path
                    )));
                }
            }
            for one in taken {
                aside::move_back(one, folder)?;
            }
            if matches!(thing, Thing::Begin(At::Unit(_))) {
                reload(of_system);
            }
            Ok(())
        }
        _ => Err(io::Error::other("it was set aside on another system")),
    }
}

fn reload(of_system: bool) {
    let mut reload = systemctl(of_system);
    reload.arg("daemon-reload");
    quietly(reload);
}

/// Where `file` really is: the settings of a shell are often a link to a folder of dotfiles.
fn safe(file: &str, of_system: bool) -> io::Result<PathBuf> {
    let real = fs::canonicalize(file)?;
    if of_system {
        check(&real)?;
    }
    Ok(real)
}

/// Writes `text` in place of what `file` holds, at once, with the same rights.
fn replace(file: &Path, text: &str) -> io::Result<()> {
    let meta = fs::metadata(file).ok();
    let mut name = file.as_os_str().to_owned();
    name.push(".tracewarden");
    let next = PathBuf::from(name);
    // Not over a file, or a link, that someone put there.
    let mut out = fs::File::options()
        .write(true)
        .create_new(true)
        .open(&next)?;
    let written = out
        .write_all(text.as_bytes())
        .and_then(|()| {
            meta.map_or(Ok(()), |meta| {
                std::os::unix::fs::chown(&next, Some(meta.uid()), Some(meta.gid()))?;
                set_mode(&next, mode(&meta))
            })
        })
        .and_then(|()| out.sync_all())
        .and_then(|()| fs::rename(&next, file));
    if written.is_err() {
        let _ = fs::remove_file(&next);
    }
    written
}

/// The units to stop with the one at `path`. None for a file that only changes one, which may be of the system.
fn units(path: &str) -> Vec<String> {
    let path = Path::new(path);
    let name = path.file_name().and_then(|name| name.to_str());
    let (Some(name), Some(stem)) = (name, path.file_stem().and_then(|stem| stem.to_str())) else {
        return Vec::new();
    };
    if name.ends_with(".conf") {
        return Vec::new();
    }
    // What plans it first, or it would start it again.
    let siblings = SIBLINGS.iter().rev().map(|kind| format!("{stem}.{kind}"));
    let there = |unit: &String| *unit == name || path.with_file_name(unit).is_file();
    let mut names: Vec<String> = siblings.filter(there).collect();
    if !names.iter().any(|unit| unit == name) {
        names.push(name.to_owned());
    }
    names
}

/// The files of the units `names`, next to the one at `path`, then the links that have them started.
fn around(path: &str, names: &[String]) -> Vec<String> {
    let Some(folder) = Path::new(path).parent() else {
        return vec![path.to_owned()];
    };
    let is_there = |path: &PathBuf| fs::symlink_metadata(path).is_ok();
    let mut paths: Vec<PathBuf> = names
        .iter()
        .map(|name| folder.join(name))
        .filter(is_there)
        .collect();
    // A person can have it in two places: the links are always in the first.
    let mut bases = vec![folder.to_path_buf()];
    if let Some((home, _)) = path.split_once("/.local/share/systemd/user/") {
        bases.push(PathBuf::from(format!("{home}/.config/systemd/user")));
    }
    for base in bases {
        for wants in fs::read_dir(&base).into_iter().flatten().flatten() {
            let wants = wants.path();
            let is_list = wants
                .extension()
                .is_some_and(|kind| kind == "wants" || kind == "requires");
            if is_list {
                paths.extend(names.iter().map(|name| wants.join(name)).filter(is_there));
            }
        }
    }
    let paths = paths.into_iter();
    paths
        .filter_map(|path| path.into_os_string().into_string().ok())
        .collect()
}

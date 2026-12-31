//! What Windows has: values of the registry, planned tasks and services.

use std::fs;
use std::io;
use std::path::Path;

use tw_audit::At;
use tw_os::registry::{Hive, Raw};
use tw_os::tools::{command, run};

use super::aside::{self, Kept, Taken};
use super::{Asker, Thing, Who};

/// Where what a person set aside goes, in their home.
pub(super) const FOLDER: &str = r"AppData\Local\Tracewarden\Aside";

pub(super) const ASK_AN_ADMIN: &str =
    "an administrator set this aside: run it as an administrator to put it back";

/// Folders of a home where commands are looked for.
pub(super) const BIN: &[&str] = &[r"\appdata\local\microsoft\windowsapps\"];

const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

/// Whether a program at `path` was put there by someone, and not by Windows or an installer that an administrator ran.
pub(super) fn is_dropped(path: &str) -> bool {
    let path = path.to_lowercase();
    let of_system = [
        r"c:\windows\",
        r"c:\program files\",
        r"c:\program files (x86)\",
    ];
    // What anyone can write in Windows itself.
    let is_open = [
        r"c:\windows\temp\",
        r"c:\windows\tasks\",
        r"c:\windows\tracing\",
    ];
    path.get(1..3) == Some(r":\")
        && (is_open.iter().any(|folder| path.starts_with(folder))
            || !of_system.iter().any(|folder| path.starts_with(folder)))
}

/// Who may set `thing` aside.
pub(super) fn whose(thing: &Thing, asker: &Asker) -> Who {
    match thing {
        Thing::Begin(At::Value { key, name }) => match key.split_once('\\') {
            Some(("HKU", rest)) if is_mine(rest, name) => Who::Mine,
            Some(("HKU", _)) => Who::Other,
            _ => Who::System,
        },
        Thing::Begin(At::Task(_) | At::Service(_)) => Who::System,
        Thing::Begin(At::File(path)) | Thing::Program(path) => {
            let (path, home) = (path.to_lowercase(), asker.home.to_lowercase());
            if path.starts_with(&format!(r"{home}\")) {
                Who::Mine
            } else if path.starts_with(r"c:\users\") && !path.starts_with(r"c:\users\public\") {
                Who::Other
            } else {
                Who::System
            }
        }
        _ => Who::Nobody,
    }
}

/// Whether the value `name` of `rest`, a key under the number of someone, is one of whoever runs this.
fn is_mine(rest: &str, name: &str) -> bool {
    let Some((_, key)) = rest.split_once('\\') else {
        return false;
    };
    let mine = Hive::Mine.raw(key, name).ok().flatten();
    mine.is_some() && mine == Hive::Users.raw(rest, name).ok().flatten()
}

/// The later of when a file came and when it last changed: a copy keeps the second.
pub(super) fn changed(path: &str) -> Option<i128> {
    let meta = fs::symlink_metadata(path).ok()?;
    let at = |time: io::Result<std::time::SystemTime>| {
        let since = time.ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
        i128::try_from(since.as_nanos()).ok()
    };
    at(meta.created()).max(at(meta.modified()))
}

pub(super) fn mode(_: &fs::Metadata) -> u32 {
    0
}

/// The access list of a file stays its own when it moves.
#[expect(clippy::unnecessary_wraps, reason = "Linux can fail")]
pub(super) fn set_mode(_: &Path, _: u32) -> io::Result<()> {
    Ok(())
}

pub(super) fn link(_: &str, _: &Path) -> io::Result<()> {
    Err(io::Error::other("a link is not put back on Windows"))
}

/// Makes the folder that holds all that is set aside. Only administrators write in the one that this is in.
pub(super) fn folder(base: &Path, _: bool) -> io::Result<()> {
    fs::create_dir_all(base)
}

pub(super) fn cron() -> Vec<String> {
    Vec::new()
}

/// `HKU\S-1-5-21-…\Software` as the part of the registry, and the key in it.
fn hive(key: &str) -> (Hive, &str) {
    match key.split_once('\\') {
        Some(("HKU", rest)) => (Hive::Users, rest),
        Some((_, rest)) => (Hive::Machine, rest),
        None => (Hive::Machine, key),
    }
}

fn gone() -> io::Error {
    io::Error::other("it is not there any more")
}

/// Takes `thing`, once `write` said how to put it back.
pub(super) fn take(
    thing: &Thing,
    folder: &Path,
    _: bool,
    write: &dyn Fn(Kept) -> io::Result<()>,
) -> io::Result<()> {
    match thing {
        Thing::Begin(At::Value { key, name }) => {
            let (hive, key) = hive(key);
            let raw = hive.raw(key, name)?.ok_or_else(gone)?;
            write(Kept::Value {
                kind: raw.kind,
                bytes: raw.bytes,
            })?;
            hive.remove(key, name)
        }
        Thing::Begin(At::Task(name)) => {
            write(Kept::Off)?;
            // Whatever it started goes on: it is stopped from its alert.
            task(name, "/disable")
        }
        Thing::Begin(At::Service(name)) => {
            let key = format!(r"{SERVICES}\{name}");
            let start = Hive::Machine.number(&key, "Start")?.ok_or_else(gone)?;
            let is_delayed = Hive::Machine.number(&key, "DelayedAutostart")? == Some(1);
            write(Kept::Service { start, is_delayed })?;
            service(name, "disabled")?;
            // It may be over already, or refuse: it does not come back after a restart.
            let _ = run(command("sc").args(["stop", name]));
            Ok(())
        }
        Thing::Begin(At::File(path)) | Thing::Program(path) => {
            let taken: Taken = aside::describe(path, "1.aside")?;
            write(Kept::Files(vec![taken.clone()]))?;
            aside::move_in(&taken, folder)
        }
        _ => Err(io::Error::other("it cannot be set aside from here")),
    }
}

pub(super) fn put_back(thing: &Thing, kept: &Kept, folder: &Path, _: bool) -> io::Result<()> {
    match (thing, kept) {
        (Thing::Begin(At::Value { key, name }), Kept::Value { kind, bytes }) => {
            let (hive, key) = hive(key);
            if hive.raw(key, name)?.is_some() {
                return Err(io::Error::other(
                    "a value of the same name is there now: remove it first",
                ));
            }
            hive.put(
                key,
                name,
                &Raw {
                    kind: *kind,
                    bytes: bytes.clone(),
                },
            )
        }
        (Thing::Begin(At::Task(name)), Kept::Off) => task(name, "/enable"),
        (Thing::Begin(At::Service(name)), Kept::Service { start, is_delayed }) => {
            let start = match (start, is_delayed) {
                (0, _) => "boot",
                (1, _) => "system",
                (2, true) => "delayed-auto",
                (2, false) => "auto",
                (3, _) => "demand",
                _ => "disabled",
            };
            service(name, start)
        }
        (_, Kept::Files(taken)) => taken
            .iter()
            .try_for_each(|one| aside::move_back(one, folder)),
        _ => Err(io::Error::other("it was set aside on another system")),
    }
}

fn task(name: &str, change: &str) -> io::Result<()> {
    run(command("schtasks").args(["/change", "/tn", name, change])).map(drop)
}

/// `sc` wants the value apart from its name.
fn service(name: &str, start: &str) -> io::Result<()> {
    run(command("sc").args(["config", name, "start=", start])).map(drop)
}

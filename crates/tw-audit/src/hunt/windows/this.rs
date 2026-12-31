//! The machine we are on.

use std::fs::{self, File};
use std::io::{self, BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use tw_os::registry::Hive;
use tw_os::tools::{self, run};

use super::super::{Hunted, Notes, detour};
use super::{Answer, Beginnings, Item, Look, Values, begins_with, hunt_with, is_here};
use crate::Machine;

/// What each part of the hunt that needs PowerShell asks.
const ASK: &str = include_str!("ask.ps1");
const SIGNED: &str = include_str!("signed.ps1");

/// Longest part of a file that is read.
const MAX_BYTES: u64 = super::super::extensions::MOST;

/// Most links followed from one to the next.
const MAX_LINKS: usize = 8;

/// What is said once of all that only an administrator can read.
const NOT_ADMIN: &str = "what only an administrator can read: run it as an administrator";

/// Looks for signs that someone is inside this machine, on its disk and in what runs.
///
/// It checks who signed each program that starts by itself, which takes some seconds. `done` counts the signatures checked so far.
#[must_use]
pub fn hunt(machine: &Machine, done: &AtomicU64) -> Hunted {
    hunt_with(machine, done)
}

/// What starts by itself on this machine (ADR 0063). It runs nothing, not even PowerShell.
#[must_use]
pub fn begins(machine: &Machine) -> Beginnings {
    begins_with(machine)
}

/// Makes an error a sentence. That something is not there is an answer.
fn because<T>(what: &str, error: &io::Error) -> Answer<Option<T>> {
    match error.kind() {
        ErrorKind::NotFound | ErrorKind::NotADirectory => Ok(None),
        ErrorKind::PermissionDenied if !tw_os::is_admin() => Err(NOT_ADMIN.to_owned()),
        _ => Err(format!("{what}: {error}")),
    }
}

/// `HKLM\SOFTWARE` as the part of the registry, and the key in it.
fn hive(key: &str) -> (Hive, &str) {
    match key.split_once('\\') {
        Some(("HKU", rest)) => (Hive::Users, rest),
        Some((_, rest)) => (Hive::Machine, rest),
        None => (Hive::Machine, key),
    }
}

/// Whether a link on the way to `path` leads to another machine. Following it would connect to it (see [`is_here`]).
fn leads_away(path: &Path, depth: usize) -> bool {
    let mut parts: Vec<&Path> = path.ancestors().collect();
    parts.reverse();
    for part in parts {
        // Nothing there, or no right to know: it will be said when it is opened.
        let Ok(found) = fs::symlink_metadata(part) else {
            return false;
        };
        if !found.is_symlink() {
            continue;
        }
        let Ok(to) = fs::read_link(part) else {
            return true;
        };
        let to = part.parent().map_or(to.clone(), |folder| folder.join(&to));
        let to = to.to_string_lossy();
        let to = to.strip_prefix(r"\\?\").unwrap_or(&to);
        if depth == 0 || !is_here(to) || leads_away(Path::new(to), depth - 1) {
            return true;
        }
    }
    false
}

/// Refuses what [`leads_away`].
fn stays(path: &str) -> io::Result<()> {
    if leads_away(Path::new(path), MAX_LINKS) {
        return Err(io::Error::other("it leads to another machine"));
    }
    Ok(())
}

impl Look for Machine {
    fn detours(&self, notes: &mut Notes) {
        detour::look(Path::new(r"C:\"), notes);
    }

    fn values(&self, key: &str) -> Answer<Option<Values>> {
        let (hive, rest) = hive(key);
        hive.values(rest).or_else(|error| because(key, &error))
    }

    fn keys(&self, key: &str) -> Answer<Option<Vec<String>>> {
        let (hive, rest) = hive(key);
        hive.keys(rest).or_else(|error| because(key, &error))
    }

    fn file(&self, path: &str) -> Answer<Option<Vec<u8>>> {
        let read = || {
            stays(path)?;
            // A device could never end.
            if !fs::metadata(path)?.is_file() {
                return Ok(None);
            }
            let mut bytes = Vec::new();
            File::open(path)?.take(MAX_BYTES).read_to_end(&mut bytes)?;
            Ok(Some(bytes))
        };
        read().or_else(|error| because(path, &error))
    }

    fn list(&self, folder: &str) -> Answer<Option<Vec<Item>>> {
        let read = || {
            stays(folder)?;
            let mut items = Vec::new();
            for entry in fs::read_dir(folder)? {
                let entry = entry?;
                items.push(Item {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    // Not a link to one, which could go round.
                    is_folder: entry.file_type()?.is_dir(),
                });
            }
            Ok(Some(items))
        };
        read().or_else(|error| because(folder, &error))
    }

    fn said(&self) -> Answer<String> {
        run(&mut tools::powershell(ASK)).map_err(|error| error.to_string())
    }

    fn netstat(&self) -> Answer<String> {
        run(tools::command("netstat").arg("-ano")).map_err(|error| error.to_string())
    }

    fn signed(&self, files: &[String], done: &AtomicU64) -> Answer<String> {
        if files.is_empty() {
            return Ok(String::new());
        }
        ask(files, done).map_err(|error| error.to_string())
    }
}

/// Gives `files` to `signed.ps1`, and what it says of each.
fn ask(files: &[String], done: &AtomicU64) -> io::Result<String> {
    let mut child = tools::powershell(SIGNED)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(io::Error::other("PowerShell has no input or no output"));
    };
    let said = thread::scope(|scope| {
        // In another thread: it answers before it has read all of them.
        scope.spawn(move || {
            for file in files {
                // With the end of a line in it, it would be two files.
                let is_asked = !file.contains(['\r', '\n']) && stays(file).is_ok();
                if is_asked && writeln!(input, "{file}").is_err() {
                    break;
                }
            }
        });
        let mut said = String::new();
        for line in BufReader::new(output).lines() {
            said.push_str(&line?);
            said.push('\n');
            done.fetch_add(1, Ordering::Relaxed);
        }
        Ok::<_, io::Error>(said)
    })?;
    let status = child.wait()?;
    if status.success() {
        Ok(said)
    } else {
        Err(io::Error::other(format!("PowerShell failed ({status})")))
    }
}

#[cfg(test)]
mod tests {
    use std::os::windows::fs::{symlink_dir, symlink_file};

    use super::*;

    #[test]
    fn this_machine_can_be_hunted_on() {
        let done = AtomicU64::new(0);
        let found = hunt(&Machine::this(), &done);
        println!("{found:#?}");
        assert!(found.begins > 100 && found.processes > 10, "{found:?}");
        assert!(found.signatures > 50, "{found:?}");
        assert_eq!(done.load(Ordering::Relaxed), found.signatures);
        // What Windows itself starts is not a sign. The machines that run our tests have Docker among it.
        for sign in found
            .signs
            .iter()
            .filter(|sign| sign.feature == "TW-WIN-003")
        {
            let is_docker = |found: &String| found.contains("dockerd.exe");
            assert!(sign.found.iter().all(is_docker), "{sign:#?}");
        }
    }

    #[test]
    fn a_link_to_another_machine_is_not_followed() {
        let folder = tempfile::tempdir().unwrap();
        let at = |name: &str| folder.path().join(name);
        fs::create_dir(at("real")).unwrap();
        fs::write(at("real").join("a.ps1"), "x").unwrap();
        // This right is only an administrator's.
        if symlink_dir(at("real"), at("near")).is_err() {
            return;
        }
        symlink_dir(r"\\203.0.113.7\a", at("far")).unwrap();
        symlink_dir(at("far"), at("further")).unwrap();
        symlink_dir(at("round"), at("round")).unwrap();
        let look = Machine::this();
        let read = |name: &str| look.file(at(name).join("a.ps1").to_str().unwrap());
        assert_eq!(read("near").unwrap().unwrap(), b"x");
        // As those who keep their settings in a folder of their own do.
        symlink_file(at("real").join("a.ps1"), at("a.ps1")).unwrap();
        let own = look.file(at("a.ps1").to_str().unwrap());
        assert_eq!(own.unwrap().unwrap(), b"x");
        for name in ["far", "further", "round"] {
            assert!(
                read(name).unwrap_err().contains("another machine"),
                "{name}"
            );
            assert!(look.list(at(name).to_str().unwrap()).is_err(), "{name}");
        }
    }

    #[test]
    fn who_signed_a_file_is_said_whatever_its_name() {
        let folder = tempfile::tempdir().unwrap();
        let odd = folder.path().join("é [1] 'a'.exe");
        fs::write(&odd, "MZ").unwrap();
        let odd = odd.to_str().unwrap().to_owned();
        let files = [
            r"C:\Windows\System32\cmd.exe".to_owned(),
            odd.clone(),
            r"C:\nothing.exe".to_owned(),
        ];
        let said = Machine::this().signed(&files, &AtomicU64::new(0)).unwrap();
        let lines: Vec<&str> = said.lines().collect();
        assert!(
            lines[0].contains("Valid") && lines[0].contains("O=Microsoft Corporation"),
            "{said}"
        );
        assert!(
            lines[1].starts_with(&odd) && !lines[1].contains("Valid"),
            "{said}"
        );
        assert_eq!(lines[2], "C:\\nothing.exe\u{1f}Gone\u{1f}");
    }
}

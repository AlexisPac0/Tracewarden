//! The list of each day, for whoever asked for it (ADR 0070). **Off unless someone turns it on**: it is the one thing that Tracewarden downloads by itself.
//!
//! The program that shows the notifications does it, in the session of the user: no service of Tracewarden ever opens a connection. Once the list is there, what is
//! installed is compared with it, as a package is often found to be malicious hours after someone installed it.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use super::{Bad, FILE, FOLDER, home};

/// The file that says so. It is not there if nobody asked.
const CHOICE: &str = "packages-daily.json";

/// How old the list can be.
const DAY: Duration = Duration::from_secs(24 * 3600);

/// How long after the session starts one looks first, and how often then.
const FIRST: Duration = Duration::from_secs(5 * 60);
const EVERY: Duration = Duration::from_secs(3600);

/// Most packages that are kept as told.
const MOST_TOLD: usize = 1000;

/// What is written in the file.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Choice {
    /// The packages that were told, each once.
    told: BTreeSet<String>,
}

fn folder() -> Result<PathBuf, String> {
    Ok(home()?.join(FOLDER))
}

/// Whether the list is downloaded each day.
#[must_use]
pub fn is_on() -> bool {
    folder().is_ok_and(|folder| folder.join(CHOICE).is_file())
}

/// Has the list downloaded each day, or not any more.
///
/// # Errors
///
/// Fails if this cannot be written.
pub fn choose(on: bool) -> Result<(), String> {
    let folder = folder()?;
    choose_in(&folder, on).map_err(|error| format!("{}: {error}", folder.display()))
}

fn choose_in(folder: &Path, on: bool) -> io::Result<()> {
    let path = folder.join(CHOICE);
    if on {
        fs::create_dir_all(folder)?;
        // What was told stays told.
        return match fs::File::create_new(path) {
            Ok(mut file) => file.write_all(&serde_json::to_vec(&Choice::default())?),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error),
        };
    }
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Whether the list is not there, or a day old: when it was downloaded counts, and not when it was made, so that one that is not made any more is not asked for each hour.
#[must_use]
pub fn is_due() -> bool {
    folder().is_ok_and(|folder| is_due_in(&folder, SystemTime::now()))
}

fn is_due_in(folder: &Path, now: SystemTime) -> bool {
    let written = fs::metadata(folder.join(FILE)).and_then(|meta| meta.modified());
    written.map_or(true, |at| {
        // One of the future too, if the clock was wrong by more than that.
        let age = now
            .duration_since(at)
            .unwrap_or_else(|early| early.duration());
        age >= DAY
    })
}

/// The bad packages that were not told yet. They are, once this was called.
fn not_told(folder: &Path, bad: Vec<Bad>) -> Vec<Bad> {
    let path = folder.join(CHOICE);
    let choice = fs::read(&path).ok();
    let choice = choice.and_then(|text| serde_json::from_slice::<Choice>(&text).ok());
    let mut told = choice.unwrap_or_default().told;
    let before = told.len();
    let new: Vec<Bad> = bad
        .into_iter()
        .filter(|bad| {
            let package = &bad.package;
            let it = format!("{} {} {}", package.name, package.version, package.folder);
            told.len() < MOST_TOLD && told.insert(it)
        })
        .collect();
    if told.len() > before {
        // Not if it was removed meanwhile: that would turn it on again.
        let file = fs::OpenOptions::new().write(true).truncate(true).open(path);
        let kept = file.and_then(|mut file| file.write_all(&serde_json::to_vec(&Choice { told })?));
        if let Err(error) = kept {
            eprintln!("tracewarden: {}: {error}", folder.display());
        }
    }
    new
}

/// One look: what to tell. `update` downloads the list, and `check` compares.
fn look(
    folder: &Path,
    now: SystemTime,
    update: impl FnOnce() -> Result<(), String>,
    check: impl FnOnce() -> Result<Vec<Bad>, String>,
) -> Result<Vec<Bad>, String> {
    if !folder.join(CHOICE).is_file() || !is_due_in(folder, now) {
        return Ok(Vec::new());
    }
    update()?;
    Ok(not_told(folder, check()?))
}

/// What looks each hour, for as long as the session lasts.
#[derive(Debug)]
pub struct Daily(Receiver<Vec<Bad>>);

impl Daily {
    /// Starts to look.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start() -> io::Result<Self> {
        let (tell, told) = channel();
        let run = move || {
            thread::sleep(FIRST);
            let mut last = String::new();
            loop {
                let update = || super::update().map(drop);
                let check = || {
                    let checked = super::check(None, None);
                    checked
                        .map(|checked| checked.bad)
                        .map_err(|why| super::render_trouble(&why))
                };
                let found =
                    folder().and_then(|folder| look(&folder, SystemTime::now(), update, check));
                match found {
                    Ok(bad) if bad.is_empty() => last.clear(),
                    Ok(bad) => {
                        last.clear();
                        // The session ends.
                        if tell.send(bad).is_err() {
                            return;
                        }
                    }
                    // Most often, there is no network: the next hour will do.
                    Err(why) if why != last => {
                        eprintln!("tracewarden: {why}");
                        last = why;
                    }
                    Err(_) => {}
                }
                thread::sleep(EVERY);
            }
        };
        let name = "tracewarden-packages".to_owned();
        thread::Builder::new().name(name).spawn(run)?;
        Ok(Self(told))
    }

    /// What was found since the last call.
    pub fn heard(&self) -> impl Iterator<Item = Vec<Bad>> {
        self.0.try_iter()
    }
}

#[cfg(test)]
mod tests {
    use tw_audit::installed::Installed;
    use tw_os::packages::Registry;

    use super::*;

    fn bad(name: &str) -> Bad {
        Bad {
            package: Installed {
                registry: Registry::Npm,
                name: name.to_owned(),
                version: "1.0.0".to_owned(),
                folder: "/home/al/app".to_owned(),
            },
            only_this_version: false,
        }
    }

    fn names(found: Result<Vec<Bad>, String>) -> Vec<String> {
        let found = found.unwrap();
        found.into_iter().map(|bad| bad.package.name).collect()
    }

    #[test]
    fn nothing_is_downloaded_unless_someone_asked() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("tracewarden");
        let now = SystemTime::now();
        let never = || panic!("nobody asked");
        let and_never = || panic!("nobody asked");
        assert_eq!(look(&folder, now, never, and_never), Ok(Vec::new()));
        choose_in(&folder, true).unwrap();
        choose_in(&folder, true).unwrap();
        let list = || fs::write(folder.join(FILE), "x").map_err(|error| error.to_string());
        assert_eq!(
            names(look(&folder, now, list, || Ok(vec![bad("a")]))),
            ["a"]
        );
        // It is the one of today.
        assert_eq!(look(&folder, now, never, and_never), Ok(Vec::new()));
        choose_in(&folder, false).unwrap();
        choose_in(&folder, false).unwrap();
        let later = now + 2 * DAY;
        assert_eq!(look(&folder, later, never, and_never), Ok(Vec::new()));
    }

    #[test]
    fn each_is_told_once() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path();
        choose_in(folder, true).unwrap();
        let later = SystemTime::now() + 2 * DAY;
        let find = |names: &[&str]| {
            let found = names.iter().map(|name| bad(name)).collect();
            look(folder, later, || Ok(()), || Ok(found))
        };
        assert_eq!(names(find(&["a", "b"])), ["a", "b"]);
        assert_eq!(names(find(&["a", "b", "c"])), ["c"]);
        assert_eq!(names(find(&["a"])), [""; 0]);
        let failed = look(
            folder,
            later,
            || Err("no network".to_owned()),
            || Ok(Vec::new()),
        );
        assert_eq!(failed, Err("no network".to_owned()));
        // Broken by someone: all is told again, and it stays on.
        fs::write(folder.join(CHOICE), "{").unwrap();
        assert_eq!(names(find(&["a"])), ["a"]);
        assert_eq!(names(find(&["a"])), [""; 0]);
    }

    #[test]
    fn what_was_turned_off_meanwhile_stays_off() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path();
        choose_in(folder, true).unwrap();
        let later = SystemTime::now() + 2 * DAY;
        let turn_off = || {
            choose_in(folder, false).unwrap();
            Ok(vec![bad("a")])
        };
        assert_eq!(names(look(folder, later, || Ok(()), turn_off)), ["a"]);
        assert!(!folder.join(CHOICE).exists());
    }
}

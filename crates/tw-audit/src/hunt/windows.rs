//! What an intruder leaves on Windows (ADR 0042).
//!
//! The registry, the planned tasks and the files are read here. PowerShell is asked for what Windows only tells its own programs: what runs, what
//! waits in WMI, and who signed a file.
//!
//! There are no packages to compare with. **Who signed a program takes their place**: what Microsoft made is left out, and the rest is shown.
//!
//! Everything goes through [`Look`], so that the signs are tested on any system.

mod doors;
mod judge;
mod link;
mod registry;
mod running;
mod startup;
#[cfg(windows)]
mod this;

use std::sync::atomic::AtomicU64;

use tw_os::extensions::OF_WINDOWS;

use super::{
    At, Begin, Beginnings, Hunted, Key, Kind, Maker, Notes, Start, extensions, key_shown, shortened,
};
#[cfg(windows)]
pub use this::{begins, hunt};

/// The settings of Windows itself.
const WINDOWS_NT: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// The values of a key of the registry, by name, each as a list of texts.
type Values = Vec<(String, Vec<String>)>;

/// An answer, or why there is none, as a sentence.
type Answer<T> = Result<T, String>;

/// Something in a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    name: String,
    is_folder: bool,
}

/// What the hunt looks at. `None` is an answer: there is no such thing. A key of the registry starts with `HKLM\` or `HKU\`.
trait Look {
    /// The values of a key of the registry.
    fn values(&self, key: &str) -> Answer<Option<Values>>;
    /// The names of the keys in a key.
    fn keys(&self, key: &str) -> Answer<Option<Vec<String>>>;
    /// What a file holds, or its start if it is long.
    fn file(&self, path: &str) -> Answer<Option<Vec<u8>>>;
    /// What is in a folder.
    fn list(&self, folder: &str) -> Answer<Option<Vec<Item>>>;
    /// What runs, what waits in WMI and the accounts, as `ask.ps1` says it.
    fn said(&self) -> Answer<String>;
    /// What `netstat -ano` says.
    fn netstat(&self) -> Answer<String>;
    /// Who signed each of `files`, as `signed.ps1` says it. `done` counts them.
    fn signed(&self, files: &[String], done: &AtomicU64) -> Answer<String>;
    /// Notes what stands between this machine and the web: only a real one says it.
    fn detours(&self, _notes: &mut Notes) {}
}

/// Someone who has a session on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Person {
    /// Where their settings are: `HKU\S-1-5-21-…-1001`.
    key: String,
    /// Their folder: `C:\Users\al`.
    home: String,
    /// Whether their session is open. If not, their settings are in a file that Windows does not read.
    is_here: bool,
}

impl Person {
    fn name(&self) -> &str {
        self.home.rsplit('\\').next().unwrap_or(&self.home)
    }
}

/// Whether `path` is on a disk of this machine: `C:\…`. Another machine, `\\server\…`, is never asked for a file: Windows would connect to
/// it, and prove who we are to whoever wrote the path.
fn is_here(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic())
}

/// What is looked at. What cannot be read is noted, and taken for nothing.
struct Place<'a> {
    look: &'a dyn Look,
    people: Vec<Person>,
}

impl Place<'_> {
    fn values(&self, key: &str, notes: &mut Notes) -> Values {
        noted(self.look.values(key), notes)
    }

    fn keys(&self, key: &str, notes: &mut Notes) -> Vec<String> {
        noted(self.look.keys(key), notes)
    }

    fn list(&self, folder: &str, notes: &mut Notes) -> Vec<Item> {
        if !is_here(folder) {
            notes.unknown(format!("{folder}: it is on another machine"));
            return Vec::new();
        }
        noted(self.look.list(folder), notes)
    }

    /// What a file holds.
    fn bytes(&self, path: &str, notes: &mut Notes) -> Option<Vec<u8>> {
        if !is_here(path) {
            return None;
        }
        noted(self.look.file(path).map(Some), notes)
    }

    /// The text of a file, as Windows writes them: often in UTF-16.
    fn text(&self, path: &str, notes: &mut Notes) -> Option<String> {
        let bytes = self.bytes(path, notes)?;
        Some(match bytes.as_slice() {
            [0xff, 0xfe, rest @ ..] => {
                let units = rest
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
                char::decode_utf16(units)
                    .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect()
            }
            [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
            bytes => String::from_utf8_lossy(bytes).into_owned(),
        })
    }

    /// The person that a task names: by their number, or as `MACHINE\al`.
    fn person(&self, user: &str) -> Option<&Person> {
        let name = user.rsplit('\\').next().unwrap_or(user);
        self.people.iter().find(|person| {
            person.key.trim_start_matches(r"HKU\") == user
                || person.name().eq_ignore_ascii_case(name)
        })
    }
}

fn noted<T: Default>(answer: Answer<Option<T>>, notes: &mut Notes) -> T {
    match answer {
        Ok(found) => found.unwrap_or_default(),
        Err(why) => {
            notes.unknown(why);
            T::default()
        }
    }
}

/// The first text of the value `name`, whatever its capitals.
fn text<'v>(values: &'v Values, name: &str) -> Option<&'v str> {
    texts(values, name).first().map(String::as_str)
}

/// Every text of the value `name`, whatever its capitals.
fn texts<'v>(values: &'v Values, name: &str) -> &'v [String] {
    let found = values
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name));
    found.map_or(&[], |(_, texts)| texts)
}

/// Whether `text` starts with `start`, whatever their capitals.
fn starts_with(text: &str, start: &str) -> bool {
    text.get(..start.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(start))
}

/// The people of this machine, as Windows knows them.
fn people(look: &dyn Look, notes: &mut Notes) -> Vec<Person> {
    let list = format!(r"{WINDOWS_NT}\ProfileList");
    let here = noted(look.keys(r"HKU\"), notes);
    let mut people = Vec::new();
    for sid in noted(look.keys(&list), notes) {
        // Accounts of the machine or of a domain, then of Microsoft Entra. Not those of services.
        if !sid.starts_with("S-1-5-21-") && !sid.starts_with("S-1-12-1-") {
            continue;
        }
        let values = noted(look.values(&format!(r"{list}\{sid}")), notes);
        let Some(home) = text(&values, "ProfileImagePath") else {
            continue;
        };
        people.push(Person {
            home: judge::expanded(home, None),
            is_here: here.contains(&sid),
            key: format!(r"HKU\{sid}"),
        });
    }
    people
}

/// Looks for signs that someone is inside. `done` counts the signatures checked so far.
fn hunt_with(look: &dyn Look, done: &AtomicU64) -> Hunted {
    let mut notes = Notes::default();
    let place = Place {
        look,
        people: people(look, &mut notes),
    };
    for person in place.people.iter().filter(|person| !person.is_here) {
        notes.unknown(format!(
            "the settings of {}, whose session is closed: open it, then look again",
            person.name()
        ));
    }
    let said = match look.said() {
        Ok(said) => running::Said::read(&said),
        Err(why) => {
            notes.unknown(format!("what runs, and what waits in WMI: {why}"));
            running::Said::default()
        }
    };
    let mut begins = Vec::new();
    registry::look(&place, &mut begins, &mut notes);
    startup::look(&place, &mut begins, &mut notes);
    doors::look(&place, &said, &mut notes);
    browsers(&place, &mut notes);
    running::look(&place, &said, &mut notes);
    judge::all(&place, begins, done, &mut notes);
    look.detours(&mut notes);
    notes.finish()
}

/// What starts by itself, whoever made it. What is a part of Windows, or takes its place, is left out: it cannot be set aside without harm.
fn begins_with(look: &dyn Look) -> Beginnings {
    let mut notes = Notes::default();
    let place = Place {
        look,
        people: people(look, &mut notes),
    };
    let mut begins = Vec::new();
    registry::look(&place, &mut begins, &mut notes);
    startup::look(&place, &mut begins, &mut notes);
    let begins = begins.into_iter().map(|begins| Begin {
        // What a class or a part of the login is can only be told.
        at: match begins.role {
            judge::Role::Plain => begins.at,
            _ => At::Other(begins.place),
        },
        runs: judge::expanded(&begins.command, begins.home.as_deref()),
    });
    Beginnings {
        found: begins.collect(),
        unknown: notes.done.unknown,
    }
}

/// The extensions of the browsers of each person.
fn browsers(place: &Place<'_>, notes: &mut Notes) {
    for person in &place.people {
        for browser in OF_WINDOWS {
            let profiles = format!(r"{}\{}", person.home, browser.profiles);
            for profile in place.list(&profiles, notes) {
                for file in browser.family.files().iter().filter(|_| profile.is_folder) {
                    let path = format!(r"{profiles}\{}\{file}", profile.name);
                    // Empty too when there is none.
                    let text = place.bytes(&path, notes).unwrap_or_default();
                    if !text.is_empty() {
                        extensions::look(&path, &text, notes);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

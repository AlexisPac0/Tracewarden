//! What was set aside: a folder for each thing, with `entry.json`, that says how to put it back, and the files that were taken.
//!
//! The entry is written before anything is taken, so that whatever happens in between, what was there is known. A file keeps its content as it is: it is only
//! renamed, and can no longer be run by mistake.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tw_audit::At;
use tw_schema::Timestamp;

use super::related::Item;
use super::{Asker, Thing, Who, here};
use crate::status::escape;

const ENTRY: &str = "entry.json";

/// Largest entry read, and most of them.
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_ENTRIES: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Format {
    #[serde(rename = "tw.aside/1")]
    V1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    format: Format,
    at: Timestamp,
    /// The alert that it was found from.
    alert: u64,
    thing: Thing,
    runs: String,
    kept: Kept,
}

/// What it takes to put it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kept {
    /// These files were taken.
    Files(Vec<Taken>),
    /// This line was taken out.
    Lines(Vec<Line>),
    /// A value of the registry: its type, and what it held.
    Value { kind: u32, bytes: Vec<u8> },
    /// It was only turned off.
    Off,
    /// The same, and it started so.
    Service { start: u64, is_delayed: bool },
}

/// A file that was taken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Taken {
    /// Where it was.
    pub(super) path: String,
    /// Its name in the folder; `None` for a link.
    pub(super) name: Option<String>,
    /// Where it led, for a link.
    pub(super) link: Option<String>,
    /// Its rights. Not on Windows.
    pub(super) mode: u32,
}

/// A line that was taken out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Line {
    /// How many were before it.
    at: usize,
    /// The one just before.
    after: Option<String>,
    /// As it was.
    text: String,
}

/// Something that was set aside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Aside {
    /// What to give to put it back.
    pub id: String,
    /// When.
    pub at: Timestamp,
    /// The alert that it was found from.
    pub alert: u64,
    /// What it is: see [`Thing::kind`].
    pub kind: &'static str,
    /// Where it was, escaped.
    pub place: String,
    /// What it runs, escaped.
    pub runs: String,
    /// Whether an administrator did it: it takes one to put it back.
    pub of_system: bool,
}

/// Sets `item` aside.
pub(super) fn take(item: &Item, alert: u64, asker: &Asker) -> Result<(), String> {
    if !asker.may(item.who) {
        return Err(match item.who {
            Who::System if cfg!(windows) => "it takes the rights of an administrator",
            Who::System => "it is of the system: run this with sudo",
            Who::Other if cfg!(windows) => "it belongs to someone else: they have to do it",
            Who::Other => "it is in a home: its owner sets it aside, without sudo",
            _ => "it cannot be set aside from here",
        }
        .to_owned());
    }
    let of_system = item.who == Who::System;
    let base = if of_system {
        &asker.of_system
    } else {
        &asker.folder
    };
    let folder = here::folder(base, of_system)
        .and_then(|()| new_folder(base, &item.id))
        .map_err(|error| format!("{}: {error}", base.display()))?;
    let write = |kept: Kept| -> io::Result<()> {
        let entry = Entry {
            format: Format::V1,
            at: Timestamp::now(),
            alert,
            thing: item.thing.clone(),
            runs: item.runs.clone(),
            kept,
        };
        let mut file = fs::File::create(folder.join(ENTRY))?;
        file.write_all(&serde_json::to_vec_pretty(&entry)?)?;
        file.sync_all()
    };
    let done = here::take(&item.thing, &folder, of_system, &write);
    if done.is_err() {
        // Only if nothing was taken: a folder that holds a file stays.
        let _ = fs::remove_file(folder.join(ENTRY)).and_then(|()| fs::remove_dir(&folder));
    }
    done.map_err(|error| error.to_string())
}

/// A folder that was not there, called `id`.
fn new_folder(base: &Path, id: &str) -> io::Result<PathBuf> {
    for number in 1..100 {
        let name = match number {
            1 => id.to_owned(),
            number => format!("{id}-{number}"),
        };
        let folder = base.join(name);
        match fs::create_dir(&folder) {
            Ok(()) => return Ok(folder),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("this was set aside too many times"))
}

/// All that was set aside, by whoever asks and by administrators, the latest first.
///
/// # Errors
///
/// Fails if nothing says where the home of whoever asks is.
pub fn list() -> Result<Vec<Aside>, String> {
    Ok(list_of(&Asker::this()?))
}

pub(super) fn list_of(asker: &Asker) -> Vec<Aside> {
    let mut all: Vec<Aside> = [(&asker.folder, false), (&asker.of_system, true)]
        .into_iter()
        .flat_map(|(base, of_system)| {
            let names = fs::read_dir(base).into_iter().flatten().flatten();
            let names = names.filter_map(|entry| entry.file_name().into_string().ok());
            names.take(MAX_ENTRIES).filter_map(move |id| {
                let entry = read(&base.join(&id)).ok()?;
                Some(Aside {
                    id,
                    at: entry.at,
                    alert: entry.alert,
                    kind: entry.thing.kind(),
                    place: escape(&if of_system {
                        entry.thing.place()
                    } else {
                        entry.thing.place_of_mine()
                    }),
                    runs: escape(&entry.runs),
                    of_system,
                })
            })
        })
        .collect();
    all.sort_by(|a, b| (b.at, &a.id).cmp(&(a.at, &b.id)));
    all
}

fn read(folder: &Path) -> io::Result<Entry> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    fs::File::open(folder.join(ENTRY))?
        .take(MAX_BYTES)
        .read_to_end(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Puts what is called `id` back where it was.
///
/// # Errors
///
/// Fails if nothing is called so, if it takes an administrator, or if something else is there now.
pub fn put_back(id: &str) -> Result<Aside, String> {
    put_back_by(id, &Asker::this()?)
}

pub(super) fn put_back_by(id: &str, asker: &Asker) -> Result<Aside, String> {
    let found = list_of(asker).into_iter().find(|aside| aside.id == id);
    let Some(aside) = found else {
        return Err(format!(
            "nothing that was set aside is called {}: `tracewarden clean` lists them",
            escape(id)
        ));
    };
    if aside.of_system && !asker.is_admin {
        return Err(here::ASK_AN_ADMIN.to_owned());
    }
    let base = if aside.of_system {
        &asker.of_system
    } else {
        &asker.folder
    };
    let folder = base.join(id);
    let entry = read(&folder).map_err(|error| error.to_string())?;
    here::put_back(&entry.thing, &entry.kept, &folder, aside.of_system)
        .map_err(|error| error.to_string())?;
    let gone = fs::remove_file(folder.join(ENTRY)).and_then(|()| fs::remove_dir(&folder));
    gone.map_err(|error| {
        format!(
            "it is back, but {} could not be removed: {error}",
            folder.display()
        )
    })?;
    Ok(aside)
}

/// Takes the file, or the link, at `path` into `folder`, as `name`.
pub(super) fn describe(path: &str, name: &str) -> io::Result<Taken> {
    let meta = fs::symlink_metadata(path)?;
    let is_link = meta.is_symlink();
    if !is_link && !meta.is_file() {
        return Err(io::Error::other(format!("{path} is no ordinary file")));
    }
    let link = if is_link {
        let to = fs::read_link(path)?;
        let to = to.into_os_string().into_string();
        Some(to.map_err(|_| io::Error::other(format!("{path} leads to a name that is not text")))?)
    } else {
        None
    };
    Ok(Taken {
        path: path.to_owned(),
        name: (!is_link).then(|| name.to_owned()),
        link,
        mode: here::mode(&meta),
    })
}

/// Moves what `taken` describes into `folder`.
pub(super) fn move_in(taken: &Taken, folder: &Path) -> io::Result<()> {
    let Some(name) = &taken.name else {
        return fs::remove_file(&taken.path);
    };
    let to = folder.join(name);
    carry(Path::new(&taken.path), &to)?;
    here::set_mode(&to, 0o600)
}

/// Moves it back, if nothing is there now.
pub(super) fn move_back(taken: &Taken, folder: &Path) -> io::Result<()> {
    let path = Path::new(&taken.path);
    if fs::symlink_metadata(path).is_ok() {
        return Err(io::Error::other(format!(
            "something else is at {} now: move it first",
            taken.path
        )));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match (&taken.name, &taken.link) {
        (Some(name), _) => {
            let from = folder.join(name);
            carry(&from, path)?;
            here::set_mode(path, taken.mode)
        }
        (None, Some(to)) => here::link(to, path),
        (None, None) => Ok(()),
    }
}

/// Moves a file, from one disk to another if it has to.
fn carry(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
            fs::copy(from, to)?;
            fs::remove_file(from)
        }
        done => done,
    }
}

/// `text` without the lines that say `line`, whatever the spaces around, and what was taken out.
#[cfg(any(unix, test))]
pub(super) fn without(text: &str, line: &str) -> (String, Vec<Line>) {
    let mut out = String::with_capacity(text.len());
    let mut taken = Vec::new();
    let mut before: Option<&str> = None;
    for (at, one) in text.split_inclusive('\n').enumerate() {
        if one.trim() == line {
            taken.push(Line {
                at,
                after: before.map(str::to_owned),
                text: one.to_owned(),
            });
        } else {
            out.push_str(one);
        }
        before = Some(one);
    }
    (out, taken)
}

/// `text` with `lines` where they were, or at its end if it changed too much since.
#[cfg(any(unix, test))]
pub(super) fn with(text: &str, lines: &[Line]) -> String {
    let mut all: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
    for line in lines {
        let is_place = |at: usize| match &line.after {
            None => at == 0,
            Some(after) => at > 0 && all.get(at - 1) == Some(after),
        };
        let place = if line.at <= all.len() && is_place(line.at) {
            line.at
        } else {
            (0..=all.len())
                .find(|at| is_place(*at))
                .unwrap_or(all.len())
        };
        // The last line of a file may have no end.
        if let Some(before) = place.checked_sub(1).and_then(|at| all.get_mut(at)) {
            if !before.ends_with('\n') {
                before.push('\n');
            }
        }
        let mut text = line.text.clone();
        if place < all.len() && !text.ends_with('\n') {
            text.push('\n');
        }
        all.insert(place, text);
    }
    all.concat()
}

/// The line that `thing` is, and the file that has it.
#[cfg(unix)]
pub(super) fn line_of(thing: &Thing) -> Option<(&str, &str)> {
    match thing {
        Thing::Begin(At::Line { file, line }) => Some((file, line)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_taken_out_and_put_back_where_it_was() {
        let text = "a\n  evil &\nb\nevil &\nc";
        let (rest, lines) = without(text, "evil &");
        assert_eq!(rest, "a\nb\nc");
        assert_eq!(lines.len(), 2);
        assert_eq!(with(&rest, &lines), text);
        // The file changed since: after the line that was before it, or at the end.
        assert_eq!(
            with("new\na\nb\nc\n", &lines),
            "new\na\n  evil &\nb\nevil &\nc\n"
        );
        assert_eq!(with("new", &lines), "new\n  evil &\nevil &\n");
        assert_eq!(with("", &lines), "  evil &\nevil &\n");
    }

    #[test]
    fn the_first_and_the_last_lines_go_back_too() {
        for text in ["evil\na\n", "a\nevil\n", "a\nevil", "evil", "evil\n"] {
            let (rest, lines) = without(text, "evil");
            assert_eq!(with(&rest, &lines).trim_end(), text.trim_end(), "{text:?}");
        }
        assert!(without("evil2\n", "evil").1.is_empty());
    }

    #[test]
    fn a_value_of_mine_is_shown_as_the_editor_does() {
        let thing = Thing::Begin(tw_audit::At::Value {
            key: r"HKU\S-1-5-21-1\Software\Run".to_owned(),
            name: "Up".to_owned(),
        });
        assert_eq!(thing.place(), r"HKU\S-1-5-21-1\Software\Run\Up");
        assert_eq!(thing.place_of_mine(), r"HKCU\Software\Run\Up");
        let file = Thing::Program(r"C:\x".to_owned());
        assert_eq!(file.place_of_mine(), r"C:\x");
    }

    #[cfg(unix)]
    mod on_linux {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        use tw_api::Story;
        use tw_audit::{Begin, Beginnings};

        use super::super::super::related::{Disk, Looked, find};
        use super::super::super::set_aside_by;
        use super::*;

        struct Home(tempfile::TempDir);

        impl Home {
            fn new() -> Self {
                Self(tempfile::tempdir().unwrap())
            }

            fn path(&self, path: &str) -> String {
                self.0.path().join(path).to_str().unwrap().to_owned()
            }

            fn write(&self, path: &str, text: &str, mode: u32) -> String {
                let path = self.path(path);
                fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
                fs::write(&path, text).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                path
            }

            fn asker(&self) -> Asker {
                Asker {
                    home: self.path(""),
                    is_admin: false,
                    folder: self.0.path().join("aside"),
                    of_system: self.0.path().join("system"),
                }
            }

            /// What an alert about `program` has to do with `begins`.
            fn look(&self, program: &str, begins: Vec<Begin>) -> Looked {
                let story = Story {
                    alert: 7,
                    programs: vec![
                        serde_json::from_value(serde_json::json!({
                            "id": 0, "pid": 7, "program": program, "is_alerted": true,
                        }))
                        .unwrap(),
                    ],
                    ..Story::default()
                };
                let begins = Beginnings {
                    found: begins,
                    unknown: Vec::new(),
                };
                let mut asker = self.asker();
                asker.home = asker.home.trim_end_matches('/').to_owned();
                find(&story, begins, Vec::new(), &asker, &Disk)
            }
        }

        #[test]
        fn a_unit_goes_with_its_timer_and_its_links_and_all_comes_back() {
            let home = Home::new();
            let units = ".config/systemd/user";
            let program = home.write(".local/bin/up", "x", 0o755);
            let unit = home.write(
                &format!("{units}/up.service"),
                &format!("[Service]\nExecStart={program}\n"),
                0o644,
            );
            let timer = home.write(&format!("{units}/up.timer"), "[Timer]\n", 0o600);
            let other = home.write(&format!("{units}/other.timer"), "[Timer]\n", 0o644);
            fs::create_dir_all(home.path(&format!("{units}/timers.target.wants"))).unwrap();
            let link = home.path(&format!("{units}/timers.target.wants/up.timer"));
            symlink(&timer, &link).unwrap();
            let looked = home.look(
                &program,
                vec![Begin {
                    at: At::Unit(unit.clone()),
                    runs: program.clone(),
                }],
            );
            assert_eq!(looked.items.len(), 2, "{looked:?}");
            let done = set_aside_by(&looked, &[], &home.asker()).unwrap();
            assert_eq!(done.len(), 1, "the program itself is only shown");
            assert_eq!(done[0].failed, None);
            let is_there = |path: &str| fs::symlink_metadata(path).is_ok();
            assert!(!is_there(&unit) && !is_there(&timer) && !is_there(&link));
            assert!(is_there(&other) && is_there(&program));
            let all = list_of(&home.asker());
            assert_eq!((all.len(), all[0].kind, all[0].alert), (1, "unit", 7));
            assert_eq!(all[0].place, unit);
            // What is kept cannot be run.
            for kept in fs::read_dir(home.0.path().join("aside").join(&all[0].id)).unwrap() {
                let mode = kept.unwrap().metadata().unwrap().permissions().mode();
                assert_eq!(mode & 0o111, 0);
            }
            put_back_by(&all[0].id, &home.asker()).unwrap();
            assert_eq!(fs::read_link(&link).unwrap(), Path::new(&timer));
            let mode = fs::metadata(&timer).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            assert!(fs::read_to_string(&unit).unwrap().contains("ExecStart"));
            assert_eq!(list_of(&home.asker()), []);
        }

        #[test]
        fn a_line_of_the_settings_of_a_shell_goes_alone() {
            let home = Home::new();
            let program = home.write(".cache/x", "x", 0o755);
            let line = format!("({program} &)");
            let text = format!("alias g=git\n{line}\nexport A=1\n");
            let real = home.write("dotfiles/bashrc", &text, 0o640);
            let file = home.path(".bashrc");
            symlink(&real, &file).unwrap();
            let looked = home.look(
                &program,
                vec![Begin {
                    at: At::Line {
                        file: file.clone(),
                        line: line.clone(),
                    },
                    runs: line,
                }],
            );
            let ids = [looked.items[0].id.clone()];
            let done = set_aside_by(&looked, &ids, &home.asker()).unwrap();
            assert_eq!(done[0].failed, None);
            assert_eq!(
                fs::read_to_string(&real).unwrap(),
                "alias g=git\nexport A=1\n"
            );
            assert!(fs::symlink_metadata(&file).unwrap().is_symlink());
            // Twice is too much.
            let again = set_aside_by(&looked, &ids, &home.asker()).unwrap();
            assert_eq!(again[0].failed.as_deref(), Some("it is not there any more"));
            assert_eq!(list_of(&home.asker()).len(), 1);
            put_back_by(&ids[0], &home.asker()).unwrap();
            assert_eq!(fs::read_to_string(&real).unwrap(), text);
            let mode = fs::metadata(&real).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o640);
        }

        #[test]
        fn nothing_is_written_over_and_nothing_unknown_is_taken() {
            let home = Home::new();
            let program = home.write(".local/bin/up", "bad", 0o755);
            let looked = home.look(&program, Vec::new());
            let ids = [looked.items[0].id.clone()];
            assert_eq!(set_aside_by(&looked, &[], &home.asker()).unwrap(), []);
            let unknown = set_aside_by(&looked, &["0000".to_owned()], &home.asker());
            assert!(unknown.unwrap_err().contains("nothing is called 0000"));
            set_aside_by(&looked, &ids, &home.asker()).unwrap();
            home.write(".local/bin/up", "good", 0o755);
            let refused = put_back_by(&ids[0], &home.asker()).unwrap_err();
            assert!(refused.contains("something else is at"), "{refused}");
            assert_eq!(fs::read_to_string(&program).unwrap(), "good");
            assert_eq!(list_of(&home.asker()).len(), 1, "it is still kept");
            fs::remove_file(&program).unwrap();
            put_back_by(&ids[0], &home.asker()).unwrap();
            assert_eq!(fs::read_to_string(&program).unwrap(), "bad");
            assert!(put_back_by("../../x", &home.asker()).is_err());
        }

        #[test]
        fn what_is_of_the_system_takes_an_administrator() {
            let home = Home::new();
            let program = home.write(".local/bin/up", "x", 0o755);
            let looked = home.look(
                &program,
                vec![Begin {
                    at: At::Unit("/etc/systemd/system/up.service".to_owned()),
                    runs: program.clone(),
                }],
            );
            // All of it is what this person may set aside, which is nothing.
            assert_eq!(set_aside_by(&looked, &[], &home.asker()).unwrap(), []);
            let ids = [looked.items[0].id.clone()];
            let done = set_aside_by(&looked, &ids, &home.asker()).unwrap();
            assert!(done[0].failed.as_deref().unwrap().contains("sudo"));
        }
    }
}

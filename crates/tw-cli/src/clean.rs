//! `tracewarden clean` (TW-RSP-011, ADR 0063): what would start the programs of an alert again, and setting it aside.
//!
//! Stopping a program is not enough: a unit of systemd, a value of the registry or a planned task brings it back. Here, what does is found from the story of the alert,
//! shown, and set aside if its owner says so. **Nothing is deleted**: each thing goes to a folder with what it takes to put it back.
//!
//! It is done by whoever asks, with their own rights: a person for what is theirs, an administrator for what is of the system, and never the other way round. Root does not
//! follow a path in a home, where its owner could put a link meanwhile.

mod aside;
#[cfg(unix)]
#[path = "clean/linux.rs"]
mod here;
#[cfg(windows)]
#[path = "clean/windows.rs"]
mod here;
mod related;
mod render;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tw_api::Story;
use tw_audit::{At, Machine};

use crate::status;
use crate::story::NO_STORY;

pub use aside::{Aside, list, put_back};
pub use related::{Item, Looked, Who, Why};
pub use render::{render_aside, render_done, render_left, render_looked};

/// What can be set aside.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Thing {
    /// Something that starts by itself.
    Begin(At),
    /// A line of the table of cron of whoever asks.
    Cron(String),
    /// The file of a program.
    Program(String),
}

impl Thing {
    /// What it is, in one word: the application has a name for each.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Begin(At::Unit(_)) => "unit",
            Self::Begin(At::File(_)) => "file",
            Self::Begin(At::Line { .. }) => "line",
            Self::Begin(At::Value { .. }) => "value",
            Self::Begin(At::Task(_)) => "task",
            Self::Begin(At::Service(_)) => "service",
            Self::Begin(At::Other(_)) => "other",
            Self::Cron(_) => "cron",
            Self::Program(_) => "program",
        }
    }

    /// Where it is, for a person to read. Escape it.
    #[must_use]
    pub fn place(&self) -> String {
        match self {
            Self::Begin(at) => match at {
                At::Unit(path) | At::File(path) | At::Line { file: path, .. } => path.clone(),
                At::Value { key, name } if name.is_empty() => key.clone(),
                At::Value { key, name } => format!(r"{key}\{name}"),
                At::Task(name) | At::Service(name) | At::Other(name) => name.clone(),
            },
            Self::Cron(_) => "crontab".to_owned(),
            Self::Program(path) => path.clone(),
        }
    }

    /// The same, for whoever it belongs to: `HKCU` is easier to find than their number.
    fn place_of_mine(&self) -> String {
        let place = self.place();
        let mine = place
            .strip_prefix(r"HKU\")
            .and_then(|rest| rest.split_once('\\'));
        match mine {
            Some((_, rest)) => format!(r"HKCU\{rest}"),
            None => place,
        }
    }

    /// The file that holds it, if there is one.
    fn file(&self) -> Option<&str> {
        match self {
            Self::Begin(at) => at.file(),
            Self::Program(path) => Some(path),
            Self::Cron(_) => None,
        }
    }
}

/// Whoever asks: where their files are, and whether they are an administrator.
#[derive(Debug, Clone)]
pub struct Asker {
    /// Their home, without anything at its end.
    pub home: String,
    /// Whether they can change what is of the system.
    pub is_admin: bool,
    /// Where what they set aside goes.
    folder: PathBuf,
    /// Where what an administrator set aside is.
    of_system: PathBuf,
}

impl Asker {
    /// Whoever runs this.
    ///
    /// # Errors
    ///
    /// Fails if nothing says where their home is.
    pub fn this() -> Result<Self, String> {
        let home = std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
        let home = home.unwrap_or_default();
        let home = home.trim_end_matches(['/', '\\']);
        if !std::path::Path::new(home).is_absolute() {
            return Err("nothing says where your home is".to_owned());
        }
        Ok(Self {
            folder: PathBuf::from(home).join(here::FOLDER),
            home: home.to_owned(),
            is_admin: tw_os::is_admin(),
            of_system: PathBuf::from(tw_os::places::ASIDE),
        })
    }
}

/// Looks for what would start the programs of `story` again. It changes nothing.
///
/// # Errors
///
/// Fails if nothing says whose home to look in.
pub fn look(story: &Story) -> Result<Looked, String> {
    let asker = Asker::this()?;
    let begins = tw_audit::begins(&Machine::this());
    let mut looked = related::find(story, begins, here::cron(), &asker, &related::Disk);
    // A file that a line was taken out of changed too, and it was us.
    let ours = aside::list_of(&asker);
    looked
        .changed
        .retain(|file| !ours.iter().any(|aside| aside.place == *file));
    Ok(looked)
}

/// The same for the alert `alert`, whose story the `tw-core` behind `socket` has.
///
/// # Errors
///
/// Fails if it cannot be asked, or has no story for it.
pub fn of_alert(socket: &Path, alert: u64) -> Result<Looked, String> {
    let story = status::story(socket, alert).map_err(|error| error.to_string())?;
    look(&story.ok_or_else(|| NO_STORY.to_owned())?)
}

/// For whoever reads it with a program.
#[must_use]
pub fn to_json(what: &impl Serialize) -> String {
    status::to_json(what)
}

/// What became of one thing that was to be set aside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Done {
    /// The number of the thing.
    pub id: String,
    /// What it is: see [`Thing::kind`].
    pub kind: &'static str,
    /// Where it was.
    pub place: String,
    /// Why it is still there, if it is.
    pub failed: Option<String>,
}

/// Sets aside those of `looked` whose numbers are in `ids`, or all those that are chosen if there are none, as far as this person may.
///
/// # Errors
///
/// Fails if one of `ids` is not in `looked`, before anything is changed.
pub fn set_aside(looked: &Looked, ids: &[String]) -> Result<Vec<Done>, String> {
    let asker = Asker::this()?;
    set_aside_by(looked, ids, &asker)
}

fn set_aside_by(looked: &Looked, ids: &[String], asker: &Asker) -> Result<Vec<Done>, String> {
    if let Some(unknown) = ids
        .iter()
        .find(|id| !looked.items.iter().any(|item| item.id == **id))
    {
        return Err(format!(
            "nothing is called {}: look again, it may have changed",
            crate::status::escape(unknown)
        ));
    }
    let is_asked = |item: &&Item| match ids {
        [] => item.is_chosen && asker.may(item.who),
        ids => ids.contains(&item.id),
    };
    let done = looked.items.iter().filter(is_asked).map(|item| Done {
        id: item.id.clone(),
        kind: item.thing.kind(),
        place: item.place.clone(),
        failed: aside::take(item, looked.alert, asker).err(),
    });
    Ok(done.collect())
}

impl Asker {
    /// Whether they may change what is of `who`.
    #[must_use]
    pub fn may(&self, who: Who) -> bool {
        match who {
            Who::Mine => true,
            Who::System => self.is_admin,
            Who::Other | Who::Nobody => false,
        }
    }
}

//! The story of an alert (TW-ENG-007, ADR 0062): who started the program that it is about, what that one started, and what each did.
//!
//! Every event goes through here, before the rules. What a process ran and did is remembered for a while, in a bounded memory: [`memory`]. When an alert reaches
//! the journal, its story is kept under its number, and goes on as long as its programs do something. It is on disk too, since one often looks after a restart.
//!
//! **It decides nothing**: no rule reads it. It is what one looks at to understand, and what says which programs to set aside.

mod memory;
mod telling;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tw_api::{ProcessStatus, Story};
use tw_schema::alert::Pause;
use tw_schema::{Event, KNOWN_START, Timestamp};

use crate::keep;
use memory::{Memory, Number};

/// Most stories kept.
const MAX_STORIES: usize = 100;

/// How long a story that went on can wait to be on disk.
const EVERY: Duration = Duration::from_secs(20);

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
enum Format {
    #[default]
    #[serde(rename = "tw.stories/1")]
    V1,
}

/// What the file holds, the latest first.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Kept {
    format: Format,
    stories: VecDeque<One>,
}

#[derive(Debug, Serialize, Deserialize)]
struct One {
    story: Story,
    /// The program of the alert, while it is remembered. Not after a restart.
    #[serde(skip)]
    about: Option<Number>,
    /// Whether more happened since it was told.
    #[serde(skip)]
    is_old: bool,
}

#[derive(Debug, Default)]
struct Book {
    memory: Memory,
    kept: Kept,
    /// `None` to keep nothing on disk.
    file: Option<PathBuf>,
    /// Since when something waits to be on disk.
    since: Option<Instant>,
    save_failed: bool,
}

/// The stories, shared by the engine, which feeds them, the storage thread, which names them, and the local API. Clones share them.
#[derive(Debug, Clone, Default)]
pub struct Stories(Arc<Mutex<Book>>);

impl Stories {
    /// Goes on from what `file` holds. A file that cannot be read is reported, and nothing of it is kept.
    #[must_use]
    pub fn open(file: PathBuf) -> Self {
        let kept = keep::load(&file).unwrap_or_else(|error| {
            tracing::error!(path = %file.display(), %error, "cannot read the stories of the alerts: they are lost");
            None
        });
        Self(Arc::new(Mutex::new(Book {
            kept: kept.unwrap_or_default(),
            file: Some(file),
            ..Book::default()
        })))
    }

    fn lock(&self) -> MutexGuard<'_, Book> {
        // Each change of it is whole, even if a thread panicked while holding the lock.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remembers what `event` says. Returns `false` if it is only for the story, so that no rule looks at it.
    pub(crate) fn observe(&self, event: &Event) -> bool {
        let mut book = self.lock();
        let touched = book.memory.observe(event);
        book.touch(touched);
        event.action.as_str() != KNOWN_START
    }

    /// An alert of the feature `feature`, called `title`, was raised about `process`.
    pub(crate) fn alerted(
        &self,
        process: &ProcessStatus,
        feature: &str,
        title: &str,
        at: Timestamp,
    ) {
        let mut book = self.lock();
        let touched = book.memory.did(process, "alert", feature, Some(title), at);
        book.touch(touched);
    }

    /// What was done about a process, if it was really stopped.
    pub(crate) fn note_stopped(&self, pause: &Pause, at: Timestamp) {
        if pause.simulated {
            return;
        }
        let process = ProcessStatus {
            pid: pause.pid,
            seen: at,
            program: None,
        };
        let mut book = self.lock();
        let touched = book.memory.did(&process, "stopped", "", None, at);
        book.touch(touched);
    }

    /// Keeps the story of the alert `seq`, that is about `process`.
    pub(crate) fn keep(&self, seq: u64, process: &ProcessStatus) {
        let mut book = self.lock();
        let Some(about) = book.memory.find(process) else {
            return;
        };
        let one = One {
            story: telling::tell(&book.memory, about, seq),
            about: Some(about),
            is_old: false,
        };
        book.kept.stories.truncate(MAX_STORIES - 1);
        book.kept.stories.push_front(one);
        book.since.get_or_insert_with(Instant::now);
    }

    /// The story of the alert `seq`, up to now.
    #[must_use]
    pub fn read(&self, seq: u64) -> Option<Story> {
        let mut book = self.lock();
        book.tell_again();
        let one = book.kept.stories.iter().find(|one| one.story.alert == seq);
        one.map(|one| one.story.clone())
    }

    /// Writes the file if something waited long enough.
    pub(crate) fn save_if_due(&self) {
        let is_due = self.lock().since.is_some_and(|at| at.elapsed() >= EVERY);
        if is_due {
            self.save();
        }
    }

    /// Writes the file if anything waits.
    pub(crate) fn save(&self) {
        let mut book = self.lock();
        let Some(file) = book.file.clone().filter(|_| book.since.is_some()) else {
            return;
        };
        book.tell_again();
        // Tried again with the next change, not at each turn.
        book.since = None;
        let saved = keep::save(&file, &book.kept);
        if let Err(error) = &saved {
            if !book.save_failed {
                tracing::error!(path = %file.display(), %error, "cannot write the stories of the alerts: a restart loses them");
            }
        }
        book.save_failed = saved.is_err();
    }
}

impl Book {
    /// The program `touched` did something: the stories that it is in are not up to date any more.
    fn touch(&mut self, touched: Option<Number>) {
        let Some(top) = touched.and_then(|number| self.memory.top(number)) else {
            return;
        };
        for one in &mut self.kept.stories {
            if one
                .about
                .is_some_and(|about| self.memory.top(about) == Some(top))
            {
                one.is_old = true;
                self.since.get_or_insert_with(Instant::now);
            }
        }
    }

    fn tell_again(&mut self) {
        for one in &mut self.kept.stories {
            if let Some(about) = one.about.filter(|_| one.is_old) {
                // Forgotten since: what was told stays.
                if self.memory.top(about).is_some() {
                    one.story = telling::tell(&self.memory, about, one.story.alert);
                }
                one.is_old = false;
            }
        }
    }
}

#[cfg(test)]
mod tests;

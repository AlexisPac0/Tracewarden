//! What the browsers write about their extensions (TW-EXE-019, ADR 0053), for `tw-core` to read.
//!
//! Every ten seconds, each file where a browser writes which extensions it has is looked at. One that changed is sent as it is, in pieces: what is in it is read by
//! `tw-core`, which has no rights.
//!
//! On Linux, Chrome writes that file again every few seconds, for many other reasons. So a change is only sent at once if the numbers of the extensions in it are not the
//! same as before; otherwise at most every ten minutes. Looking for 32 letters in a row takes no understanding of the file.

#[cfg_attr(unix, path = "extensions/linux.rs")]
#[cfg_attr(windows, path = "extensions/windows.rs")]
mod files;

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use tw_os::extensions::Family;
use tw_schema::{
    Action, Body, Event, EventId, FilePath, Hostname, LogRecord, RawText, Source, Timestamp,
};

use crate::client::{EventSender, Offer, Settled};

/// The `source` of every event of this module.
pub const SOURCE: &str = "browser.extensions";

/// Time between two looks.
const INTERVAL: Duration = Duration::from_secs(10);

/// How long a change waits when it does not seem to be about the extensions.
const PATIENCE: Duration = Duration::from_secs(600);

/// Longest wait before looking at whether to stop.
const TICK: Duration = Duration::from_millis(200);

/// Largest file sent: none comes close.
const MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Most files followed: past that, someone is making profiles.
const MAX_FILES: usize = 256;

/// The running source. Stop it with [`Extensions::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Extensions {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Extensions {
    /// Starts to look, from a new thread, in the homes of the machine at `root`: `/`, or `C:\`.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(root: PathBuf, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut looker = Looker::new(sender)?;
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-extensions".to_owned())
            .spawn(move || {
                while !stopping.load(Ordering::SeqCst) {
                    looker.look(&root, Instant::now());
                    let next = Instant::now() + INTERVAL;
                    while Instant::now() < next && !stopping.load(Ordering::SeqCst) {
                        thread::sleep(TICK);
                    }
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops looking. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the extensions thread panicked");
            }
        }
    }
}

impl Drop for Extensions {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// How a file was: its size, and when it was written.
type Stamp = (u64, Option<SystemTime>);

/// A file that is followed.
#[derive(Debug)]
struct Followed {
    stamp: Stamp,
    /// What stands for the numbers in it, when it was sent.
    numbers: u64,
    sent: Instant,
    /// Whether it changed since, without its numbers being others.
    has_more: bool,
}

struct Looker {
    host: Hostname,
    source: Source,
    sender: EventSender,
    followed: HashMap<FilePath, Followed>,
    /// Whether a file was too large, which is said once.
    is_warned: bool,
}

impl Looker {
    fn new(sender: EventSender) -> io::Result<Self> {
        Ok(Self {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            sender,
            followed: HashMap::new(),
            is_warned: false,
        })
    }

    fn look(&mut self, root: &Path, now: Instant) {
        let files = files::find(root, MAX_FILES);
        self.followed.retain(|path, _| files.contains_key(path));
        for (path, file) in files {
            if let Err(error) = self.look_at(&path, file, now) {
                tracing::debug!(path = path.as_str().escape_debug().to_string(), %error, "cannot read the extensions of a browser");
            }
        }
    }

    fn look_at(&mut self, path: &FilePath, file: File, now: Instant) -> io::Result<()> {
        let meta = file.metadata()?;
        let stamp = (meta.len(), meta.modified().ok());
        if let Some(followed) = self.followed.get(path) {
            let is_late = followed.has_more && now.duration_since(followed.sent) >= PATIENCE;
            if followed.stamp == stamp && !is_late {
                return Ok(());
            }
        }
        let mut text = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut text)?;
        if text.len() as u64 > MAX_BYTES {
            if !std::mem::replace(&mut self.is_warned, true) {
                tracing::warn!(
                    "a file where a browser writes its extensions is too large; skipped"
                );
            }
            return Ok(());
        }
        let numbers = numbers(path, &text);
        if let Some(followed) = self.followed.get_mut(path) {
            let is_late = now.duration_since(followed.sent) >= PATIENCE;
            if followed.numbers == numbers && !is_late {
                followed.stamp = stamp;
                followed.has_more = true;
                return Ok(());
            }
        }
        if self.send(path, &text) {
            let followed = Followed {
                stamp,
                numbers,
                sent: now,
                has_more: false,
            };
            self.followed.insert(path.clone(), followed);
        }
        Ok(())
    }

    /// Sends the file in pieces; whether all of them are in the queue. Otherwise it is sent again at the next look, from the start.
    fn send(&self, path: &FilePath, text: &[u8]) -> bool {
        let pieces = pieces(text);
        let last = pieces.len().saturating_sub(1);
        pieces.into_iter().enumerate().all(|(index, piece)| {
            let action = match (index, index == last) {
                (0, true) => "whole",
                (0, false) => "start",
                (_, false) => "more",
                (_, true) => "end",
            };
            let Ok(action) = Action::new(action) else {
                return false;
            };
            let event = Event {
                id: EventId::generate(),
                time: Timestamp::now(),
                host: self.host.clone(),
                source: self.source.clone(),
                action,
                body: Body::Log(LogRecord::new(piece).read_from(path.clone())),
                container: None,
                caused_by: None,
                seals: Vec::new(),
            };
            matches!(
                self.sender.offer(&event, &Settled::default()),
                Offer::Queued
            )
        })
    }
}

/// `text` in pieces that an event can hold, none of which cuts a character. A file that is empty has one.
fn pieces(text: &[u8]) -> Vec<RawText> {
    let mut pieces = Vec::new();
    let mut rest = text;
    loop {
        // One byte more than fits, so that a character is not cut.
        let start = &rest[..rest.len().min(RawText::MAX_LEN + 1)];
        let (piece, _) = RawText::truncating_to(start, RawText::MAX_LEN);
        rest = &rest[piece.len()..];
        pieces.push(piece);
        if rest.is_empty() {
            return pieces;
        }
    }
}

/// What stands for the numbers of extensions in `text`, and how many times each is there: 32 letters from `a` to `p`, as Chrome makes them. For Firefox, whose
/// file is only about its extensions, it is the whole file.
fn numbers(path: &FilePath, text: &[u8]) -> u64 {
    const LENGTH: usize = 32;
    let mut hasher = DefaultHasher::new();
    let is_of_firefox = |name: &&str| path.as_str().ends_with(name);
    if Family::Firefox.files().iter().any(is_of_firefox) {
        text.hash(&mut hasher);
        return hasher.finish();
    }
    let mut count: BTreeMap<&[u8], u32> = BTreeMap::new();
    for word in text.split(|byte| !matches!(byte, b'a'..=b'p')) {
        if word.len() == LENGTH {
            *count.entry(word).or_default() += 1;
        }
    }
    count.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests;

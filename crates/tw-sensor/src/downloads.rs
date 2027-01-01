//! Tells the first time that a downloaded program runs, and where it comes from (TW-EXE-026, ADR 0064).
//!
//! What sees programs start gives them here: [`crate::exec`] on Linux, and the script of `eventlog` on Windows. The file is looked at from another thread, as Windows takes a
//! second to say who signed one.
//!
//! - **Once for each file**: what was told is kept, with its size and when it was written, so that the next version of a program is told again. So each start is looked at, even
//!   one that [`crate::exec`] does not tell because it repeats another: the file can be a new one.
//! - What was there before we first looked is not news: it is noted, and not told.
//! - Nothing is opened on Linux: only what a browser wrote beside the file is read.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tw_os::downloads;
use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, ProcessTarget, RawText, Source, Start,
    Target, Timestamp, UNKNOWN_ADDRESS,
};

use crate::client::EventSender;
use crate::store::Store;
use crate::work::Worker;

/// The `source` of every event of this module.
pub const SOURCE: &str = "proc.downloads";

/// The `action` of every event of this module.
pub const ACTION: &str = "first_run";

/// The file in the state directory, its format, and more bytes than it can have.
const FILE: &str = "downloads.json";
const FORMAT: &str = "tw.downloads/1";
const MAX_FILE: usize = 4 * 1024 * 1024;

/// Most files remembered.
const MAX_KNOWN: usize = 4096;

/// Most programs that wait to be looked at.
const MAX_WAITING: usize = 256;

/// Most told in a minute.
const MOST: u32 = 20;
const MINUTE: Duration = Duration::from_secs(60);

/// A program that starts.
#[derive(Debug)]
struct Ran {
    worker: Worker,
    /// Whether it ran before we did.
    is_old: bool,
    /// Its start, if it was not told because it repeats another. It is told after all if the file is new: the story of the alert needs it.
    untold: Option<Box<Event>>,
}

/// What says that a file is the same as before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mark {
    size: u64,
    /// When it was written, in nanoseconds since 1970.
    written: i64,
}

/// What is kept from one run to the next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Known {
    format: String,
    /// When we first looked, in nanoseconds since 1970: a file that is older is not news.
    since: i64,
    files: HashMap<String, Mark>,
}

/// Where a file comes from: the address, if it is known.
type Origin = Option<String>;

/// What a disk says, and Windows.
trait Look: Send + 'static {
    /// What says that it is the same file, and when it came to this disk. `None` if there is no such file.
    fn mark(&self, path: &Path) -> Option<(Mark, i64)>;
    /// Whether it was downloaded, and from where, as a browser wrote it.
    fn origin(&self, path: &Path) -> Option<Origin>;
    /// Who signed it, if the system knows them.
    fn signer(&self, path: &Path) -> Option<String>;
}

/// This machine.
struct Here;

impl Look for Here {
    fn mark(&self, path: &Path) -> Option<(Mark, i64)> {
        let meta = fs::symlink_metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let written = nanos(meta.modified().ok()?);
        #[cfg(unix)]
        let came = {
            use std::os::unix::fs::MetadataExt as _;
            meta.ctime()
                .saturating_mul(1_000_000_000)
                .saturating_add(meta.ctime_nsec())
        };
        #[cfg(windows)]
        let came = nanos(meta.created().ok()?);
        let mark = Mark {
            size: meta.len(),
            written,
        };
        Some((mark, came))
    }

    #[cfg(unix)]
    fn origin(&self, path: &Path) -> Option<Origin> {
        let [page, file] = tw_program::origin::written(path);
        // An address that says nothing is still a trace of a browser.
        (page.is_some() || file.is_some())
            .then(|| downloads::address(page.as_deref(), file.as_deref()))
    }

    #[cfg(windows)]
    fn origin(&self, path: &Path) -> Option<Origin> {
        downloads::origin(path)
    }

    #[cfg(unix)]
    fn signer(&self, _: &Path) -> Option<String> {
        None
    }

    #[cfg(windows)]
    fn signer(&self, path: &Path) -> Option<String> {
        downloads::signer(path).unwrap_or_else(|error| {
            tracing::warn!(%error, "cannot ask Windows who signed a program");
            None
        })
    }
}

fn nanos(time: SystemTime) -> i64 {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since.as_nanos()).unwrap_or(i64::MAX)
}

/// Given the programs that start, tells those that were downloaded.
#[derive(Debug, Clone)]
pub(crate) struct Teller(SyncSender<Ran>);

impl Teller {
    /// Starts looking, from a new thread that ends with the last copy of this.
    pub(crate) fn new(store: Store, sender: EventSender) -> io::Result<Self> {
        Self::with(store, sender, Here)
    }

    fn with(store: Store, sender: EventSender, look: impl Look) -> io::Result<Self> {
        let (tell, ran) = sync_channel(MAX_WAITING);
        let looker = Looker {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new(ACTION).map_err(io::Error::other)?,
            known: load(&store),
            store,
            sender,
            look,
            minute: (Instant::now(), 0),
        };
        thread::Builder::new()
            .name("tw-sensor-downloads".to_owned())
            .spawn(move || looker.run(&ran))?;
        Ok(Self(tell))
    }

    /// `worker` starts, or ran before us if it `is_old`.
    #[cfg(any(windows, test))]
    pub(crate) fn starts(&self, worker: Worker, is_old: bool) {
        self.look_at(Ran {
            worker,
            is_old,
            untold: None,
        });
    }

    /// `start` was just told.
    #[cfg(unix)]
    pub(crate) fn started(&self, start: Event) {
        if let Some(worker) = worker_of(start) {
            self.look_at(Ran {
                worker,
                is_old: false,
                untold: None,
            });
        }
    }

    /// `start` is not told, as it repeats another.
    #[cfg(unix)]
    pub(crate) fn repeats(&self, start: Event) {
        let untold = Some(Box::new(start.clone()));
        if let Some(worker) = worker_of(start) {
            self.look_at(Ran {
                worker,
                is_old: false,
                untold,
            });
        }
    }

    /// Whether `exe`, that starts like this, can have been downloaded.
    pub(crate) fn wants(exe: &FilePath, script: Option<&FilePath>, own_network: bool) -> bool {
        let is_someones = |path: &FilePath| downloads::is_someones(path.as_str());
        !own_network && (is_someones(exe) || script.is_some_and(is_someones))
    }

    /// What does not fit is not told: a build starts hundreds a second, and none of them was downloaded.
    fn look_at(&self, ran: Ran) {
        let Worker {
            exe,
            script,
            own_network,
            ..
        } = &ran.worker;
        if Self::wants(exe, script.as_ref(), *own_network) {
            let _ = self.0.try_send(ran);
        }
    }
}

/// The program that `start` is about.
#[cfg(unix)]
fn worker_of(start: Event) -> Option<Worker> {
    let Body::Act {
        actor,
        target: Target::Process(target),
    } = start.body
    else {
        return None;
    };
    let args = target.argv.args().iter();
    Some(Worker {
        actor,
        argv: args
            .map(|arg| AsRef::<str>::as_ref(arg).to_owned())
            .collect(),
        exe: target.exe,
        script: target.start.script,
        own_network: target.start.own_network,
    })
}

struct Looker<L> {
    host: Hostname,
    source: Source,
    action: Action,
    known: Known,
    store: Store,
    sender: EventSender,
    look: L,
    /// How many were told in this minute.
    minute: (Instant, u32),
}

impl<L: Look> Looker<L> {
    fn run(mut self, ran: &Receiver<Ran>) {
        while let Ok(ran) = ran.recv() {
            for event in self.events(ran) {
                self.sender.send(&event);
            }
        }
    }

    /// What to tell of it, in order: who started it comes first.
    fn events(&mut self, mut ran: Ran) -> impl Iterator<Item = Event> + use<L> {
        let untold = ran.untold.take();
        let event = self.event(ran);
        let untold = untold.filter(|_| event.is_some());
        untold.map(|start| *start).into_iter().chain(event)
    }

    /// What to tell of it, if it is new and was downloaded.
    fn event(&mut self, ran: Ran) -> Option<Event> {
        let Ran { worker, is_old, .. } = ran;
        // What an interpreter runs is what was downloaded.
        let paths = [worker.script.clone(), Some(worker.exe.clone())];
        let (path, origin) = paths.into_iter().flatten().find_map(|path| {
            let origin = self.first(path.as_str(), is_old)?;
            Some((path, origin))
        })?;
        if self.minute.0.elapsed() >= MINUTE {
            self.minute = (Instant::now(), 0);
        }
        self.minute.1 += 1;
        if self.minute.1 > MOST {
            return None;
        }
        let from = RawText::new(origin.unwrap_or_else(|| UNKNOWN_ADDRESS.to_owned())).ok()?;
        let signer = self.look.signer(Path::new(path.as_str()));
        let uid = worker.actor.uid;
        Some(Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor: worker.actor,
                target: Target::Process(ProcessTarget {
                    exe: worker.exe,
                    argv: Argv::truncating(worker.argv),
                    start: Start {
                        uid: Some(uid),
                        script: worker.script,
                        downloaded_from: Some(from),
                        signed_by: signer.and_then(|name| RawText::new(name).ok()),
                        ..Start::default()
                    },
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        })
    }

    /// Where the file at `path` was downloaded from, the first time that it runs. `None` if it was not, if it is known, or if it is no news.
    fn first(&mut self, path: &str, is_old: bool) -> Option<Origin> {
        if !downloads::is_someones(path) {
            return None;
        }
        let (mark, came) = self.look.mark(Path::new(path))?;
        if self.known.files.get(path) == Some(&mark) {
            return None;
        }
        let origin = self
            .look
            .origin(Path::new(path))
            .or_else(|| downloads::is_in_the_folder(path).then_some(None))?;
        if self.known.files.len() >= MAX_KNOWN {
            // Those that are gone first; then all of them, which only tells some again.
            self.known.files.retain(|path, _| Path::new(path).exists());
            if self.known.files.len() >= MAX_KNOWN {
                self.known.files.clear();
            }
        }
        self.known.files.insert(path.to_owned(), mark);
        self.save();
        (!is_old && came >= self.known.since).then_some(origin)
    }

    fn save(&self) {
        let saved = serde_json::to_vec(&self.known)
            .map_err(io::Error::from)
            .and_then(|bytes| self.store.replace(FILE, &bytes));
        if let Err(error) = saved {
            tracing::warn!(path = %self.store.path(FILE).display(), %error, "cannot keep which downloaded programs ran: some will be told again");
        }
    }
}

/// What was kept, or a new start from now on.
fn load(store: &Store) -> Known {
    let new = || Known {
        format: FORMAT.to_owned(),
        since: nanos(SystemTime::now()),
        files: HashMap::new(),
    };
    let read = store.read(FILE, MAX_FILE).and_then(|bytes| {
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        let known: Known = serde_json::from_slice(&bytes)?;
        if known.format != FORMAT {
            return Err(io::Error::other("its format is not known"));
        }
        Ok(Some(known))
    });
    match read {
        Ok(Some(known)) => known,
        Ok(None) => {
            let known = new();
            // Kept at once: what comes before the next start is news.
            let bytes = serde_json::to_vec(&known).unwrap_or_default();
            if let Err(error) = store.replace(FILE, &bytes) {
                tracing::warn!(%error, "cannot keep which downloaded programs ran");
            }
            known
        }
        Err(error) => {
            tracing::warn!(path = %store.path(FILE).display(), %error, "cannot read which downloaded programs ran: starting again from now");
            new()
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

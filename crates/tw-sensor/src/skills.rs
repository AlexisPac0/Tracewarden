//! The skills of coding assistants (TW-AI-004, ADR 0067), for `tw-core` to judge.
//!
//! A skill is looked at when its text is written, which is before an assistant reads it; when one of its scripts runs, on Linux; and once at the start, for those that
//! were there before. Its files are sent as they are: what is in them is read by `tw-core`, which has no rights.
//!
//! Who writes files is known by the sources that watch the homes, and what runs by the one that tells which programs start: both only give a name here, and never wait.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use tw_os::skills::{self, Piece};
use tw_schema::{Body, FilePath, FileTarget, LogRecord, Process, Target};

use crate::client::EventSender;
use crate::pieces::{Pieces, parts};

/// The `source` of every event of this module.
pub const SOURCE: &str = "skills";

/// Most skills that wait to be looked at.
const MOST_WAITING: usize = 256;

/// Most skills that were there before.
const MOST_FOUND: usize = 500;

/// How long after its text was written a skill is looked at: its other files come with it, and an assistant needs longer to read it. Then once more, for a copy that was slow.
const DELAYS: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(15)];

/// How long after the start the skills that were there are looked at, and how long between two of them: nobody waits for it.
const FIRST: Duration = Duration::from_secs(20);
const BETWEEN: Duration = Duration::from_millis(100);

/// How long a script that runs again does not have its skill looked at again, if nothing changed.
const QUIET: Duration = Duration::from_secs(600);

/// Most skills remembered for that.
const MOST_RUN: usize = 512;

/// Longest wait before looking at whether to stop.
const TICK: Duration = Duration::from_millis(250);

/// Why a skill is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    /// Its text was just written.
    Arrives,
    /// One of its scripts runs.
    Runs,
    /// It was there before us.
    IsThere,
}

impl Why {
    /// The `action` of its event.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Arrives => "arrive",
            Self::Runs => "run",
            Self::IsThere => "found",
        }
    }
}

/// What the other sources say.
#[derive(Debug)]
struct Heard {
    why: Why,
    /// The text of the skill, or the script that runs.
    path: PathBuf,
    actor: Process,
    /// What the actor interprets.
    script: Option<FilePath>,
}

/// Given to the sources that see what is written and what runs.
#[derive(Debug, Clone)]
pub struct Teller(SyncSender<Heard>);

impl Teller {
    /// Whether `path` is the text of a skill.
    pub(crate) fn wants(path: &Path) -> bool {
        // Asked for each file that is written.
        let has_name = path
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(skills::TEXT));
        has_name && skills::is_read_there(&path.to_string_lossy())
    }

    /// The text of a skill was written at `path`, by `actor`.
    pub(crate) fn arrives(&self, path: PathBuf, actor: Process, script: Option<FilePath>) {
        self.hear(Why::Arrives, path, actor, script);
    }

    /// `actor` runs `script`.
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "no source of Windows says it here")
    )]
    pub(crate) fn runs(&self, actor: Process, script: &FilePath) {
        let path = script.as_str();
        // Asked for each program that starts.
        if path.contains("skills") || path.contains("plugins") {
            self.hear(Why::Runs, PathBuf::from(path), actor, Some(script.clone()));
        }
    }

    fn hear(&self, why: Why, path: PathBuf, actor: Process, script: Option<FilePath>) {
        // One that does not fit is looked at when it runs, or at the next start.
        let _ = self.0.try_send(Heard {
            why,
            path,
            actor,
            script,
        });
    }
}

/// The running source. Stop it with [`Skills::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Skills {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    teller: Teller,
}

impl Skills {
    /// Starts looking, from a new thread. `homes` are those of this machine, each with the number of its owner.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(homes: Vec<(PathBuf, u32)>, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let (tell, heard) = sync_channel(MOST_WAITING);
        let mut looker = Looker::new(sender)?;
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-skills".to_owned())
            .spawn(move || {
                looker.find(&homes, Instant::now());
                looker.run(&heard, &stopping);
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
            teller: Teller(tell),
        })
    }

    /// For the sources that see what is written and what runs.
    #[must_use]
    pub fn teller(&self) -> Teller {
        self.teller.clone()
    }

    /// Stops looking. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the skills thread panicked");
            }
        }
    }
}

impl Drop for Skills {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// A skill that waits.
#[derive(Debug)]
struct Waiting {
    folder: PathBuf,
    due: Instant,
    why: Why,
    actor: Process,
    script: Option<FilePath>,
    /// How many times it was looked at, and what stood for its files then.
    looks: usize,
    shape: Option<Shape>,
}

/// What stands for the files of a skill: how many there are, and how much was read of them.
type Shape = (usize, usize);

/// How a file was: its size, and when it was written.
type Stamp = Option<(u64, Option<SystemTime>)>;

struct Looker {
    pieces: Pieces,
    unknown: FilePath,
    waiting: VecDeque<Waiting>,
    /// The skills whose scripts ran, with how the text and the script were.
    ran: HashMap<(PathBuf, PathBuf), (Stamp, Stamp, Instant)>,
}

impl Looker {
    fn new(sender: EventSender) -> io::Result<Self> {
        Ok(Self {
            pieces: Pieces::new(SOURCE, sender)?,
            unknown: FilePath::new("unknown").map_err(io::Error::other)?,
            waiting: VecDeque::new(),
            ran: HashMap::new(),
        })
    }

    /// Lists the skills that are in the homes.
    fn find(&mut self, homes: &[(PathBuf, u32)], now: Instant) {
        let mut due = now + FIRST;
        for (home, uid) in homes {
            for folder in
                skills::places(home).flat_map(|place| skills::in_folder(&place, MOST_FOUND))
            {
                if self.waiting.len() >= MOST_FOUND {
                    return;
                }
                self.waiting.push_back(Waiting {
                    folder,
                    due,
                    why: Why::IsThere,
                    // Nobody saw who put it there.
                    actor: Process {
                        pid: 0,
                        ppid: None,
                        uid: *uid,
                        exe: self.unknown.clone(),
                    },
                    script: None,
                    looks: 0,
                    shape: None,
                });
                due += BETWEEN;
            }
        }
    }

    fn run(&mut self, heard: &Receiver<Heard>, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            match heard.recv_timeout(TICK) {
                Ok(heard) => self.hear(heard, Instant::now()),
                Err(RecvTimeoutError::Timeout) => {}
                // We hold one end ourselves: this is the end.
                Err(RecvTimeoutError::Disconnected) => return,
            }
            while let Some(waiting) = self.next(Instant::now()) {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                self.look(waiting, stop);
            }
        }
    }

    fn hear(&mut self, heard: Heard, now: Instant) {
        let Heard {
            why,
            path,
            actor,
            script,
        } = heard;
        let folder = match why {
            Why::Runs => skills::of_script(&path),
            _ => path.parent().map(Path::to_owned),
        };
        let Some(folder) = folder else { return };
        if why == Why::Runs && !self.is_news(&folder, &path, now) {
            return;
        }
        let due = if why == Why::Runs {
            now
        } else {
            now + DELAYS[0]
        };
        let is_full = self.waiting.len() >= MOST_WAITING + MOST_FOUND;
        // An installer that writes the text twice brings one skill. Who came first brought it.
        let known = self
            .waiting
            .iter_mut()
            .find(|waiting| waiting.folder == folder && waiting.why != Why::Runs);
        match known {
            Some(known) if why == Why::Arrives && known.why == why => {
                (known.due, known.looks) = (due, 0);
            }
            _ if is_full => {
                tracing::warn!(
                    "skills of assistants come faster than they can be looked at: one was not"
                );
            }
            _ => self.waiting.push_back(Waiting {
                folder,
                due,
                why,
                actor,
                script,
                looks: 0,
                shape: None,
            }),
        }
    }

    /// Whether the skill or the script that runs is not the one of a moment ago.
    fn is_news(&mut self, folder: &Path, script: &Path, now: Instant) -> bool {
        let stamp = |path: &Path| {
            let meta = fs::symlink_metadata(path).ok()?;
            Some((meta.len(), meta.modified().ok()))
        };
        let (text, run) = (stamp(&folder.join(skills::TEXT)), stamp(script));
        if self.ran.len() >= MOST_RUN {
            self.ran.clear();
        }
        let key = (folder.to_owned(), script.to_owned());
        let last = self.ran.get(&key);
        let is_known = last.is_some_and(|(old_text, old_run, at)| {
            (old_text, old_run) == (&text, &run) && now.duration_since(*at) < QUIET
        });
        if !is_known {
            self.ran.insert(key, (text, run, now));
        }
        !is_known
    }

    /// The first skill that is due.
    fn next(&mut self, now: Instant) -> Option<Waiting> {
        let at = self.waiting.iter().position(|waiting| waiting.due <= now)?;
        self.waiting.remove(at)
    }

    fn look(&mut self, mut waiting: Waiting, stop: &AtomicBool) {
        let pieces = skills::gather(&waiting.folder, start_of);
        // It was only there for a moment.
        if !pieces
            .iter()
            .any(|piece| piece.name.eq_ignore_ascii_case(skills::TEXT))
        {
            return;
        }
        let shape = (
            pieces.len(),
            pieces.iter().map(|piece| piece.start.len()).sum(),
        );
        let is_same = waiting.shape == Some(shape);
        if !is_same && !self.send(&waiting, &pieces, stop) {
            tracing::warn!(
                "a skill of an assistant could not be sent to tw-core: it is NOT LOOKED AT"
            );
        }
        waiting.looks += 1;
        waiting.shape = Some(shape);
        if waiting.why == Why::Arrives {
            if let Some(delay) = DELAYS.get(waiting.looks) {
                waiting.due = Instant::now() + *delay;
                self.waiting.push_back(waiting);
            }
        }
    }

    /// Sends a skill; whether all of it is in the queue.
    fn send(&mut self, waiting: &Waiting, pieces: &[Piece], stop: &AtomicBool) -> bool {
        let Some(bodies) = bodies(waiting, pieces) else {
            return false;
        };
        bodies
            .into_iter()
            .all(|(action, body)| self.pieces.send(action, body, stop))
    }
}

/// What is sent of a skill, with the action of each: who it is about, the files of which only the start was read, each text and script in parts, and the end.
fn bodies(waiting: &Waiting, pieces: &[Piece]) -> Option<Vec<(&'static str, Body)>> {
    let text = waiting.folder.join(skills::TEXT);
    let path = FilePath::new(text.to_string_lossy()).ok()?;
    let log = |bytes: &[u8]| Body::Log(LogRecord::truncating(bytes).read_from(path.clone()));
    let about = Body::Act {
        actor: waiting.actor.clone(),
        target: Target::File(FileTarget {
            path: path.clone(),
            secret: None,
            scrambled: false,
            script: waiting.script.clone(),
            assistant: None,
        }),
    };
    let mut all = vec![(waiting.why.as_str(), about)];
    let list = skills::to_list(pieces);
    all.extend(parts(list.as_bytes()).map(|part| ("list", log(part))));
    for piece in pieces {
        if skills::worth(&piece.name) == skills::MOST {
            all.push(("file", log(piece.name.as_bytes())));
            all.extend(parts(&piece.start).map(|part| ("more", log(part))));
        }
    }
    all.push(("end", log(b"end")));
    Some(all)
}

/// How the file at `path` starts.
pub(crate) fn start_of(path: &Path, most: usize) -> Option<Vec<u8>> {
    let file = open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut start = Vec::new();
    file.take(most as u64).read_to_end(&mut start).ok()?;
    Some(start)
}

/// Opens a file without waiting, and none behind a link: another one can have taken its place since it was listed.
#[cfg(unix)]
fn open(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let flags =
        nix::fcntl::OFlag::O_NONBLOCK | nix::fcntl::OFlag::O_NOCTTY | nix::fcntl::OFlag::O_NOFOLLOW;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits())
        .open(path)
}

#[cfg(not(unix))]
fn open(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    File::open(path)
}

#[cfg(test)]
mod tests;

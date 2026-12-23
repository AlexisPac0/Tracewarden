//! The programs source: tells which program each process starts (TW-EXE-001, ADR 0027).
//!
//! A small program of ours in the kernel, `crates/tw-ebpf/exec.bpf.c`, says it at each start. Nothing is missed, however short it
//! runs, and nobody can change what it says: the path is where the file really is, not what was typed.
//!
//! - **It is loaded once, at the start, with rights given up right after** (see [`crate::rights`]).
//! - **What repeats is told once every 10 minutes**: a build starts the same compiler ten thousand times. What is never
//!   ordinary (root gained, no file, a connection as its input) is told each time.
//! - **It decides nothing**: rules do, in `tw-core`.

mod record;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aya::maps::{Array, Map, MapData, RingBuf};
use aya::programs::BtfTracePoint;
use aya::{Btf, Ebpf};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use tw_program::readable;
use tw_schema::{
    Action, Argv, ArgvTruncation, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget,
    Remote, Source, Start, Target, Timestamp,
};

use crate::client::EventSender;
use record::Record;

/// The `source` of every event of this module.
pub const SOURCE: &str = "ebpf.exec";

/// A program whose path is not known.
pub const UNKNOWN: &str = "unknown";

/// What runs in the kernel, compiled by `build.rs`.
static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/exec.bpf.o"));

/// Each program and where it is attached. There are several copies, because the kernel skips one that is busy on the same
/// processor.
const COPIES: [(&str, &str); 8] = [
    ("on_fork_1", "sched_process_fork"),
    ("on_fork_2", "sched_process_fork"),
    ("on_fork_3", "sched_process_fork"),
    ("on_fork_4", "sched_process_fork"),
    ("on_exec_1", "sched_process_exec"),
    ("on_exec_2", "sched_process_exec"),
    ("on_exec_3", "sched_process_exec"),
    ("on_exec_4", "sched_process_exec"),
];

/// Longest wait between two checks for [`Exec::stop`], in milliseconds.
const TICK: u8 = 100;

/// How long the same start is not told again.
const QUIET: Duration = Duration::from_secs(600);

/// Most different starts remembered. Forgetting one only tells it again.
const MAX_TOLD: usize = 8192;

/// Most programs whose path is remembered.
const MAX_NAMES: usize = 8192;

/// Least time between two warnings about starts that were missed.
const LOST_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// Folders where only root puts programs: their arguments change at each start, and say little.
const SYSTEM: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib/", "/nix/store/"];

/// Our programs, in the kernel. They stop when it is dropped.
pub struct Probes {
    _programs: Ebpf,
    records: RingBuf<MapData>,
    /// The same, to wait for the next one.
    ready: OwnedFd,
    lost: Array<MapData, u64>,
}

impl fmt::Debug for Probes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Probes").finish_non_exhaustive()
    }
}

impl Probes {
    /// Loads them. This takes `CAP_BPF` and `CAP_PERFMON`, which nothing needs afterwards.
    ///
    /// # Errors
    ///
    /// Fails without these rights, or on a kernel older than 5.8 or built without BTF.
    pub fn load() -> io::Result<Self> {
        let mut programs = Ebpf::load(OBJECT).map_err(io::Error::other)?;
        let btf = Btf::from_sys_fs().map_err(io::Error::other)?;
        // The forks first: what a process was is then known at its first start.
        for (name, tracepoint) in COPIES {
            let program: &mut BtfTracePoint = programs
                .program_mut(name)
                .ok_or_else(|| io::Error::other(format!("{name} is not in the object")))?
                .try_into()
                .map_err(io::Error::other)?;
            program
                .load(tracepoint, &btf)
                .map_err(|error| io::Error::other(with_causes(&error)))?;
            program
                .attach()
                .map_err(|error| io::Error::other(with_causes(&error)))?;
        }
        let mut map = |name: &str| {
            programs
                .take_map(name)
                .ok_or_else(|| io::Error::other(format!("{name} is not in the object")))
        };
        let records = map("RECORDS")?;
        let ready = match &records {
            Map::RingBuf(data) => data.fd().as_fd().try_clone_to_owned()?,
            _ => return Err(io::Error::other("RECORDS is not a ring")),
        };
        let records = RingBuf::try_from(records).map_err(io::Error::other)?;
        let lost = Array::try_from(map("LOST")?).map_err(io::Error::other)?;
        Ok(Self {
            _programs: programs,
            records,
            ready,
            lost,
        })
    }
}

/// Most lines of a message: the kernel writes one for each instruction it checked, and says why it refused in the last.
const MAX_LINES: usize = 6;

/// The message of an error and of what caused it: `aya` says why the kernel refused in the second.
fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        text = format!("{text}: {next}");
        cause = next.source();
    }
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(MAX_LINES)..].join(" / ")
}

/// Most processes remembered in [`Recent`]: a build starts a few thousand a minute.
const MAX_RECENT: usize = 8192;

/// The processes that started lately, for another source that meets one after its end (ADR 0029). Empty when this
/// source does not run.
#[derive(Debug, Clone, Default)]
pub struct Recent(Arc<Mutex<Started>>);

#[derive(Debug, Default)]
struct Started {
    /// What each process runs.
    programs: HashMap<u32, Process>,
    /// In the order they started.
    order: VecDeque<u32>,
}

impl Recent {
    /// What the process `pid` ran, if it started lately. A number is used again after a long time: it is the last one.
    #[must_use]
    pub fn get(&self, pid: u32) -> Option<Process> {
        self.lock().programs.get(&pid).cloned()
    }

    /// Whether no start was ever seen.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().order.is_empty()
    }

    fn add(&self, process: Process) {
        let mut started = self.lock();
        let pid = process.pid;
        if started.programs.insert(pid, process).is_none() {
            started.order.push_back(pid);
        }
        if started.order.len() > MAX_RECENT {
            if let Some(oldest) = started.order.pop_front() {
                started.programs.remove(&oldest);
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Started> {
        // Each change is whole, so it is valid even if a thread panicked while holding the lock.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The running source. Stop it with [`Exec::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Exec {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Exec {
    /// Starts telling what `probes` see, from a new thread. Each start is written in `recent` too.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(probes: Probes, sender: EventSender, recent: Recent) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut teller = Teller::new(crate::host::this_host().map_err(io::Error::other)?)?;
        teller.recent = recent;
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-exec".to_owned())
            .spawn(move || run(probes, teller, &sender, &stopping))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops telling. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            crate::thread::join_soon(thread, "exec");
        }
    }
}

impl Drop for Exec {
    fn drop(&mut self) {
        self.shut_down();
    }
}

fn run(mut probes: Probes, mut teller: Teller, sender: &EventSender, stop: &AtomicBool) {
    let mut lost = 0;
    let mut last_report: Option<Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        while let Some(item) = probes.records.next() {
            let record = Record::read(&item);
            // Its room goes back to the kernel before anything slower.
            drop(item);
            let event = record.and_then(|record| teller.event(record, Instant::now()));
            if let Some(event) = event {
                sender.send(&event);
            }
        }
        let now_lost = probes.lost.get(&0, 0).unwrap_or(lost);
        if now_lost > lost && last_report.is_none_or(|at| at.elapsed() >= LOST_REPORT_INTERVAL) {
            tracing::warn!(
                missed = now_lost - lost,
                "programs started faster than they could be told"
            );
            lost = now_lost;
            last_report = Some(Instant::now());
        }
        let mut wait = [PollFd::new(probes.ready.as_fd(), PollFlags::POLLIN)];
        // An error is a signal, or nothing the next turn does not say.
        let _ = poll(&mut wait, PollTimeout::from(TICK));
    }
}

/// Turns records into events.
#[derive(Debug)]
struct Teller {
    host: Hostname,
    source: Source,
    action: Action,
    unknown: FilePath,
    /// The path of each program that started, by the number the kernel gives it.
    names: HashMap<u64, FilePath>,
    /// When each different start was told, by its hash.
    told: HashMap<u64, Instant>,
    recent: Recent,
}

impl Teller {
    fn new(host: Hostname) -> io::Result<Self> {
        Ok(Self {
            host,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new("exec").map_err(io::Error::other)?,
            unknown: FilePath::new(UNKNOWN).map_err(io::Error::other)?,
            names: HashMap::new(),
            told: HashMap::new(),
            recent: Recent::default(),
        })
    }

    /// The event for `record`, unless it says nothing new.
    fn event(&mut self, record: Record, now: Instant) -> Option<Event> {
        let link = |pid: u32, name: &str| {
            let path = std::fs::read_link(format!("/proc/{pid}/{name}")).ok()?;
            FilePath::new(readable(path.as_os_str())).ok()
        };
        let before = self.names.get(&record.before_inode).cloned();
        // It ran before us. It nearly always comes from its parent, which is still there.
        let before = before.or_else(|| link(record.ppid, "exe"));
        let exe = record.path.and_then(|path| FilePath::new(path).ok());
        let exe = exe.or_else(|| link(record.pid, "exe"));
        if let Some(exe) = &exe {
            if self.names.len() >= MAX_NAMES {
                self.names.clear();
            }
            self.names.insert(record.inode, exe.clone());
        }
        let exe = exe.unwrap_or_else(|| self.unknown.clone());
        self.recent.add(Process {
            pid: record.pid,
            ppid: Some(record.ppid),
            uid: record.uid,
            exe: exe.clone(),
        });
        let script = record.script.as_deref().and_then(|script| {
            let folder = || std::fs::read_link(format!("/proc/{}/cwd", record.pid)).ok();
            whole(script, folder).and_then(|path| FilePath::new(path).ok())
        });
        let start = Start {
            uid: Some(record.uid),
            script,
            fileless: record.fileless,
            gained_root: record.gained_root,
            remote: record.remote.map(|(ip, port)| Remote::new(ip, Some(port))),
        };
        let actor = Process {
            pid: record.pid,
            ppid: Some(record.ppid),
            uid: record.before_uid,
            exe: before.unwrap_or_else(|| self.unknown.clone()),
        };
        let is_never_ordinary = start.gained_root || start.fileless || start.remote.is_some();
        if !self.is_new(&actor, &exe, &start, &record.args, now) && !is_never_ordinary {
            return None;
        }
        Some(Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor,
                target: Target::Process(ProcessTarget {
                    exe,
                    argv: argv(&record.args, record.args_total),
                    start,
                }),
            },
            container: None,
            caused_by: None,
        })
    }

    /// Whether this start was not told lately.
    fn is_new(
        &mut self,
        actor: &Process,
        exe: &FilePath,
        start: &Start,
        args: &[String],
        now: Instant,
    ) -> bool {
        let mut hasher = DefaultHasher::new();
        (&actor.exe, actor.uid, exe, start).hash(&mut hasher);
        if !SYSTEM.iter().any(|folder| exe.as_str().starts_with(folder)) {
            args.hash(&mut hasher);
        }
        let start = hasher.finish();
        if self.told.len() >= MAX_TOLD {
            self.told
                .retain(|_, last| now.duration_since(*last) < QUIET);
            // All of them recent: whoever starts that many different programs is worth telling twice.
            if self.told.len() >= MAX_TOLD {
                self.told.clear();
            }
        }
        match self.told.get(&start) {
            Some(last) if now.duration_since(*last) < QUIET => false,
            _ => {
                self.told.insert(start, now);
                true
            }
        }
    }
}

/// The arguments, and how much there was if the kernel could not give them all.
fn argv(args: &[String], total: u32) -> Argv {
    let kept = Argv::truncating(args);
    let bytes: usize = args.iter().map(|arg| arg.len() + 1).sum();
    let (count, total) = (args.len() as u64, u64::from(total));
    if bytes as u64 >= total {
        return kept;
    }
    // How many there were is not known: at least those.
    let original = ArgvTruncation::new(count, total.saturating_sub(count));
    Argv::with_truncation(kept.args().to_vec(), original).unwrap_or(kept)
}

/// `path` from the root, seen from `folder()`, or as it is if that folder is not known any more. `None` if it starts from the
/// root and goes up on its way: `/usr/../tmp` is not in `/usr`.
fn whole(path: &str, folder: impl Fn() -> Option<PathBuf>) -> Option<String> {
    let path = Path::new(path);
    let goes_up = path.components().any(|part| part == Component::ParentDir);
    let whole: PathBuf = match (path.is_absolute(), goes_up) {
        (true, true) => return None,
        (true, false) => path.components().collect(),
        (false, true) => path.to_owned(),
        (false, false) => match folder() {
            // Without the `.` of `./script`.
            Some(folder) => folder.components().chain(named(path)).collect(),
            None => path.to_owned(),
        },
    };
    Some(readable(whole.as_os_str()))
}

fn named(path: &Path) -> impl Iterator<Item = Component<'_>> {
    path.components().filter(|part| *part != Component::CurDir)
}

#[cfg(test)]
mod tests;

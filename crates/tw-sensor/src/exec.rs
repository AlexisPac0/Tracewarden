//! The programs source: tells which program each process starts (TW-EXE-001, ADR 0027).
//!
//! A small program of ours in the kernel, `crates/tw-ebpf/exec.bpf.c`, says it at each start. Nothing is missed, however short it
//! runs, and nobody can change what it says: the path is where the file really is, not what was typed.
//!
//! - **It is loaded once, at the start, with rights given up right after** (see [`crate::rights`]).
//! - **What repeats is told once every 10 minutes**: a build starts the same compiler ten thousand times. What is never
//!   ordinary (root gained, no file, a connection as its input, a program that was just fetched, a firewall turned off,
//!   a proxy that is set) is told each time.
//! - **The same path can hold another file by then**: what is in the folders of people is given to [`crate::downloads`] each time.
//! - **It decides nothing**: rules do, in `tw-core`.

mod before;
mod feeds;
mod record;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io;
use std::num::NonZeroU32;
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
use tw_os::{control as tools, mining, script};
use tw_program::{Programs, Running, homes_of, images, machine, readable};
use tw_schema::{
    Action, Argv, ArgvTruncation, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget,
    Remote, Source, Start, Target, Timestamp,
};

use crate::client::EventSender;
use crate::connect::Line;
use crate::control;
use crate::downloads;
use crate::skills;
use crate::store::Store;
use before::Entry;
pub use before::Tale;
use feeds::{Feeds, From, Seen};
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

/// The same for what tells who goes to another machine (ADR 0039).
const CONNECT_COPIES: [(&str, &str); 2] = [
    ("on_connect_1", "inet_sock_set_state"),
    ("on_connect_2", "inet_sock_set_state"),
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
    line: Option<Line>,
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
        attach(&mut programs, &btf, &COPIES)?;
        let connects = attach(&mut programs, &btf, &CONNECT_COPIES);
        let mut map = |name: &str| {
            programs
                .take_map(name)
                .ok_or_else(|| io::Error::other(format!("{name} is not in the object")))
        };
        let (records, ready) = ring(map("RECORDS")?)?;
        let lost = Array::try_from(map("LOST")?).map_err(io::Error::other)?;
        let line = connects
            .and_then(|()| ring(map("CONNECTIONS")?))
            .map(|(records, ready)| Line { records, ready })
            // The starts are worth more: they go on without it.
            .map_err(|error| tracing::error!(%error, "who goes to other machines is NOT WATCHED"));
        Ok(Self {
            _programs: programs,
            records,
            ready,
            lost,
            line: line.ok(),
        })
    }

    /// What says who goes to other machines, for [`crate::connect::Connections`]. `None` the second time, or if the kernel refused it.
    pub fn line(&mut self) -> Option<Line> {
        self.line.take()
    }
}

/// Loads each program and attaches it.
fn attach(programs: &mut Ebpf, btf: &Btf, copies: &[(&str, &str)]) -> io::Result<()> {
    for (name, tracepoint) in copies {
        let program: &mut BtfTracePoint = programs
            .program_mut(name)
            .ok_or_else(|| io::Error::other(format!("{name} is not in the object")))?
            .try_into()
            .map_err(io::Error::other)?;
        program
            .load(tracepoint, btf)
            .map_err(|error| io::Error::other(with_causes(&error)))?;
        program
            .attach()
            .map_err(|error| io::Error::other(with_causes(&error)))?;
    }
    Ok(())
}

/// The ring in `map`, and the same to wait for what comes in it.
fn ring(map: Map) -> io::Result<(RingBuf<MapData>, OwnedFd)> {
    let ready = match &map {
        Map::RingBuf(data) => data.fd().as_fd().try_clone_to_owned()?,
        _ => return Err(io::Error::other("this map is not a ring")),
    };
    Ok((RingBuf::try_from(map).map_err(io::Error::other)?, ready))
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

/// The processes that started lately, for the sources that meet one after its end (ADR 0029, ADR 0039). Empty when this
/// source does not run.
#[derive(Debug, Clone, Default)]
pub struct Recent(Arc<Mutex<Started>>);

#[derive(Debug, Default)]
struct Started {
    /// What each process runs, and the script if it is an interpreter.
    programs: HashMap<u32, Entry>,
    /// In the order they started.
    order: VecDeque<u32>,
    /// The path of each program that started, by the number the kernel gives it.
    paths: HashMap<u64, FilePath>,
}

impl Started {
    fn add(&mut self, entry: Entry) {
        let pid = entry.process.pid;
        if self.programs.insert(pid, entry).is_none() {
            self.order.push_back(pid);
        }
        if self.order.len() > MAX_RECENT {
            if let Some(oldest) = self.order.pop_front() {
                self.programs.remove(&oldest);
            }
        }
    }
}

impl Recent {
    /// What the process `pid` ran, if it started lately. A number is used again after a long time: it is the last one.
    #[must_use]
    pub fn get(&self, pid: u32) -> Option<Process> {
        self.running(pid).map(|(process, _)| process)
    }

    /// The same, with the script that it interprets.
    pub(crate) fn running(&self, pid: u32) -> Option<(Process, Option<FilePath>)> {
        let started = self.lock();
        let entry = started.programs.get(&pid)?;
        Some((entry.process.clone(), entry.script.clone()))
    }

    /// Where the program that the kernel numbers so was, when it started.
    pub(crate) fn path(&self, inode: u64) -> Option<FilePath> {
        self.lock().paths.get(&inode).cloned()
    }

    fn name(&self, inode: u64, path: FilePath) {
        let paths = &mut self.lock().paths;
        if paths.len() >= MAX_NAMES {
            paths.clear();
        }
        paths.insert(inode, path);
    }

    /// Whether no start was ever seen.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().order.is_empty()
    }

    fn add(&self, process: Process, script: Option<FilePath>, args: &[String]) {
        self.lock().add(Entry {
            process,
            script,
            args: before::cut(args),
            at: Timestamp::now(),
            told: None,
        });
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
    /// Starts telling what `probes` see, from a new thread. Each start is written in `recent` too. With a `store`, the tools that let someone else control this
    /// machine are told apart (ADR 0052), and the first run of a downloaded program if it is `wanted` (ADR 0064). What skills of assistants run is given to `skills`.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(
        probes: Probes,
        store: Option<Store>,
        with_downloads: bool,
        skills: Option<skills::Teller>,
        sender: EventSender,
        recent: Recent,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut teller = Teller::new(crate::host::this_host().map_err(io::Error::other)?)?;
        teller.recent = recent;
        teller.skills = skills;
        teller.downloads = store
            .clone()
            .filter(|_| with_downloads)
            .map(|store| downloads::Teller::new(store, sender.clone()))
            .transpose()?;
        teller.control = store
            .map(|store| control::Teller::new(store, sender.clone()))
            .transpose()?;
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
    let mut lost = [0; 2];
    let mut last_report: Option<Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        while let Some(item) = probes.records.next() {
            let record = Record::read(&item);
            // Its room goes back to the kernel before anything slower.
            drop(item);
            let event = record.and_then(|record| teller.event(record, Instant::now()));
            if let Some(event) = event {
                sender.send(&event);
                // After it: who started it is known by then.
                if let Some(downloads) = &teller.downloads {
                    downloads.started(event);
                }
            }
            for event in teller.late(Instant::now()) {
                sender.send(&event);
            }
        }
        if let Some(control) = &mut teller.control {
            control.tend(Instant::now());
        }
        let count = |index: u32, before: u64| probes.lost.get(&index, 0).unwrap_or(before);
        let now_lost = [count(0, lost[0]), count(1, lost[1])];
        if now_lost != lost && last_report.is_none_or(|at| at.elapsed() >= LOST_REPORT_INTERVAL) {
            tracing::warn!(
                starts = now_lost[0].saturating_sub(lost[0]),
                connections = now_lost[1].saturating_sub(lost[1]),
                "programs did more than could be told"
            );
            lost = now_lost;
            last_report = Some(Instant::now());
        }
        let mut wait = [PollFd::new(probes.ready.as_fd(), PollFlags::POLLIN)];
        // An error is a signal, or nothing the next turn does not say.
        let _ = poll(&mut wait, PollTimeout::from(TICK));
    }
    if let Some(control) = &mut teller.control {
        control.save();
    }
}

/// Turns records into events.
struct Teller {
    host: Hostname,
    source: Source,
    action: Action,
    unknown: FilePath,
    /// When each different start was told, by its hash.
    told: HashMap<u64, Instant>,
    recent: Recent,
    programs: Programs,
    /// The number of the network of the machine, if it is known.
    network: Option<u32>,
    /// Which command gives an interpreter its program.
    feeds: Feeds,
    /// Tells those that let someone else control this machine.
    control: Option<control::Teller>,
    /// Tells those that were downloaded.
    downloads: Option<downloads::Teller>,
    /// Given the scripts that skills of assistants run.
    skills: Option<skills::Teller>,
}

impl Teller {
    fn new(host: Hostname) -> io::Result<Self> {
        Ok(Self {
            host,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new("exec").map_err(io::Error::other)?,
            unknown: FilePath::new(UNKNOWN).map_err(io::Error::other)?,
            told: HashMap::new(),
            recent: Recent::default(),
            programs: Programs::default(),
            network: network_of_the_machine(),
            feeds: Feeds::default(),
            control: None,
            downloads: None,
            skills: None,
        })
    }

    /// The file of the AppImage that the process `pid` comes from, if its program, `exe`, is in one.
    fn image(&mut self, pid: u32, exe: &FilePath) -> Option<FilePath> {
        if !images::is_inside(exe.as_str()) {
            return None;
        }
        let root = machine();
        let image = self
            .programs
            .image(&Running::of(pid)?, root, &homes_of(root))?;
        FilePath::new(image).ok()
    }

    /// The event for `record`, unless it says nothing new.
    fn event(&mut self, record: Record, now: Instant) -> Option<Event> {
        let link = |pid: u32, name: &str| {
            let path = std::fs::read_link(format!("/proc/{pid}/{name}")).ok()?;
            FilePath::new(readable(path.as_os_str())).ok()
        };
        let before = self.recent.path(record.before_inode);
        // It ran before us. It nearly always comes from its parent, which is still there.
        let before = before.or_else(|| link(record.ppid, "exe"));
        let before = before.map(|exe| self.image(record.ppid, &exe).unwrap_or(exe));
        let exe = record.path.and_then(|path| FilePath::new(path).ok());
        let exe = exe.or_else(|| link(record.pid, "exe"));
        // An AppImage can have any name. What it holds has its own.
        let tool = exe
            .as_ref()
            .and_then(|exe| tools::tool_of(exe.as_str(), &[]));
        let image = exe.as_ref().and_then(|exe| self.image(record.pid, exe));
        if let (Some(exe), None) = (&exe, &image) {
            self.recent.name(record.inode, exe.clone());
        }
        let exe = image.or(exe).unwrap_or_else(|| self.unknown.clone());
        let folder = || std::fs::read_link(format!("/proc/{}/cwd", record.pid)).ok();
        let script = record
            .script
            .as_deref()
            .and_then(|script| whole(script, folder))
            .and_then(|path| FilePath::new(path).ok());
        // Whoever goes to the Internet a moment later is this, more than its interpreter.
        let runs = record.script.as_deref();
        let runs = runs.or_else(|| script::typed(exe.as_str(), &record.args));
        let runs = runs.and_then(|path| {
            FilePath::new(readable(script::placed(path, folder).as_os_str())).ok()
        });
        let started = Process {
            pid: record.pid,
            ppid: Some(record.ppid),
            uid: record.uid,
            exe: exe.clone(),
        };
        if let Some(control) = &mut self.control {
            if let Some(tool) = tool {
                control.runs(tool, started.clone(), now);
            }
        }
        // `./setup.js` and `node setup.js` run the same.
        let script = match record.script {
            Some(_) => script,
            None => runs.clone(),
        };
        self.recent.add(started, runs, &record.args);
        let seen = Seen {
            pid: record.pid,
            ppid: record.ppid,
            exe: exe.as_str(),
            args: &record.args,
            pipes: record.pipes,
        };
        let above = |pid: u32| Running::of(pid).map(|running| running.parent);
        self.feeds.note(seen, above, now);
        let open = |number: u32| pipe(record.pid, number);
        let from = match record.script {
            Some(_) => None,
            None => self.feeds.of(seen, open, now),
        };
        let (input, waits_for) = match from {
            Some(From::Known(input)) => (Some(input), None),
            Some(From::Pipe(pipe)) => (None, Some(pipe)),
            None => (None, None),
        };
        let start = Start {
            uid: Some(record.uid),
            // The actor has it.
            pid: None,
            script,
            fileless: record.fileless,
            gained_root: record.gained_root,
            own_network: record.network != 0
                && self
                    .network
                    .is_some_and(|network| network != record.network),
            remote: record.remote.map(|(ip, port)| Remote::new(ip, Some(port))),
            work: mining::look(exe.as_str(), record.args.iter().map(String::as_str)),
            input,
            ..Start::default()
        };
        let actor = Process {
            pid: record.pid,
            ppid: Some(record.ppid),
            uid: record.before_uid,
            exe: before.unwrap_or_else(|| self.unknown.clone()),
        };
        if let (Some(skills), false) = (&self.skills, start.own_network) {
            let runs = Process {
                uid: record.uid,
                exe: exe.clone(),
                ..actor.clone()
            };
            skills.runs(runs, start.script.as_ref().unwrap_or(&exe));
        }
        let is_never_ordinary = start.gained_root
            || start.fileless
            || start.remote.is_some()
            || start.input.is_some()
            || (!start.own_network && changes_the_machine(&record.args));
        let is_told = self.is_new(&actor, &exe, &start, &record.args, now) || is_never_ordinary;
        let is_looked_at = !is_told
            && self.downloads.is_some()
            && downloads::Teller::wants(&exe, start.script.as_ref(), start.own_network);
        if !is_told && !is_looked_at && waits_for.is_none() {
            return None;
        }
        let event = Event {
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
            seals: Vec::new(),
        };
        if let Some(pipe) = waits_for {
            self.feeds.wait(pipe, event.clone(), now);
        }
        if is_told {
            return Some(event);
        }
        if let (Some(downloads), true) = (&self.downloads, is_looked_at) {
            downloads.repeats(event);
        }
        None
    }

    /// The events of interpreters that started just before the command that gives them their program.
    fn late(&mut self, now: Instant) -> Vec<Event> {
        let ready = self.feeds.ready(now).into_iter();
        let events = ready.map(|(mut event, feed)| {
            event.id = EventId::generate();
            if let Body::Act {
                target: Target::Process(started),
                ..
            } = &mut event.body
            {
                started.start.input = Some(feed);
            }
            event
        });
        events.collect()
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

/// Whether this command turns a firewall off or opens it to everyone, or changes what stands between this machine and the web. `tw-core` says who did it.
fn changes_the_machine(args: &[String]) -> bool {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    tw_os::firewall::change(&args).is_some() || tw_os::detour::asked(&args, None).is_some()
}

/// The number of the pipe that `pid` has open under `number`: `pipe:[12345]`.
fn pipe(pid: u32, number: u32) -> Option<NonZeroU32> {
    let link = std::fs::read_link(format!("/proc/{pid}/fd/{number}")).ok()?;
    let number = link.to_str()?.strip_prefix("pipe:[")?.strip_suffix(']')?;
    number.parse().ok()
}

/// `net:[4026531840]`, as the first process sees it: ours is another one, which has nothing in it.
fn network_of_the_machine() -> Option<u32> {
    let link = std::fs::read_link("/proc/1/ns/net").ok()?;
    let number = link.to_str()?.strip_prefix("net:[")?.strip_suffix(']')?;
    number.parse().ok()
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

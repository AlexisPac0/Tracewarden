//! How long each process had the processor, and what its memory looks like, from `/proc`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::unistd::{SysconfVar, sysconf};
use tw_os::{mining, script};
use tw_program::{Programs, Running, homes_of, machine, readable, sockets};
use tw_schema::{FilePath, Process, Work};

use super::{Teller, Worker, is_far};
use crate::client::EventSender;

/// Time between two looks.
const INTERVAL: Duration = Duration::from_secs(60);

/// Longest sleep between two checks for [`Worked::stop`].
const TICK: Duration = Duration::from_millis(100);

/// How much of one processor a miner takes at least, once it runs.
const ONE: f64 = 0.8;

/// How much of all of them makes a program busy: about a quarter. One that keeps one of four for itself never has quite all of it.
const PART: f64 = 0.22;

/// After how many looks in a row the memory of a process is looked at: it takes a miner half a minute to fill its table, on a slow machine more.
const SHAPES: [u32; 3] = [3, 6, 15];

/// How many looks in a row make a program busy, and after how many it is looked at again, if it was connected to nobody.
const BUSY: u32 = 10;

/// The table of Monero, and the most that the kernel puts beside it in the same piece.
const TABLE: std::ops::RangeInclusive<u64> = (2080 << 20)..=(2700 << 20);

/// The same with pages of 1 GiB: three of them.
const TABLE_OF_LARGE_PAGES: u64 = 3 << 30;

/// Most bytes read of a file of `/proc`. The memory of a browser takes one or two million.
const MOST: u64 = 8 * 1024 * 1024;

/// The running source. Stop it with [`Worked::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Worked {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Worked {
    /// Starts looking from a new thread.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started, or if the kernel does not say how it counts.
    pub fn start(sender: EventSender) -> io::Result<Self> {
        Self::every(INTERVAL, sender)
    }

    /// The same, for tests that cannot wait ten minutes.
    ///
    /// # Errors
    ///
    /// As [`Worked::start`].
    pub fn every(interval: Duration, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let ticks = sysconf(SysconfVar::CLK_TCK).map_err(io::Error::from)?;
        let ticks = ticks.and_then(|ticks| u32::try_from(ticks).ok());
        let processors = thread::available_parallelism()?;
        let mut watcher = Watcher {
            meter: Meter::new(
                ticks.filter(|ticks| *ticks > 0).unwrap_or(100),
                u32::try_from(processors.get()).unwrap_or(u32::MAX),
            ),
            teller: Teller::new(sender)?,
            programs: Programs::default(),
            unknown: FilePath::new("unknown").map_err(io::Error::other)?,
        };
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-work".to_owned())
            .spawn(move || {
                watcher.first_look();
                let mut next = Instant::now();
                while !stopping.load(Ordering::SeqCst) {
                    if Instant::now() >= next {
                        next += interval;
                        watcher.look();
                    }
                    thread::sleep(TICK.min(interval));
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
            crate::thread::join_soon(thread, "work");
        }
    }
}

impl Drop for Worked {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// How long a process had the processor, as the kernel counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sample {
    pid: u32,
    /// When it started, since the start of the machine: a number is given again to another process.
    since: u64,
    /// Its time on the processor, all its threads together.
    used: u64,
}

/// What is known of a process from one look to the next.
#[derive(Debug, Clone, Copy)]
struct Known {
    since: u64,
    used: u64,
    /// How many looks in a row it had nearly a whole processor, and a good part of them all.
    works: u32,
    is_busy: u32,
    /// Whether it was told, for its memory and for its time.
    mines: bool,
    was_busy: bool,
}

/// Why a process is to be looked at closer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// It may be a miner.
    Shape,
    /// It was busy for long.
    Time,
}

/// Who works, and for how long.
#[derive(Debug)]
struct Meter {
    /// Ticks in a second.
    ticks: f64,
    processors: f64,
    known: HashMap<u32, Known>,
    last: Option<Instant>,
}

impl Meter {
    fn new(ticks: u32, processors: u32) -> Self {
        Self {
            ticks: ticks.into(),
            processors: processors.into(),
            known: HashMap::new(),
            last: None,
        }
    }

    /// Those that are worth a closer look now.
    fn look(&mut self, samples: &[Sample], now: Instant) -> Vec<(u32, Reason)> {
        let spent = self.last.replace(now).map(|last| now.duration_since(last));
        let spent = spent.map_or(0.0, |spent| spent.as_secs_f64() * self.ticks);
        let mut due = Vec::new();
        let mut known = HashMap::with_capacity(samples.len());
        for sample in samples {
            let before = self.known.get(&sample.pid).copied();
            let before = before.filter(|before| before.since == sample.since);
            let mut now = before.unwrap_or(Known {
                since: sample.since,
                used: sample.used,
                works: 0,
                is_busy: 0,
                mines: false,
                was_busy: false,
            });
            if before.is_some() && spent > 0.0 {
                // Below 2^53 for thousands of years.
                #[expect(clippy::cast_precision_loss, reason = "a share, not a count")]
                let share = sample.used.saturating_sub(now.used) as f64 / spent;
                now.works = if share >= ONE { now.works + 1 } else { 0 };
                let part = (self.processors * PART).max(ONE);
                now.is_busy = if share >= part { now.is_busy + 1 } else { 0 };
                now.used = sample.used;
                if !now.mines && SHAPES.contains(&now.works) {
                    due.push((sample.pid, Reason::Shape));
                }
                let is_due = now.is_busy > 0 && now.is_busy % BUSY == 0;
                if is_due && !now.was_busy && !now.mines {
                    due.push((sample.pid, Reason::Time));
                }
            }
            known.insert(sample.pid, now);
        }
        self.known = known;
        due
    }

    /// It was told, and is told no more.
    fn told(&mut self, pid: u32, reason: Reason) {
        if let Some(known) = self.known.get_mut(&pid) {
            match reason {
                Reason::Shape => known.mines = true,
                Reason::Time => known.was_busy = true,
            }
        }
    }
}

struct Watcher {
    meter: Meter,
    teller: Teller,
    programs: Programs,
    unknown: FilePath,
}

impl Watcher {
    /// Those that mine already, and say so: nobody saw them start.
    fn first_look(&mut self) {
        for pid in pids() {
            let argv = argv(pid);
            // It costs nothing: a closer look is only for the few that say something.
            let says = argv.first().map(String::as_str).unwrap_or_default();
            let words = || argv.iter().map(String::as_str);
            let link = fs::read_link(format!("/proc/{pid}/exe")).ok();
            let exe = link.map_or_else(|| says.to_owned(), |exe| readable(exe.as_os_str()));
            if let Some(work) = mining::look(&exe, words()) {
                if let Some(worker) = self.worker(pid) {
                    self.teller.tell(worker, work);
                }
            }
        }
    }

    fn look(&mut self) {
        let samples: Vec<Sample> = pids().into_iter().filter_map(sample).collect();
        for (pid, reason) in self.meter.look(&samples, Instant::now()) {
            let work = match reason {
                Reason::Shape if is_laid_out_for_monero(pid) && !uses_a_graphics_card(pid) => {
                    Work::MiningMemory
                }
                Reason::Time => Work::Busy,
                Reason::Shape => continue,
            };
            if !is_connected(pid) {
                continue;
            }
            // Gone, or not told because the queue is full: the next time says.
            if let Some(worker) = self.worker(pid) {
                if self.teller.tell(worker, work) {
                    self.meter.told(pid, reason);
                }
            }
        }
    }

    /// Who it is; `None` if it is gone.
    fn worker(&mut self, pid: u32) -> Option<Worker> {
        let running = Running::of(pid)?;
        let root = machine();
        let homes = homes_of(root);
        let mut path = |running: &Running| {
            let path = self.programs.path(running, root, &homes);
            FilePath::new(path).unwrap_or_else(|_| self.unknown.clone())
        };
        let exe = path(&running);
        let parent = Running::of(running.parent).map(|parent| path(&parent));
        let argv = argv(pid);
        let folder = || fs::read_link(format!("/proc/{pid}/cwd")).ok();
        let script = script::typed(exe.as_str(), &argv).and_then(|typed| {
            FilePath::new(readable(script::placed(typed, folder).as_os_str())).ok()
        });
        let network = |pid: &str| fs::read_link(format!("/proc/{pid}/ns/net")).ok();
        let own = network(&pid.to_string());
        Some(Worker {
            actor: Process {
                pid,
                ppid: Some(running.parent),
                uid: running.user,
                exe: parent.unwrap_or_else(|| self.unknown.clone()),
            },
            exe,
            argv,
            script,
            own_network: own.is_some() && own != network("1"),
        })
    }
}

fn pids() -> Vec<u32> {
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    entries
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect()
}

/// The start of a file of `/proc`, as text.
fn text(path: impl AsRef<Path>) -> Option<String> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MOST)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn argv(pid: u32) -> Vec<String> {
    const LONGEST: u64 = 16 * 1024;
    let mut bytes = Vec::new();
    let file = File::open(format!("/proc/{pid}/cmdline"));
    if file
        .and_then(|file| file.take(LONGEST).read_to_end(&mut bytes))
        .is_err()
    {
        return Vec::new();
    }
    let words = bytes.split(|byte| *byte == 0);
    let mut words: Vec<String> = words
        .map(|word| String::from_utf8_lossy(word).into_owned())
        .collect();
    // After the last one.
    words.pop();
    words
}

fn sample(pid: u32) -> Option<Sample> {
    let (used, since) = times(&text(format!("/proc/{pid}/stat"))?)?;
    Some(Sample { pid, since, used })
}

/// How long it had the processor and when it started, from `/proc/PID/stat`. The name of a program can have spaces and parentheses.
fn times(stat: &str) -> Option<(u64, u64)> {
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_whitespace().skip(11);
    let mut next = || fields.next()?.parse::<u64>().ok();
    let used = next()?.checked_add(next()?)?;
    Some((used, fields.nth(6)?.parse().ok()?))
}

/// Whether the memory of a process has the table of Monero, and code that it wrote itself.
fn is_laid_out_for_monero(pid: u32) -> bool {
    text(format!("/proc/{pid}/maps")).is_some_and(|maps| has_table_and_code(&maps))
}

fn has_table_and_code(maps: &str) -> bool {
    let mut has_table = false;
    let mut has_code = false;
    for line in maps.lines() {
        // 7f1c00000000-7f1c82000000 rw-p 00000000 00:00 0   /path
        let mut fields = line.split_ascii_whitespace();
        let (Some(range), Some(rights), Some(file)) = (fields.next(), fields.next(), fields.nth(2))
        else {
            continue;
        };
        let name = fields.next().unwrap_or_default();
        // Java keeps what it works on in one piece, and writes code too.
        if name.ends_with("/libjvm.so") {
            return false;
        }
        let is_large_pages = name == "/anon_hugepage";
        if !(is_large_pages || name.is_empty() || name.starts_with("[anon:"))
            || file != "0" && !is_large_pages
        {
            continue;
        }
        let Some((from, to)) = range.split_once('-') else {
            continue;
        };
        let at = |hex: &str| u64::from_str_radix(hex, 16).unwrap_or_default();
        let size = at(to).saturating_sub(at(from));
        has_table |= rights.starts_with("rw")
            && (TABLE.contains(&size) || is_large_pages && size == TABLE_OF_LARGE_PAGES);
        has_code |= rights.contains('x');
    }
    has_table && has_code
}

/// What each open file of a process leads to.
fn files(pid: u32) -> impl Iterator<Item = String> {
    let files = fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten();
    files.filter_map(|file| Some(fs::read_link(file.path()).ok()?.to_str()?.to_owned()))
}

/// Games and emulators do, and what mines Monero on the processor does not.
fn uses_a_graphics_card(pid: u32) -> bool {
    files(pid).any(|file| {
        ["/dev/dri/", "/dev/nvidia", "/dev/kfd"]
            .iter()
            .any(|card| file.starts_with(card))
    })
}

/// Whether it is connected to a machine of the Internet, from the network that it is in.
fn is_connected(pid: u32) -> bool {
    let far: Vec<u64> = ["tcp", "tcp6"]
        .into_iter()
        .filter_map(|list| text(format!("/proc/{pid}/net/{list}")))
        .flat_map(|list| {
            let far = sockets::connected(&list).filter(|(to, _)| is_far(to.ip()));
            far.map(|(_, inode)| inode).collect::<Vec<_>>()
        })
        .collect();
    !far.is_empty()
        && files(pid).any(|file| sockets::number(&file).is_some_and(|number| far.contains(&number)))
}

#[cfg(test)]
mod tests;

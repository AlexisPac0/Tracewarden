//! What our program in the kernel says of connections, in `crates/tw-ebpf/exec.bpf.c`: it tells when a process asks for one, before anything is sent.

use std::fmt;
use std::fs;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aya::maps::{MapData, RingBuf};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use tw_os::pairs::Pairs;
use tw_program::{Programs, Running, homes_of, machine};
use tw_schema::{FilePath, Process};

use super::record::Record;
use super::{Teller, is_here, script};
use crate::client::EventSender;
use crate::exec::{Recent, UNKNOWN};
use crate::store::Store;

/// Longest wait between two checks for [`Connections::stop`], in milliseconds.
const TICK: u8 = 100;

/// How long the start of a program that just connected may take to be read, from the other list of the kernel.
const LATE: Duration = Duration::from_millis(100);

/// Most bytes read of the arguments of a process.
const MAX_ARGS: usize = 4096;

/// What the kernel says of connections. See [`crate::exec::Probes`].
pub struct Line {
    pub(crate) records: RingBuf<MapData>,
    /// The same, to wait for the next one.
    pub(crate) ready: OwnedFd,
}

impl Line {
    /// The next record, `None` in it if it is not one.
    fn next(&mut self) -> Option<Option<Record>> {
        let item = self.records.next()?;
        Some(Record::read(&item))
    }
}

impl fmt::Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Line").finish_non_exhaustive()
    }
}

/// The running source. Stop it with [`Connections::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Connections {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Connections {
    /// Starts telling what `line` says, from a new thread. `recent` has the programs that started, from [`crate::exec::Exec`], and `pairs` the processes that
    /// opened a secret, from [`crate::secrets::Secrets`].
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(
        line: Line,
        recent: Recent,
        store: Store,
        sender: EventSender,
        pairs: Pairs,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let teller = Teller::new(store, sender, Arc::clone(&stop), pairs)?;
        let watcher = Watcher {
            line,
            who: Who {
                recent,
                programs: Programs::default(),
                unknown: FilePath::new(UNKNOWN).map_err(io::Error::other)?,
            },
            teller,
            stop: Arc::clone(&stop),
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-connect".to_owned())
            .spawn(move || watcher.run())?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops telling, and waits a moment for `tw-core` to have the last events. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            crate::thread::join_soon(thread, "connections");
        }
    }
}

impl Drop for Connections {
    fn drop(&mut self) {
        self.shut_down();
    }
}

struct Watcher {
    line: Line,
    who: Who,
    teller: Teller,
    stop: Arc<AtomicBool>,
}

impl Watcher {
    fn run(mut self) {
        while !self.stop.load(Ordering::SeqCst) {
            // Its room goes back to the kernel before anything slower.
            while let Some(record) = self.line.next() {
                let record = record.filter(|record| !is_here(record.ip));
                if record.is_some_and(|record| !self.tell(&record)) {
                    break;
                }
            }
            self.teller.save();
            let mut wait = [PollFd::new(self.line.ready.as_fd(), PollFlags::POLLIN)];
            // An error is a signal, or nothing the next turn does not say.
            let _ = poll(&mut wait, PollTimeout::from(TICK));
        }
        self.teller.finish();
    }

    /// Returns `false` if the source stopped first.
    fn tell(&mut self, record: &Record) -> bool {
        let (actor, program) = self.who.goes(record);
        self.teller.tell(actor, program, record.ip, record.port)
    }
}

/// Finds which program it is.
struct Who {
    recent: Recent,
    programs: Programs,
    unknown: FilePath,
}

impl Who {
    /// The process, and what it really runs.
    fn goes(&mut self, record: &Record) -> (Process, FilePath) {
        let found = self.exe(record).or_else(|| {
            // It started and ended at once, and its start is still to be read.
            thread::sleep(LATE);
            self.exe(record)
        });
        let exe = found.unwrap_or_else(|| self.unknown.clone());
        let program = self.script(record, &exe);
        let actor = Process {
            pid: record.pid,
            ppid: Some(record.ppid),
            uid: record.uid,
            exe: exe.clone(),
        };
        (actor, program.unwrap_or(exe))
    }

    fn exe(&mut self, record: &Record) -> Option<FilePath> {
        // Where the kernel saw it start. It may be gone since.
        if let Some(path) = self.recent.path(record.inode) {
            return Some(path);
        }
        // It started before us.
        let running = Running::of(record.pid)?;
        let root = machine();
        let path = self.programs.path(&running, root, &homes_of(root));
        FilePath::new(path).ok()
    }

    /// The script that the interpreter `exe` runs, if it is one.
    fn script(&self, record: &Record, exe: &FilePath) -> Option<FilePath> {
        // A copy of a process runs the same as the one it comes from, until it starts something.
        for pid in [record.pid, record.ppid] {
            if let Some((process, script)) = self.recent.running(pid) {
                if process.exe == *exe {
                    return script;
                }
            }
        }
        let args = args(record.pid);
        let typed = script::typed(exe.as_str(), &args)?;
        let folder = || fs::read_link(format!("/proc/{}/cwd", record.pid)).ok();
        FilePath::new(script::placed(typed, folder)).ok()
    }
}

/// The arguments of a process, as it says them now.
fn args(pid: u32) -> Vec<String> {
    let mut bytes = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    bytes.truncate(MAX_ARGS);
    bytes
        .split(|byte| *byte == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process that is not in `recent`: this one.
    #[test]
    fn a_program_that_started_before_us_is_found() {
        let mut who = Who {
            recent: Recent::default(),
            programs: Programs::default(),
            unknown: FilePath::new(UNKNOWN).unwrap(),
        };
        let record = Record {
            inode: 1,
            pid: std::process::id(),
            ppid: 1,
            uid: 0,
            ip: "203.0.113.7".parse().unwrap(),
            port: 443,
        };
        let (actor, program) = who.goes(&record);
        let me = std::env::current_exe().unwrap();
        assert!(
            actor
                .exe
                .as_str()
                .ends_with(me.file_name().unwrap().to_str().unwrap())
        );
        assert_eq!(program, actor.exe);
        let gone = Record {
            pid: u32::MAX,
            ..record
        };
        assert_eq!(who.goes(&gone).0.exe.as_str(), UNKNOWN);
    }
}

//! The heartbeat: a synthetic event about the sensor itself, sent at a fixed interval.
//!
//! **A stopgap** (ADR 0009). Until real sensors land it is the only source, so the whole path
//! from the sensor to the journal runs and is tested without root. The schema has no target
//! for the agent itself, so a heartbeat is a process event about the sensor: actor and target
//! are this process, and the target's argv is `[exe, "heartbeat", "<counter>"]`.
//!
//! Rules must ignore every source starting with `tw-sensor.`, so a heartbeat is never mistaken
//! for a real exec. A proper "agent" target is left to a later schema version.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_schema::{
    Action, Argv, Body, Event, EventId, FilePath, Hostname, Process, ProcessTarget, Source, Start,
    Target, Timestamp, ValidationError,
};

use crate::client::EventSender;

/// The `source` of every heartbeat.
pub const SOURCE: &str = "tw-sensor.heartbeat";

/// The `action` of every heartbeat.
pub const ACTION: &str = "heartbeat";

/// Longest sleep between two checks for [`Beating::stop`].
const STOP_CHECK: Duration = Duration::from_millis(20);

/// Builds heartbeat events for this process, numbered from 0.
#[derive(Debug, Clone)]
pub struct Heartbeat {
    host: Hostname,
    source: Source,
    action: Action,
    actor: Process,
    counter: u64,
}

impl Heartbeat {
    /// Describes the current process. A host name or executable path the schema refuses is
    /// replaced by a placeholder.
    ///
    /// # Errors
    ///
    /// Only if a constant of this module no longer satisfies the schema, which the tests catch.
    pub fn for_this_process() -> Result<Self, ValidationError> {
        let exe = std::env::current_exe()
            .ok()
            .and_then(|path| FilePath::new(path.to_string_lossy()).ok());
        Ok(Self {
            host: crate::host::this_host()?,
            source: Source::new(SOURCE)?,
            action: Action::new(ACTION)?,
            actor: Process {
                pid: std::process::id(),
                ppid: parent_id(),
                uid: tw_os::user_id(),
                exe: exe.map_or_else(|| FilePath::new("/proc/self/exe"), Ok)?,
            },
            counter: 0,
        })
    }

    /// The next heartbeat event.
    pub fn next_event(&mut self) -> Event {
        let counter = self.counter;
        self.counter = self.counter.wrapping_add(1);
        let exe = self.actor.exe.clone();
        Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor: self.actor.clone(),
                target: Target::Process(ProcessTarget {
                    argv: Argv::truncating([exe.as_str(), ACTION, &counter.to_string()]),
                    exe,
                    start: Start::default(),
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        }
    }

    /// Sends a heartbeat through `sender` every `interval`, from a new thread, starting now.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn spawn(mut self, sender: EventSender, interval: Duration) -> io::Result<Beating> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-heartbeat".to_owned())
            .spawn(move || {
                let mut next = Instant::now();
                while !stopping.load(Ordering::SeqCst) {
                    let now = Instant::now();
                    if now >= next {
                        // A full queue drops it; the client counts that.
                        sender.send(&self.next_event());
                        next = now + interval;
                    }
                    thread::sleep(next.saturating_duration_since(now).min(STOP_CHECK));
                }
            })?;
        Ok(Beating {
            stop,
            thread: Some(thread),
        })
    }
}

/// Who started this process. The standard library does not say it on Windows.
fn parent_id() -> Option<u32> {
    #[cfg(unix)]
    return Some(std::os::unix::process::parent_id());
    #[cfg(windows)]
    None
}

/// A running heartbeat. Stop it with [`Beating::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Beating {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Beating {
    /// Stops the heartbeat and waits for its thread.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the heartbeat thread panicked");
            }
        }
    }
}

impl Drop for Beating {
    fn drop(&mut self) {
        self.shut_down();
    }
}

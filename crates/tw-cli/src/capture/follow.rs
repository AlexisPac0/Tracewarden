//! Follows PipeWire all the time, to tell when a program that is not expected starts to film or to listen.

use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use super::graph::{Change, Graph};
use super::judge::Newcomers;
use super::{AskError, Finder, Heard, Spotted};

/// Time before PipeWire is asked again when it left.
const RETRY: Duration = Duration::from_secs(10);

/// How many times in a row PipeWire may be missing before it is said: a restart goes unnoticed.
const PATIENCE: u32 = 3;

/// Most that waits to be shown.
const MAX_WAITING: usize = 64;

/// Follows PipeWire in a thread of its own, for as long as this program runs.
#[derive(Debug)]
pub struct Follower {
    heard: Receiver<Heard>,
}

impl Follower {
    /// Starts to follow PipeWire through `program`, normally [`super::PROGRAM`].
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(program: PathBuf, finder: Finder) -> io::Result<Self> {
        let (send, heard) = mpsc::sync_channel(MAX_WAITING);
        let spotter = Spotter::new(finder);
        thread::Builder::new()
            .name("pipewire".to_owned())
            .spawn(move || follow(&program, spotter, &send, RETRY))?;
        Ok(Self { heard })
    }

    /// What was heard since the last call. Never waits.
    pub fn heard(&self) -> Vec<Heard> {
        self.heard.try_iter().collect()
    }
}

/// Runs until nobody listens.
fn follow(program: &Path, mut spotter: Spotter, send: &SyncSender<Heard>, retry: Duration) {
    let mut failures = 0_u32;
    loop {
        let error = match listen(program, &mut spotter, send) {
            Ok(Ended::Unheard) => return,
            Ok(Ended::AfterAnAnswer) => {
                failures = 0;
                AskError::Failed
            }
            Err(error) => error,
        };
        failures = failures.saturating_add(1);
        // A program that is missing does not come back by itself: it is said at once, and once.
        let missing = matches!(error, AskError::Missing(_));
        let report = if missing {
            failures == 1
        } else {
            failures == PATIENCE
        };
        if report && send.send(Heard::Deaf(error.to_string())).is_err() {
            return;
        }
        thread::sleep(retry);
    }
}

enum Ended {
    /// PipeWire answered, then left.
    AfterAnAnswer,
    /// Nobody listens to this thread any more.
    Unheard,
}

fn listen(
    program: &Path,
    spotter: &mut Spotter,
    send: &SyncSender<Heard>,
) -> Result<Ended, AskError> {
    if !program.exists() {
        return Err(AskError::Missing(program.to_owned()));
    }
    // It ends with this program: it cannot print any more.
    let mut child = Command::new(program)
        .arg("--monitor")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(AskError::Io)?;
    let ended = match child.stdout.take() {
        Some(out) => read(BufReader::new(out), spotter, send),
        None => Err(AskError::Failed),
    };
    // It may have ended already: nothing else can make these fail.
    let _ = child.kill();
    let _ = child.wait();
    ended
}

fn read(
    out: impl Read,
    spotter: &mut Spotter,
    send: &SyncSender<Heard>,
) -> Result<Ended, AskError> {
    // Another PipeWire gives the same numbers to others.
    let mut graph = Graph::default();
    let mut answered = false;
    for changes in serde_json::Deserializer::from_reader(out).into_iter::<Vec<Change>>() {
        let changes = match changes {
            Ok(changes) => changes,
            // It was stopped while it wrote.
            Err(error) if answered && error.is_eof() => break,
            Err(error) => return Err(AskError::Format(error)),
        };
        answered = true;
        graph.update(changes);
        for spotted in spotter.look(&graph, Instant::now()) {
            if send.send(Heard::Spotted(spotted)).is_err() {
                return Ok(Ended::Unheard);
            }
        }
    }
    if answered {
        Ok(Ended::AfterAnAnswer)
    } else {
        Err(AskError::Failed)
    }
}

/// Tells who is new.
#[derive(Debug)]
struct Spotter {
    finder: Finder,
    newcomers: Newcomers,
}

impl Spotter {
    fn new(finder: Finder) -> Self {
        Self {
            finder,
            newcomers: Newcomers::default(),
        }
    }

    fn look(&mut self, graph: &Graph, now: Instant) -> Vec<Spotted> {
        let users = self.finder.through_pipewire(graph);
        self.newcomers.among(users, &self.finder.judge, now)
    }
}

#[cfg(test)]
mod tests;

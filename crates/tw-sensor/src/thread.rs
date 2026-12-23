//! Ending the threads of the sources.

use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How long a stop waits for a thread in all.
const STOP_DEADLINE: Duration = Duration::from_secs(5);

/// Waits for `thread`, already told to stop, to end. A file system that does not answer must not hold the
/// whole sensor: past the deadline, the thread is left behind.
pub(crate) fn join_soon(thread: JoinHandle<()>, source: &str) {
    let deadline = Instant::now() + STOP_DEADLINE;
    while !thread.is_finished() {
        if Instant::now() >= deadline {
            tracing::warn!(source, "a file does not answer: the thread is left behind");
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    if thread.join().is_err() {
        tracing::error!(source, "the thread panicked");
    }
}

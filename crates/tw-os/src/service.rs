//! Running for as long as the machine does: systemd on Linux, the manager of services on Windows.
//!
//! systemd only needs a program that runs until a signal, with its logs on stderr. A service of Windows talks to its manager, which asks it to stop, and
//! has no stderr: its logs go to a file.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

use crate::stop::Stop;

/// A log is put aside when it gets longer than this, and the one put aside before is lost.
const LONGEST_LOG: u64 = 4 * 1024 * 1024;

/// How this program was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// By the manager of services of Windows: nobody sees stderr.
    Service,
    /// By a person, a script or systemd.
    Console,
}

/// Runs `body` until it returns: it must do so soon after it is asked to stop. Gives what it returned.
///
/// If a service of Windows ends without being asked to, the process ends at once with an error, so that its manager starts it again.
///
/// # Errors
///
/// Fails if the system does not let us know when to stop.
pub fn run<F>(body: F) -> io::Result<bool>
where
    F: FnOnce(&Stop, Way) -> bool + Send + 'static,
{
    #[cfg(windows)]
    let body = match windows::serve(body) {
        // Nobody else started us.
        Some(body) => body,
        None => return Ok(true),
    };
    let stop = Stop::listen()?;
    Ok(body(&stop, Way::Console))
}

/// Opens the log at `path`, to add to it.
///
/// # Errors
///
/// Fails if it cannot be opened, or put aside when it is long.
pub fn log_file(path: &Path) -> io::Result<File> {
    if fs::metadata(path).is_ok_and(|log| log.len() > LONGEST_LOG) {
        fs::rename(path, path.with_extension("old.log"))?;
    }
    OpenOptions::new().append(true).create(true).open(path)
}

#[cfg(windows)]
mod windows {
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread;

    use windows_services::{Command, Service};

    use super::{Stop, Way};

    /// Runs `body` as a service; gives it back if the manager of services did not start us.
    pub(super) fn serve<F>(body: F) -> Option<F>
    where
        F: FnOnce(&Stop, Way) -> bool + Send + 'static,
    {
        let held = Arc::new(Mutex::new(Some(body)));
        let take =
            |held: &Mutex<Option<F>>| held.lock().unwrap_or_else(PoisonError::into_inner).take();
        let ours = Arc::clone(&held);
        let stop = Stop::default();
        let mut running = None;
        let served = Service::new().can_stop().run(move |_, command| {
            match command {
                Command::Start => {
                    let Some(body) = take(&ours) else { return };
                    let stop = stop.clone();
                    running = Some(thread::spawn(move || {
                        let ended_well = body(&stop, Way::Service);
                        if !stop.asked() || !ended_well {
                            // The manager starts again what ends without telling it.
                            std::process::exit(1);
                        }
                    }));
                }
                Command::Stop => {
                    stop.ask();
                    if let Some(thread) = running.take() {
                        // It panicked: there is nothing left to stop.
                        let _ = thread.join();
                    }
                }
                _ => {}
            }
        });
        match served {
            Ok(()) => None,
            Err(_) => take(&held),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn started_by_hand_it_gives_what_the_body_did() {
        assert!(run(|stop, way| !stop.asked() && way == Way::Console).unwrap());
        assert!(!run(|_, _| false).unwrap());
    }

    #[test]
    fn a_long_log_is_put_aside() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.log");
        for line in ["one\n", "two\n"] {
            log_file(&path).unwrap().write_all(line.as_bytes()).unwrap();
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "one\ntwo\n");
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(LONGEST_LOG + 1)
            .unwrap();
        log_file(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        assert!(dir.path().join("x.old.log").exists());
    }
}

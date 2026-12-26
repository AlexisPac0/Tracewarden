//! One window at a time (ADR 0045).
//!
//! The first start listens on a local socket that only this user opens, before it has a window: the first one may take ten seconds. The next start
//! writes there what it was asked to show, waits for `ok`, and ends. If nobody answers, it opens a window of its own: a click must never do nothing.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use tauri::WebviewWindow;
use tauri::ipc::Channel;
use tw_cli::screen::Screen;
use tw_os::net::{UnixListener, UnixStream};

/// How long the other one may take. It only has to read a line.
const LIMIT: Duration = Duration::from_secs(2);

/// More than the longest screen.
const MAX_BYTES: u64 = 64;

/// What says that it was understood.
const OK: &[u8] = b"ok";

/// Gives `screen` to the start that came before, if there is one: `None`. Otherwise takes its place, and what to [`listen`] to.
///
/// # Errors
///
/// If it cannot listen: then each start has its window.
pub fn settle(socket: &Path, screen: Screen) -> io::Result<Option<UnixListener>> {
    if let Some(folder) = socket.parent() {
        fs::create_dir_all(folder)?;
    }
    // One at a time: of two starts at once, each would find nobody. It is free again at the end of this function, or of this program.
    let turn = File::create(socket.with_extension("lock"))?;
    turn.lock()?;
    if hand_over(socket, screen) {
        return Ok(None);
    }
    // Of a window that is closed: nobody answered.
    match fs::remove_file(socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    UnixListener::bind(socket).map(Some)
}

/// Whether someone took `screen`.
fn hand_over(socket: &Path, screen: Screen) -> bool {
    let give = || -> io::Result<bool> {
        let mut stream = UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(LIMIT))?;
        stream.set_write_timeout(Some(LIMIT))?;
        writeln!(stream, "{screen}")?;
        let mut answer = Vec::new();
        stream.take(MAX_BYTES).read_to_end(&mut answer)?;
        Ok(answer == OK)
    };
    give().unwrap_or(false)
}

/// Calls `show` each time another start hands over a screen. Never ends.
pub fn listen(listener: &UnixListener, show: impl Fn(Screen)) {
    loop {
        match listener.accept().and_then(|(stream, _)| read(stream)) {
            Ok(Some(screen)) => show(screen),
            Ok(None) => {}
            // One that left too soon, or no more room for files: not worth a busy loop.
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn read(mut stream: UnixStream) -> io::Result<Option<Screen>> {
    stream.set_read_timeout(Some(LIMIT))?;
    stream.set_write_timeout(Some(LIMIT))?;
    let mut line = Vec::new();
    BufReader::new(Read::by_ref(&mut stream).take(MAX_BYTES)).read_until(b'\n', &mut line)?;
    let screen = std::str::from_utf8(&line)
        .ok()
        .and_then(|line| line.strip_suffix('\n')?.parse().ok());
    if screen.is_some() {
        stream.write_all(OK)?;
    }
    Ok(screen)
}

/// Brings `window` in front of the others. What the desktop refuses is not worth a message.
fn to_front(window: &WebviewWindow) {
    if window.is_focused().unwrap_or(false) {
        return;
    }
    let _ = window.unminimize();
    if cfg!(unix) {
        // Wayland does not let a window come to the front by itself, but a window that appears is there.
        let _ = window.hide();
    }
    let _ = window.show();
    let _ = window.set_focus();
}

/// What the page receives: which of its screens, and which alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Wanted {
    screen: &'static str,
    alert: Option<u64>,
}

impl From<Screen> for Wanted {
    fn from(screen: Screen) -> Self {
        let (screen, alert) = match screen {
            Screen::Home => ("home", None),
            Screen::Alerts => ("alerts", None),
            Screen::Alert(number) => ("alerts", Some(number)),
            Screen::Machine => ("machine", None),
        };
        Self { screen, alert }
    }
}

/// What was asked, and who to tell: the page, and the window. Both may come after.
#[derive(Default)]
pub struct Asked(Mutex<Waiting>);

#[derive(Default)]
struct Waiting {
    screen: Option<Screen>,
    page: Option<Channel<Wanted>>,
    window: Option<WebviewWindow>,
}

impl Asked {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Shows `screen`, as soon as there is a page.
    pub fn show(&self, screen: Screen) {
        let mut waiting = self.waiting();
        let told = waiting
            .page
            .as_ref()
            .is_some_and(|page| page.send(screen.into()).is_ok());
        waiting.screen = (!told).then_some(screen);
    }

    /// Shows `screen`, in front of the other windows.
    pub fn show_in_front(&self, screen: Screen) {
        self.show(screen);
        // One that is not there yet will come in front.
        let window = self.waiting().window.clone();
        if let Some(window) = window {
            to_front(&window);
        }
    }

    /// There is a window now.
    pub fn has(&self, window: WebviewWindow) {
        self.waiting().window = Some(window);
    }

    /// Tells `page` from now on, and at once what it was not there for.
    pub fn follow(&self, page: Channel<Wanted>) {
        let screen = {
            let mut waiting = self.waiting();
            waiting.page = Some(page);
            waiting.screen.take()
        };
        if let Some(screen) = screen {
            self.show(screen);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a panic fails the test")]

    use std::net::Shutdown;
    use std::sync::{Arc, mpsc};
    use std::time::Instant;

    use tauri::ipc::InvokeResponseBody;

    use super::*;

    /// A first start at `socket`, and what it is asked to show.
    fn open(socket: &Path) -> mpsc::Receiver<Screen> {
        let listener = settle(socket, Screen::Home).unwrap().unwrap();
        let (send, asked) = mpsc::channel();
        thread::spawn(move || listen(&listener, |screen| send.send(screen).unwrap()));
        asked
    }

    #[test]
    fn the_second_start_hands_over_what_it_was_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        // Its folder is made when it is not there.
        let socket = dir.path().join("Tracewarden").join("window.sock");
        let asked = open(&socket);
        for screen in [Screen::Home, Screen::Alert(u64::MAX), Screen::Machine] {
            assert!(settle(&socket, screen).unwrap().is_none());
            assert_eq!(asked.recv_timeout(LIMIT).unwrap(), screen);
        }
    }

    #[test]
    fn of_many_starts_at_once_one_has_a_window() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("window.sock");
        let starts: Vec<_> = (0..12)
            .map(|number| {
                let socket = socket.clone();
                thread::spawn(move || {
                    let listener = settle(&socket, Screen::Alert(number)).unwrap();
                    let is_first = listener.is_some();
                    if let Some(listener) = listener {
                        thread::spawn(move || listen(&listener, |_| {}));
                    }
                    is_first
                })
            })
            .collect();
        let firsts = starts.into_iter().filter_map(|start| start.join().ok());
        assert_eq!(firsts.filter(|is_first| *is_first).count(), 1);
    }

    #[test]
    fn what_a_closed_window_left_is_no_obstacle() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("window.sock");
        drop(settle(&socket, Screen::Home).unwrap().unwrap());
        assert!(socket.symlink_metadata().is_ok());
        let asked = open(&socket);
        assert!(settle(&socket, Screen::Alerts).unwrap().is_none());
        assert_eq!(asked.recv_timeout(LIMIT).unwrap(), Screen::Alerts);
    }

    #[test]
    fn what_is_not_a_screen_is_refused_and_the_window_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("window.sock");
        let asked = open(&socket);
        for bytes in [&b"x\n"[..], b"\n", b"\xff\n", b"alerts", &[b'a'; 1000]] {
            let mut stream = UnixStream::connect(&socket).unwrap();
            stream.set_read_timeout(Some(LIMIT)).unwrap();
            stream.write_all(bytes).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            let mut answer = Vec::new();
            // It may close on what it did not read.
            let _ = stream.read_to_end(&mut answer);
            assert!(answer.is_empty(), "{bytes:?}");
        }
        assert!(hand_over(&socket, Screen::Alerts));
        assert_eq!(asked.recv_timeout(LIMIT).unwrap(), Screen::Alerts);
        assert!(asked.try_recv().is_err());
    }

    #[test]
    fn a_window_that_does_not_answer_is_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("window.sock");
        let _silent = settle(&socket, Screen::Home).unwrap().unwrap();
        let since = Instant::now();
        assert!(settle(&socket, Screen::Home).unwrap().is_some());
        assert!(since.elapsed() < LIMIT * 2);
    }

    #[test]
    fn the_page_is_told_even_if_it_comes_after() {
        let told = Arc::new(Mutex::new(Vec::new()));
        let page = || {
            let told = Arc::clone(&told);
            Channel::new(move |body| {
                let InvokeResponseBody::Json(text) = body else {
                    panic!("not text");
                };
                told.lock().unwrap().push(text);
                Ok(())
            })
        };
        let asked = Asked::default();
        asked.show(Screen::Home);
        asked.show(Screen::Alert(12));
        asked.follow(page());
        asked.show(Screen::Machine);
        asked.follow(page());
        assert_eq!(
            *told.lock().unwrap(),
            [
                r#"{"screen":"alerts","alert":12}"#,
                r#"{"screen":"machine","alert":null}"#,
            ]
        );
    }
}

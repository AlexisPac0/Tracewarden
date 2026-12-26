//! One window at a time (ADR 0045).
//!
//! The first start listens on a local socket that only this user opens. The next one writes there what it was asked to show, waits for `ok`, and
//! ends. If nobody answers, it opens a window of its own: a click must never do nothing.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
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

/// Gives `screen` to the window that is already open. Whether there was one.
pub fn hand_over(socket: &Path, screen: Screen) -> bool {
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

/// Calls `show` each time another start hands over a screen. Only returns if it cannot listen: then each start has its window.
pub fn listen(socket: &Path, show: impl Fn(Screen)) -> io::Result<()> {
    if let Some(folder) = socket.parent() {
        fs::create_dir_all(folder)?;
    }
    // Of a window that is closed: nobody answered.
    match fs::remove_file(socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = UnixListener::bind(socket)?;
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
pub fn to_front(window: &WebviewWindow) {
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

/// What was asked, and the page to tell. The page may come after.
#[derive(Default)]
pub struct Asked(Mutex<Waiting>);

#[derive(Default)]
struct Waiting {
    screen: Option<Screen>,
    page: Option<Channel<Wanted>>,
}

impl Asked {
    /// Shows `screen`, as soon as there is a page.
    pub fn show(&self, screen: Screen) {
        let mut waiting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let told = waiting
            .page
            .as_ref()
            .is_some_and(|page| page.send(screen.into()).is_ok());
        waiting.screen = (!told).then_some(screen);
    }

    /// Tells `page` from now on, and at once what it was not there for.
    pub fn follow(&self, page: Channel<Wanted>) {
        let screen = {
            let mut waiting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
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

    /// A window that is open at `socket`, and what it was asked to show.
    fn open(socket: &Path) -> mpsc::Receiver<Screen> {
        let (send, asked) = mpsc::channel();
        let path = socket.to_path_buf();
        thread::spawn(move || listen(&path, |screen| send.send(screen).unwrap()));
        let since = Instant::now();
        while UnixStream::connect(socket).is_err() {
            assert!(since.elapsed() < LIMIT, "nobody listens");
            thread::sleep(Duration::from_millis(5));
        }
        asked
    }

    #[test]
    fn the_second_start_hands_over_what_it_was_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        // Its folder is made when it is not there.
        let socket = dir.path().join("Tracewarden").join("window.sock");
        assert!(!hand_over(&socket, Screen::Home));
        let asked = open(&socket);
        for screen in [Screen::Home, Screen::Alert(u64::MAX), Screen::Machine] {
            assert!(hand_over(&socket, screen));
            assert_eq!(asked.recv_timeout(LIMIT).unwrap(), screen);
        }
    }

    #[test]
    fn what_a_closed_window_left_is_no_obstacle() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("window.sock");
        drop(UnixListener::bind(&socket).unwrap());
        assert!(socket.symlink_metadata().is_ok());
        assert!(!hand_over(&socket, Screen::Home));
        let asked = open(&socket);
        assert!(hand_over(&socket, Screen::Alerts));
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
        let _silent = UnixListener::bind(&socket).unwrap();
        let since = Instant::now();
        assert!(!hand_over(&socket, Screen::Home));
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

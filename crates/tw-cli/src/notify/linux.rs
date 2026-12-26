//! Notifications through `notify-send`.
//!
//! In the text, `&`, `<` and `>` are escaped, which desktops read as markup, then `\`, which `notify-send` reads as the start of an escape: a username
//! holding `\377` would otherwise make it fail, and hide its own alert.
//!
//! When there is something to open, `notify-send` stays there until the notification is clicked or closed, and prints what was clicked. It does not
//! say which application it speaks for (`desktop-entry`), though the desktop would then open it without us: GNOME takes away what an application
//! showed as soon as the program that asked for it ends.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;

use super::{DEADLINE, Notification, NotifyError};
use crate::screen::{self, Screen};

/// The program that shows a notification: a full path, never looked up.
pub const PROGRAM: &str = "/usr/bin/notify-send";

/// The icon of Tracewarden, which comes with the application: that is a package of its own.
const ICON: &str = "/usr/share/icons/hicolor/scalable/apps/tracewarden.svg";

/// The application.
const APP: &str = "/usr/bin/tracewarden-app";

/// What starts a program apart from this one: otherwise the application would end with the service that sends the notifications.
const LAUNCHER: &str = "/usr/bin/systemd-run";

/// Its name in messages.
pub(super) const NAME: &str = "notify-send";

/// What to say when it is not there.
pub(super) const MISSING: &str =
    "is missing: install libnotify (Fedora) or libnotify-bin (Debian, Ubuntu)";

/// Most notifications that wait for a click. Each one is a program that runs, for as long as it is in the list of the desktop. The oldest stay
/// there, and a click on them does nothing.
pub const MAX_WAITING: usize = 10;

/// What `notify-send` prints when the notification itself is clicked. Desktops show no button for it.
const CLICKED: &str = "default";

/// What a notification can use here.
#[derive(Debug, Default)]
pub struct Desktop {
    icon: bool,
    opener: Option<Opener>,
    /// Whether this `notify-send` is too old to wait for a click.
    too_old: bool,
    waiting: VecDeque<Child>,
}

impl Desktop {
    /// The one of this system, with what is installed now.
    pub(super) fn of_this_system() -> Self {
        let mut desktop = Self::with_application(APP.into(), LAUNCHER.into());
        desktop.icon = Path::new(ICON).exists();
        desktop
    }

    /// One where a click opens `application` through `launcher`, normally `systemd-run`.
    #[must_use]
    pub fn with_application(application: PathBuf, launcher: PathBuf) -> Self {
        let mut desktop = Self::default();
        desktop.opener = Some(Opener {
            application,
            launcher,
        });
        desktop
    }

    pub(super) fn show(
        &mut self,
        program: &Path,
        notification: &Notification,
        open: &str,
    ) -> Result<(), NotifyError> {
        self.waiting
            .retain_mut(|child| matches!(child.try_wait(), Ok(None)));
        let mut command = Command::new(program);
        // Asked each time: it may be installed later.
        let opener = self
            .opener
            .as_ref()
            .filter(|opener| !self.too_old && opener.application.exists());
        let Some(opener) = opener else {
            command.args(notification.arguments(self.icon));
            return super::run_to_the_end(command);
        };
        command
            .arg("--print-id")
            .arg(format!("--action={CLICKED}={open}"))
            .args(notification.arguments(self.icon));
        match show_and_wait(command, opener.clone(), notification.screen) {
            Ok(child) => {
                self.waiting.push_back(child);
                if self.waiting.len() > MAX_WAITING {
                    self.waiting.pop_front().as_mut().map(super::end);
                }
                Ok(())
            }
            Err(NotifyError::Failed) => {
                let mut command = Command::new(program);
                command.args(notification.arguments(self.icon));
                super::run_to_the_end(command)?;
                // Only that was wrong with it.
                self.too_old = true;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        self.waiting.iter_mut().for_each(super::end);
    }
}

/// Runs `command`, which prints the number of the notification once it is shown, then [`CLICKED`] if it is. It is still running.
fn show_and_wait(
    mut command: Command,
    opener: Opener,
    screen: Screen,
) -> Result<Child, NotifyError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(NotifyError::Io)?;
    let (tell, told) = mpsc::channel();
    let output = child.stdout.take();
    let listener = thread::Builder::new().spawn(move || {
        if output.is_some_and(|output| is_clicked(output, &tell)) {
            opener.open(screen);
        }
    });
    let error = match (listener, told.recv_timeout(DEADLINE)) {
        (Ok(_), Ok(())) => return Ok(child),
        (Err(error), _) => NotifyError::Io(error),
        (_, Err(RecvTimeoutError::Timeout)) => NotifyError::TimedOut,
        // It ended without a word.
        (_, Err(RecvTimeoutError::Disconnected)) => NotifyError::Failed,
    };
    super::end(&mut child);
    Err(error)
}

/// Reads until the end. Says when the notification is shown; whether it was clicked.
fn is_clicked(output: ChildStdout, shown: &Sender<()>) -> bool {
    let mut lines = BufReader::new(output).lines().map_while(Result::ok);
    let has_number = lines
        .next()
        .is_some_and(|line| line.trim().parse::<u32>().is_ok());
    // Whoever waits for it may have given up.
    has_number && shown.send(()).is_ok() && lines.any(|line| line.trim() == CLICKED)
}

/// What opens the application.
#[derive(Debug, Clone)]
struct Opener {
    application: PathBuf,
    launcher: PathBuf,
}

impl Opener {
    /// Opens it on `screen`. May only return once its window is closed.
    fn open(&self, screen: Screen) {
        let mut apart = Command::new(&self.launcher);
        apart
            .args(["--user", "--collect", "--quiet", "--slice=app.slice", "--"])
            .arg(&self.application);
        // A desktop without systemd is one where we were started by hand.
        let itself = Command::new(&self.application);
        for mut command in [apart, itself] {
            let status = command
                .args([screen::OPTION, &screen.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if status.is_ok_and(|status| status.success()) {
                break;
            }
        }
    }
}

impl Notification {
    /// The arguments of `notify-send`, with the icon of Tracewarden or, without `icon`, one that every desktop has.
    #[must_use]
    pub fn arguments(&self, icon: bool) -> Vec<OsString> {
        let icon = if icon { "tracewarden" } else { "security-high" };
        vec![
            "--app-name=Tracewarden".into(),
            format!("--icon={icon}").into(),
            format!("--urgency={}", self.urgency.as_str()).into(),
            // What follows is text, even if it starts with a dash.
            "--".into(),
            self.summary.clone().into(),
            escape_body(&self.body).into(),
        ]
    }
}

/// `body` as `notify-send` needs it to show these very characters.
fn escape_body(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + 16);
    for c in body.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

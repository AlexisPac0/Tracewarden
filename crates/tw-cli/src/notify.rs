//! Desktop notifications for `tracewarden watch --notify` (TW-UI-003).
//!
//! It runs in the user's session, not in `tw-core`: the daemon is another user, without a desktop,
//! and must stay so. Each notification is one run of `notify-send`, which GNOME, KDE and others
//! understand.
//!
//! An alert holds text an attacker chose, such as a username. It is escaped three times over:
//! control characters as everywhere, then `&`, `<` and `>`, which desktops read as markup, then
//! `\`, which `notify-send` reads as the start of an escape: a username holding `\377` would
//! otherwise make it fail, and hide its own alert.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tw_schema::alert::Severity;

use crate::capture;
use crate::status;
use crate::watch::{self, News};

/// The program that shows a notification: a full path, never looked up.
pub const PROGRAM: &str = "/usr/bin/notify-send";

/// Most notifications in [`PERIOD`]. Past that, alerts are counted and told together: a desktop
/// covered in notifications hides the one that matters.
pub const MAX_PER_PERIOD: u32 = 5;

/// See [`MAX_PER_PERIOD`].
pub const PERIOD: Duration = Duration::from_secs(60);

/// How long `notify-send` may take: it waits for the desktop to answer.
const DEADLINE: Duration = Duration::from_secs(5);

/// How insistent a notification is, in the words of the desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Urgency {
    /// Shown quietly.
    Low,
    /// Shown for a few seconds.
    Normal,
    /// Stays until dismissed, even over a full-screen window.
    Critical,
}

impl Urgency {
    fn of(severity: Option<Severity>) -> Self {
        match severity {
            Some(Severity::Info | Severity::Low) => Self::Low,
            Some(Severity::Medium) => Self::Normal,
            // Unknown: a severity added later must not be missed.
            Some(Severity::High | Severity::Critical) | None => Self::Critical,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::Critical => "critical",
        }
    }
}

/// A notification: text that is safe to print, not yet escaped for `notify-send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// Its first line.
    pub summary: String,
    /// The rest.
    pub body: String,
    /// How insistent it is.
    pub urgency: Urgency,
}

impl Notification {
    /// What to show for `news`; `None` if it is not worth interrupting anyone.
    #[must_use]
    pub fn of(news: &News) -> Option<Self> {
        match news {
            // A session without PipeWire is not worth a notification at each login: it is in the log.
            News::Started { .. } | News::Deaf(_) => None,
            News::Alert(alert) => Some(Self {
                summary: status::escape(&alert.title),
                body: format!(
                    "{}\n{} · tracewarden learn {}",
                    status::alert_detail(alert),
                    status::escape(&alert.severity),
                    status::escape(&alert.feature)
                ),
                urgency: Urgency::of(watch::severity(alert)),
            }),
            News::Spotted(spotted) => Some(Self {
                summary: status::escape(&spotted.title),
                body: format!(
                    "{}\n{} · tracewarden learn {}",
                    capture::detail(&spotted.user),
                    spotted.severity,
                    status::escape(&spotted.feature)
                ),
                urgency: Urgency::of(Some(spotted.severity)),
            }),
            News::Missed(count) => Some(Self::more(*count)),
            News::Silent(reason) => Some(Self {
                summary: "Tracewarden is not watching any more".to_owned(),
                body: reason.clone(),
                urgency: Urgency::Critical,
            }),
            News::Back => Some(Self {
                summary: "Tracewarden is watching again".to_owned(),
                body: String::new(),
                urgency: Urgency::Low,
            }),
        }
    }

    fn more(count: u64) -> Self {
        Self {
            summary: status::plural(count, "more alert", "more alerts"),
            body: "Too many at once to show each: see tracewarden status".to_owned(),
            urgency: Urgency::Critical,
        }
    }

    /// The arguments of `notify-send`.
    #[must_use]
    pub fn arguments(&self) -> Vec<OsString> {
        vec![
            "--app-name=Tracewarden".into(),
            "--icon=security-high".into(),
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

/// Why a notification was not shown.
#[derive(Debug)]
#[non_exhaustive]
pub enum NotifyError {
    /// `notify-send` is not installed.
    Missing(PathBuf),
    /// It could not be run.
    Io(io::Error),
    /// It failed: usually no desktop session.
    Failed,
    /// It did not end in time.
    TimedOut,
}

impl fmt::Display for NotifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(program) => write!(
                f,
                "{} is missing: install libnotify (Fedora) or libnotify-bin (Debian, Ubuntu)",
                program.display()
            ),
            Self::Io(error) => write!(f, "cannot run notify-send: {error}"),
            Self::Failed => f.write_str("notify-send failed: is this a desktop session?"),
            Self::TimedOut => f.write_str("the desktop did not answer notify-send"),
        }
    }
}

impl std::error::Error for NotifyError {}

/// Shows notifications, not too many at once.
#[derive(Debug)]
pub struct Notifier {
    program: PathBuf,
    period_start: Option<Instant>,
    shown: u32,
    held_back: u64,
}

impl Notifier {
    /// A notifier that runs `program`, normally [`PROGRAM`].
    ///
    /// # Errors
    ///
    /// If it is not installed.
    pub fn new(program: PathBuf) -> Result<Self, NotifyError> {
        if !program.exists() {
            return Err(NotifyError::Missing(program));
        }
        Ok(Self {
            program,
            period_start: None,
            shown: 0,
            held_back: 0,
        })
    }

    /// Shows what is worth it in `news`, and what was held back once there is room again. Call it
    /// regularly, with nothing if there is no news; `now` never goes back.
    ///
    /// # Errors
    ///
    /// The last failure, if any: the others are shown all the same.
    pub fn show(&mut self, news: &[News], now: Instant) -> Result<(), NotifyError> {
        let mut result = Ok(());
        if self
            .period_start
            .is_none_or(|start| now.duration_since(start) >= PERIOD)
        {
            self.period_start = Some(now);
            self.shown = 0;
            if self.held_back > 0 {
                self.shown = 1;
                let more = Notification::more(std::mem::take(&mut self.held_back));
                result = result.and(self.run(&more));
            }
        }
        for item in news {
            let Some(notification) = Notification::of(item) else {
                continue;
            };
            // Whether anyone watches is said whatever happens: at most twice in 10 seconds.
            let always = matches!(item, News::Silent(_) | News::Back);
            if !always && self.shown >= MAX_PER_PERIOD {
                self.held_back = self.held_back.saturating_add(match item {
                    News::Missed(count) => *count,
                    _ => 1,
                });
                continue;
            }
            self.shown += 1;
            result = result.and(self.run(&notification));
        }
        result
    }

    fn run(&self, notification: &Notification) -> Result<(), NotifyError> {
        let mut child = Command::new(&self.program)
            .args(notification.arguments())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(NotifyError::Io)?;
        let deadline = Instant::now() + DEADLINE;
        loop {
            match child.try_wait().map_err(NotifyError::Io)? {
                Some(status) if status.success() => return Ok(()),
                Some(_) => return Err(NotifyError::Failed),
                None if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                None => {
                    // It may have ended just now: nothing else can make these fail.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(NotifyError::TimedOut);
                }
            }
        }
    }
}

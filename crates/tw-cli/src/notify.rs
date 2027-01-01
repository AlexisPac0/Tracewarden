//! Desktop notifications for `tracewarden watch --notify` (TW-UI-003).
//!
//! It runs in the user's session, not in `tw-core`: the daemon is another user, without a desktop,
//! and must stay so. Each notification is one run of a program of the system: `notify-send` on Linux, which GNOME, KDE and others
//! understand, and PowerShell on Windows.
//!
//! It says what happened and what to do, in the language of the session ([`crate::words`]). A click opens the application on it, if it is
//! installed (ADR 0045).
//!
//! An alert holds text an attacker chose, such as a username. Characters that cannot be seen are replaced; what the program could read as
//! something else than text is escaped, or given in a way that it does not read (`notify/linux.rs`, `notify/windows.rs`).

#[cfg_attr(unix, path = "notify/linux.rs")]
#[cfg_attr(windows, path = "notify/windows.rs")]
mod system;

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tw_schema::alert::Severity;

use crate::screen::Screen;
use crate::watch::{self, News};
use crate::words::{Told, Words};

#[cfg(unix)]
pub use system::MAX_WAITING;
pub use system::{Desktop, PROGRAM};

/// Most notifications in [`PERIOD`], and as many more for what is serious: small ones must not take its place. Past that, alerts are counted
/// and told together: a desktop covered in notifications hides the one that matters.
pub const MAX_PER_PERIOD: u32 = 5;

/// See [`MAX_PER_PERIOD`].
pub const PERIOD: Duration = Duration::from_secs(60);

/// How long the program may take: it waits for the desktop to answer, and PowerShell is slow to start.
const DEADLINE: Duration = Duration::from_secs(if cfg!(windows) { 20 } else { 5 });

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
    /// What the application shows when someone clicks on it.
    pub screen: Screen,
}

impl Notification {
    /// What to show for `news`, in these `words`; `None` if it is not worth interrupting anyone.
    #[must_use]
    pub fn of(news: &News, words: &Words) -> Option<Self> {
        Self::of_several(news, 0, words)
    }

    /// The same, when `others` alerts of the same kind came with it.
    fn of_several(news: &News, others: u64, words: &Words) -> Option<Self> {
        let notice = &words.notice;
        match news {
            // A session without PipeWire is not worth a notification at each login: it is in the log.
            News::Started { .. } | News::Deaf(_) => None,
            News::Alert(alert) => {
                let urgency = Urgency::of(watch::severity(alert));
                let screen = Screen::Alert(alert.seq);
                Some(Self::new(words.alerts(alert, others), urgency, screen))
            }
            News::Spotted(spotted) => {
                let urgency = Urgency::of(Some(spotted.severity));
                // It is not in the journal: there is nothing else to show.
                let screen = Screen::Machine;
                Some(Self::new(words.spotted(spotted), urgency, screen))
            }
            News::Packages(bad) => {
                let told = words.packages(bad);
                Some(Self::new(told, Urgency::Critical, Screen::Machine))
            }
            News::Missed(count) => Some(Self::more(*count, words)),
            News::Silent { refused, .. } => {
                let (title, body) = if *refused {
                    (&notice.refused, &notice.refused_body)
                } else {
                    (&notice.silent, &notice.silent_body)
                };
                Some(Self {
                    summary: title.clone(),
                    body: body.clone(),
                    urgency: Urgency::Critical,
                    screen: Screen::Home,
                })
            }
            News::Back => Some(Self {
                summary: notice.back.clone(),
                body: String::new(),
                urgency: Urgency::Low,
                screen: Screen::Home,
            }),
        }
    }

    fn new(told: Told, urgency: Urgency, screen: Screen) -> Self {
        Self {
            summary: told.title,
            body: told.body,
            urgency,
            screen,
        }
    }

    fn more(count: u64, words: &Words) -> Self {
        Self {
            summary: words.more(count),
            body: words.notice.more_body.clone(),
            urgency: Urgency::Critical,
            screen: Screen::Alerts,
        }
    }
}

/// Why a notification was not shown.
#[derive(Debug)]
#[non_exhaustive]
pub enum NotifyError {
    /// The program that shows them is not there.
    Missing(PathBuf),
    /// What to say could not be read.
    Words(serde_json::Error),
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
            Self::Missing(program) => write!(f, "{} {}", program.display(), system::MISSING),
            Self::Words(error) => write!(f, "the words of the notifications: {error}"),
            Self::Io(error) => write!(f, "cannot run {}: {error}", system::NAME),
            Self::Failed => write!(f, "{} failed: is this a desktop session?", system::NAME),
            Self::TimedOut => write!(f, "the desktop did not answer {}", system::NAME),
        }
    }
}

impl std::error::Error for NotifyError {}

/// Shows notifications, not too many at once.
#[derive(Debug)]
pub struct Notifier {
    program: PathBuf,
    desktop: Desktop,
    words: Words,
    period_start: Option<Instant>,
    /// How many were shown in this period: small ones, then serious ones.
    shown: [u32; 2],
    held_back: u64,
}

impl Notifier {
    /// A notifier that runs [`PROGRAM`], in the language of this session.
    ///
    /// # Errors
    ///
    /// If it is not installed.
    pub fn of_this_system() -> Result<Self, NotifyError> {
        let words = Words::of_this_session().map_err(NotifyError::Words)?;
        Self::new(PathBuf::from(PROGRAM), words, Desktop::of_this_system())
    }

    /// A notifier that runs `program`, normally [`PROGRAM`], and speaks with these `words` on this `desktop`.
    ///
    /// # Errors
    ///
    /// If it is not installed.
    pub fn new(program: PathBuf, words: Words, desktop: Desktop) -> Result<Self, NotifyError> {
        if !program.exists() {
            return Err(NotifyError::Missing(program));
        }
        Ok(Self {
            program,
            desktop,
            words,
            period_start: None,
            shown: [0; 2],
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
            self.shown = [0; 2];
            if self.held_back > 0 {
                self.shown[0] = 1;
                let more = Notification::more(std::mem::take(&mut self.held_back), &self.words);
                result = result.and(self.run(&more));
            }
        }
        for (item, others) in together(news) {
            let Some(notification) = Notification::of_several(item, others, &self.words) else {
                continue;
            };
            let serious = !matches!(item, News::Missed(_));
            let serious = usize::from(serious && notification.urgency == Urgency::Critical);
            // Whether anyone watches is said whatever happens: at most twice in 10 seconds.
            let always = matches!(item, News::Silent { .. } | News::Back);
            if !always && self.shown[serious] >= MAX_PER_PERIOD {
                self.held_back = self.held_back.saturating_add(match item {
                    News::Missed(count) => *count,
                    _ => 1 + others,
                });
                continue;
            }
            self.shown[serious] += 1;
            result = result.and(self.run(&notification));
        }
        result
    }

    fn run(&mut self, notification: &Notification) -> Result<(), NotifyError> {
        self.desktop
            .show(&self.program, notification, &self.words.notice.open)
    }
}

/// Runs a program that ends once the notification is shown.
fn run_to_the_end(mut command: Command) -> Result<(), NotifyError> {
    let mut child = command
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
                end(&mut child);
                return Err(NotifyError::TimedOut);
            }
        }
    }
}

/// Ends `child`. It may have ended just now: nothing else can make these fail.
fn end(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// `news`, where alerts of the same kind are one: the first, with how many others came with it. One act often raises several, such as an
/// account that is added, which changes three files.
fn together(news: &[News]) -> Vec<(&News, u64)> {
    let mut out: Vec<(&News, u64)> = Vec::new();
    for item in news {
        let same = |known: &&mut (&News, u64)| match (known.0, item) {
            (News::Alert(known), News::Alert(alert)) => {
                (&known.feature, &known.title, &known.severity)
                    == (&alert.feature, &alert.title, &alert.severity)
            }
            _ => false,
        };
        match out.iter_mut().find(same) {
            Some((_, others)) => *others += 1,
            None => out.push((item, 0)),
        }
    }
    out
}

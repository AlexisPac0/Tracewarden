//! What is watched from the session of the user, besides the alerts of `tw-core`: who films and who listens (ADR 0023), and the packages that are now known as malicious,
//! for whoever asked for it (ADR 0070).

#[cfg_attr(unix, path = "session/linux.rs")]
#[cfg_attr(windows, path = "session/windows.rs")]
mod system;

use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use tw_schema::alert::Severity;

use crate::notify::Notifier;
use crate::packages::daily::Daily;
use crate::status;
use crate::watch::{self, News, Watcher};
use system::Session;

/// Shows each alert, from now on, on stdout and as a notification if `notify`. `write` writes to stdout. Only ends when it cannot go on.
pub fn run(
    socket: &Path,
    least: Severity,
    notify: bool,
    write: impl Fn(&str) -> io::Result<()>,
) -> io::Result<ExitCode> {
    let mut notifier = match notify.then(Notifier::of_this_system).transpose() {
        Ok(notifier) => notifier,
        Err(error) => {
            eprintln!("tracewarden: {error}");
            return Ok(ExitCode::FAILURE);
        }
    };
    let mut watcher = Watcher::default();
    let mut answer = status::fetch(socket);
    if let (Err(error), None) = (&answer, &notifier) {
        eprintln!("tracewarden: {error}");
        return Ok(ExitCode::FAILURE);
    }
    let mut can_notify = true;
    let (mut session, mut early) = Session::start();
    // Only where its notifications are seen.
    let daily = notify.then(Daily::start).transpose()?;
    loop {
        let mut news = watcher.look(&answer);
        news.append(&mut early);
        news.extend(session.heard());
        news.extend(daily.iter().flat_map(Daily::heard).map(News::Packages));
        news.retain(|news| news.is_at_least(least));
        for item in &news {
            // Not an alert: whoever reads those has no use for it.
            if matches!(item, News::Deaf(_)) {
                eprint!("tracewarden: {}", watch::render(item));
                continue;
            }
            write(&watch::render(item))?;
        }
        if let Some(notifier) = &mut notifier {
            let shown = notifier.show(&news, Instant::now());
            // Once per failure, not once per alert.
            if let (Err(error), true) = (&shown, can_notify) {
                eprintln!("tracewarden: {error}");
            }
            if !news.is_empty() {
                can_notify = shown.is_ok();
            }
        }
        std::thread::sleep(watch::INTERVAL);
        answer = status::fetch(socket);
    }
}

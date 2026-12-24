//! Notifications through `notify-send`.
//!
//! In the text, `&`, `<` and `>` are escaped, which desktops read as markup, then `\`, which `notify-send` reads as the start of an escape: a username
//! holding `\377` would otherwise make it fail, and hide its own alert.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use super::Notification;

/// The program that shows a notification: a full path, never looked up.
pub const PROGRAM: &str = "/usr/bin/notify-send";

/// Its name in messages.
pub(super) const NAME: &str = "notify-send";

/// What to say when it is not there.
pub(super) const MISSING: &str =
    "is missing: install libnotify (Fedora) or libnotify-bin (Debian, Ubuntu)";

pub(super) fn command(program: &Path, notification: &Notification) -> Command {
    let mut command = Command::new(program);
    command.args(notification.arguments());
    command
}

impl Notification {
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

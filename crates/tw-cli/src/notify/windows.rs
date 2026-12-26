//! Notifications of Windows, that PowerShell can show without a line of unsafe code here.
//!
//! The script never changes. The text goes in variables of its environment, and into the notification as text: nothing reads it as a command or as
//! markup.

use std::path::Path;

use tw_os::tools;

use super::{Notification, NotifyError};
use crate::screen::SCHEME;

/// The program that shows a notification: a full path, never looked up.
pub const PROGRAM: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

/// Its name in messages.
pub(super) const NAME: &str = "PowerShell";

/// What to say when it is not there.
pub(super) const MISSING: &str = "is missing: it comes with Windows";

/// The name with which the installation made us known to Windows, which shows nothing of an unknown one. With the application, it also made known what
/// opens our addresses: a click gives one to it.
const SCRIPT: &str = "\
$ErrorActionPreference = 'Stop'
$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$manager = [Windows.UI.Notifications.ToastNotificationManager]
$xml = $manager::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$lines = $xml.GetElementsByTagName('text')
$null = $lines.Item(0).AppendChild($xml.CreateTextNode($env:TW_SUMMARY))
$null = $lines.Item(1).AppendChild($xml.CreateTextNode($env:TW_BODY))
$root = $xml.GetElementsByTagName('toast').Item(0)
if ($env:TW_URGENCY -eq 'critical') { $root.SetAttribute('duration', 'long') }
if (Test-Path 'Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\tracewarden') {
    $root.SetAttribute('activationType', 'protocol')
    $root.SetAttribute('launch', $env:TW_OPEN)
}
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
if ($env:TW_URGENCY -eq 'low') { $toast.SuppressPopup = $true }
$manager::CreateToastNotifier('Tracewarden').Show($toast)
";

/// What a notification can use here: Windows knows the rest from the installation.
#[derive(Debug, Default)]
pub struct Desktop {}

impl Desktop {
    /// The one of this system.
    pub(super) fn of_this_system() -> Self {
        Self {}
    }

    pub(super) fn show(
        &mut self,
        program: &Path,
        notification: &Notification,
        _: &str,
    ) -> Result<(), NotifyError> {
        let mut command = tools::command_at(program);
        command
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
            .arg(SCRIPT)
            .env("TW_SUMMARY", &notification.summary)
            .env("TW_BODY", &notification.body)
            .env("TW_URGENCY", notification.urgency.as_str())
            .env("TW_OPEN", format!("{SCHEME}{}", notification.screen));
        super::run_to_the_end(command)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Notifier, Urgency};
    use super::*;
    use crate::screen::Screen;

    #[test]
    fn a_notification_is_accepted_whatever_is_in_it() {
        assert!(!SCRIPT.contains('"'), "it is an argument");
        let mut notifier = Notifier::of_this_system().unwrap();
        for urgency in [Urgency::Low, Urgency::Critical] {
            let hostile = Notification {
                summary: "$(exit 3) « é »".to_owned(),
                body: "'; exit 3 # \" <b>&amp;</b>\né".to_owned(),
                urgency,
                screen: Screen::Alert(12),
            };
            notifier.run(&hostile).unwrap();
        }
    }
}

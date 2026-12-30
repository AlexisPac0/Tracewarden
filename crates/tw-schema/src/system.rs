//! System events (`tw.event/2`): something about the system itself was changed or tried, as its own log tells it (ADR 0032).
//!
//! `tw-core` builds them from the event log of Windows, and on Linux from the commands that turn the firewall off (ADR 0054) or run what they just fetched (ADR 0059). `tw-sensor` builds those about
//! what stands between this machine and the web (ADR 0060). Who did it is only a name, and not always there: a log rarely says which process
//! asked, so there is no actor.

use crate::wire::Version;
use crate::{CutText, FilePath, UserName};

/// Something that was changed or tried on the system.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SystemChange {
    /// What it is.
    pub what: Trace,
    /// The name of the service, the task, the account, the log or the malware, or what the antivirus no longer looks at.
    pub name: Option<SystemName>,
    /// The program that did it, or that will run.
    pub exe: Option<FilePath>,
    /// The process that did it, when it is known to still be at it: a command that runs. Never 0. Since `tw.event/4`.
    pub pid: Option<u32>,
    /// What it was asked to do. Someone else chose it.
    pub command: Option<CommandLine>,
    /// Who did it, as the log names them.
    pub user: Option<UserName>,
    /// Whether it looks like what an intruder does. A service that a game installs does not.
    pub is_suspicious: bool,
}

/// The name of something of the system: at most 512 bytes kept.
pub type SystemName = CutText<512>;

/// A whole command, as one text: at most 4 KiB kept.
pub type CommandLine = CutText<4096>;

/// What was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trace {
    /// The passwords of a session were read from memory, or the accounts were copied.
    PasswordsDumped,
    /// The copies that Windows keeps of the files were deleted: what a ransomware does first.
    BackupsDeleted,
    /// The antivirus was turned off.
    AntivirusOff,
    /// The antivirus was told to look away.
    AntivirusWeakened,
    /// The firewall was turned off.
    FirewallOff,
    /// The firewall was told to let everyone in.
    FirewallWeakened,
    /// A certificate that can vouch for any site was added to those that the machine, or someone, trusts.
    CertificateTrusted,
    /// The web goes through another machine, or through a program of this one.
    ProxySet,
    /// A file was told where a site is, or that it is nowhere.
    SiteDiverted,
    /// Another machine was chosen to say where sites are.
    DnsSet,
    /// The antivirus found something.
    MalwareFound,
    /// A log was emptied.
    LogCleared,
    /// Someone ran a command that hides what it does, or that asks to prove one is no robot: pages have people paste such commands.
    PastedCommand,
    /// A program fetched something from the Internet and ran it at once.
    DownloadAndRun,
    /// A document opened a command line.
    ShellFromDocument,
    /// Someone had a script fetched from the Internet and run at once, as many tools are installed.
    FetchedAndRun,
    /// A command was hidden in a code.
    EncodedCommand,
    /// A service was installed: it starts with the machine.
    ServiceInstalled,
    /// A task was planned: it starts by itself.
    TaskCreated,
    /// Something was added to what starts when a session opens.
    StartsAtLogin,
    /// An account was made.
    AccountCreated,
    /// An account became an administrator.
    AdministratorAdded,
}

impl Trace {
    /// Every trace, the most serious first: a command with several has the first of them.
    pub const ALL: [Self; 22] = [
        Self::PasswordsDumped,
        Self::BackupsDeleted,
        Self::AntivirusOff,
        Self::AntivirusWeakened,
        Self::FirewallOff,
        Self::FirewallWeakened,
        Self::CertificateTrusted,
        Self::ProxySet,
        Self::SiteDiverted,
        Self::DnsSet,
        Self::MalwareFound,
        Self::LogCleared,
        Self::PastedCommand,
        Self::DownloadAndRun,
        Self::ShellFromDocument,
        Self::FetchedAndRun,
        Self::EncodedCommand,
        Self::ServiceInstalled,
        Self::TaskCreated,
        Self::StartsAtLogin,
        Self::AccountCreated,
        Self::AdministratorAdded,
    ];

    /// The first version of the schema that has it.
    pub(crate) fn since(self) -> Version {
        match self {
            Self::PastedCommand
            | Self::FetchedAndRun
            | Self::CertificateTrusted
            | Self::ProxySet
            | Self::SiteDiverted
            | Self::DnsSet => Version::V4,
            _ => Version::V2,
        }
    }

    /// Its name, as written in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PasswordsDumped => "passwords_dumped",
            Self::BackupsDeleted => "backups_deleted",
            Self::AntivirusOff => "antivirus_off",
            Self::AntivirusWeakened => "antivirus_weakened",
            Self::FirewallOff => "firewall_off",
            Self::FirewallWeakened => "firewall_weakened",
            Self::CertificateTrusted => "certificate_trusted",
            Self::ProxySet => "proxy_set",
            Self::SiteDiverted => "site_diverted",
            Self::DnsSet => "dns_set",
            Self::MalwareFound => "malware_found",
            Self::LogCleared => "log_cleared",
            Self::PastedCommand => "pasted_command",
            Self::DownloadAndRun => "download_and_run",
            Self::ShellFromDocument => "shell_from_document",
            Self::FetchedAndRun => "fetched_and_run",
            Self::EncodedCommand => "encoded_command",
            Self::ServiceInstalled => "service_installed",
            Self::TaskCreated => "task_created",
            Self::StartsAtLogin => "starts_at_login",
            Self::AccountCreated => "account_created",
            Self::AdministratorAdded => "administrator_added",
        }
    }
}

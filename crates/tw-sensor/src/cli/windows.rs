//! What the sensor of Windows can be asked.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use super::{DEFAULT_HEARTBEAT_SECS, DEFAULT_SOCKET, UsageError};
use crate::store::DEFAULT_STATE_DIR;

/// Help text.
pub const USAGE: &str = "\
Usage: tw-sensor [--socket PATH] [--state-dir PATH] [--no-eventlog] [--no-homes]
                 [--no-ports] [--no-connections] [--no-listeners] [--no-extensions]
                 [--no-firewall] [--no-detour] [--no-work] [--no-downloads] [--no-skills]
                 [--no-packages] [--no-typed]
                 [--heartbeat-secs N]

Collects events and sends them to tw-core over a Unix socket.

Options:
  --socket PATH        socket tw-core listens on
                       (default C:\\ProgramData\\Tracewarden\\sensor\\sensor.sock)
  --state-dir PATH     where to remember what was seen, a directory only this user can change
                       (default C:\\ProgramData\\Tracewarden\\sensor-state)
  --no-eventlog        do not read the event log of Windows: little is watched, and no port,
                       connection or listener
  --no-homes           do not look after the homes: who opens passwords and private keys, files
                       turned to noise, as ransomware does, and what starts with a session
  --no-ports           do not watch which programs wait on a port
  --no-connections     do not watch which programs go to other machines
  --no-listeners       do not watch who listens to the keyboard, records the screen or reads all
                       that is copied
  --no-extensions      do not look at which extensions the browsers have
  --no-firewall        do not look at whether the firewall is on
  --no-detour          do not look at what stands before the web: certificates that can vouch for any
                       site, proxies, servers of names, and the file that says where sites are
  --no-work            do not look at who keeps the processor busy, as a miner does
  --no-downloads       do not tell the first run of a downloaded program
  --no-skills          do not look at the skills that coding assistants follow
  --no-packages        do not look at the packages of npm and of Python as they are installed
  --no-typed           do not look at what is typed in PowerShell. Only a line that fetches and
                       runs something, or that hides what it does, is ever told
  --heartbeat-secs N   seconds between heartbeat events, 1 to 3600 (default 5)
  -h, --help           show this help
  -V, --version        show the version";

/// Settings of a sensor run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// The socket `tw-core` listens on; an absolute path.
    pub socket: PathBuf,
    /// Where the sources remember what they saw, an absolute path.
    pub state_dir: PathBuf,
    /// Whether to read the event log.
    pub eventlog: bool,
    /// Whether to look after the homes.
    pub homes: bool,
    /// Whether to watch who waits on a port.
    pub ports: bool,
    /// Whether to watch who goes to other machines.
    pub connections: bool,
    /// Whether to watch who listens to the keyboard, records the screen or reads all that is copied.
    pub listeners: bool,
    /// Whether to look at the extensions of the browsers.
    pub extensions: bool,
    /// Whether to look at whether the firewall is on.
    pub firewall: bool,
    /// Whether to look at what stands before the web.
    pub detour: bool,
    /// Whether to look at who keeps the processor busy.
    pub work: bool,
    /// Tells the first run of a downloaded program.
    pub downloads: bool,
    /// Whether to look at the skills that coding assistants follow.
    pub skills: bool,
    /// Whether to look at the packages of npm and of Python as they are installed.
    pub packages: bool,
    /// Whether to look at what is typed in PowerShell.
    pub typed: bool,
    /// Interval between heartbeats.
    pub heartbeat: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_SOCKET),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            eventlog: true,
            homes: true,
            ports: true,
            connections: true,
            listeners: true,
            extensions: true,
            firewall: true,
            detour: true,
            work: true,
            downloads: true,
            skills: true,
            packages: true,
            typed: true,
            heartbeat: Duration::from_secs(DEFAULT_HEARTBEAT_SECS),
        }
    }
}

impl Options {
    /// Takes `flag`; `false` if there is no such flag.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a flag of Linux has a value, which can be wrong"
    )]
    pub(super) fn take(
        &mut self,
        flag: &str,
        _: &mut impl Iterator<Item = OsString>,
    ) -> Result<bool, UsageError> {
        match flag {
            "--no-eventlog" => self.eventlog = false,
            "--no-homes" => self.homes = false,
            "--no-ports" => self.ports = false,
            "--no-connections" => self.connections = false,
            "--no-listeners" => self.listeners = false,
            "--no-extensions" => self.extensions = false,
            "--no-firewall" => self.firewall = false,
            "--no-detour" => self.detour = false,
            "--no-work" => self.work = false,
            "--no-downloads" => self.downloads = false,
            "--no-skills" => self.skills = false,
            "--no-packages" => self.packages = false,
            "--no-typed" => self.typed = false,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Nothing says the contrary of something else.
    #[expect(clippy::unused_self, clippy::unnecessary_wraps, reason = "as on Linux")]
    pub(super) fn check(&self) -> Result<(), UsageError> {
        Ok(())
    }
}

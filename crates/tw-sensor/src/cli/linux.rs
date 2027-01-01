//! What the sensor of Linux can be asked.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use super::{DEFAULT_HEARTBEAT_SECS, DEFAULT_SOCKET, UsageError, absolute_path};
use crate::store::DEFAULT_STATE_DIR;

/// Help text.
pub const USAGE: &str = "\
Usage: tw-sensor [--socket PATH] [--state-dir PATH] [--no-journald] [--no-files]
                 [--no-secrets] [--no-writes] [--no-capture] [--no-exec] [--no-connections]
                 [--no-ports] [--no-privileged] [--no-extensions]
                 [--no-firewall] [--no-detour] [--no-work] [--no-downloads]
                 [--no-skills] [--no-packages]
                 [--no-web | --web-log PATH …] [--heartbeat-secs N]

Collects events and sends them to tw-core over a Unix socket.

Options:
  --socket PATH        socket tw-core listens on (default /run/tracewarden/sensor.sock)
  --state-dir PATH     where to remember what was seen, a directory only this user can change
                       (default /var/lib/tracewarden-sensor)
  --no-journald        do not read the system journal: logins are not watched
  --no-files           do not watch the files that matter
  --no-secrets         do not watch who opens passwords and private keys
  --no-writes          do not watch for files turned to noise, as ransomware does
  --no-capture         do not watch who opens the webcams, the microphones and the keyboards
  --no-exec            do not watch which programs start, nor which go to other machines
  --no-connections     do not watch which programs go to other machines
  --no-ports           do not watch which programs wait on a port
  --no-privileged      do not look for new programs with more rights (setuid)
  --no-extensions      do not look at which extensions the browsers have
  --no-firewall        do not look at whether the firewall is on
  --no-detour          do not look at what stands before the web: certificates that can vouch for any
                       site, proxies, servers of names, and the file that says where sites are
  --no-work            do not look at who keeps the processor busy, as a miner does
  --no-downloads       do not tell the first run of a downloaded program
  --no-skills          do not look at the skills that coding assistants follow
  --no-packages        do not look at the packages of npm and of Python as they are installed
  --no-web             do not read the access logs of web servers
  --web-log PATH       an access log to read besides those of nginx and Apache found in
                       /var/log; may be given again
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
    /// Whether to read the system journal.
    pub journald: bool,
    /// Whether to watch files.
    pub files: bool,
    /// Whether to watch who opens passwords and private keys.
    pub secrets: bool,
    /// Whether to watch for files turned to noise.
    pub writes: bool,
    /// Whether to watch who opens the webcams and the microphones.
    pub capture: bool,
    /// Whether to watch which programs start (default: yes).
    pub exec: bool,
    /// Whether to watch which programs go to other machines. It takes `exec` too.
    pub connections: bool,
    /// Whether to watch which programs wait on a port.
    pub ports: bool,
    /// Whether to look for new programs with more rights than whoever starts them.
    pub privileged: bool,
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
    /// Whether to read the access logs of web servers.
    pub web: bool,
    /// Access logs to read besides those in the usual folders, absolute paths.
    pub web_logs: Vec<PathBuf>,
    /// Interval between heartbeats.
    pub heartbeat: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_SOCKET),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            journald: true,
            files: true,
            secrets: true,
            writes: true,
            capture: true,
            exec: true,
            connections: true,
            ports: true,
            privileged: true,
            extensions: true,
            firewall: true,
            detour: true,
            work: true,
            downloads: true,
            skills: true,
            packages: true,
            web: true,
            web_logs: Vec::new(),
            heartbeat: Duration::from_secs(DEFAULT_HEARTBEAT_SECS),
        }
    }
}

impl Options {
    /// Takes `flag`, with its value from `args` if it has one; `false` if there is no such flag.
    pub(super) fn take(
        &mut self,
        flag: &str,
        args: &mut impl Iterator<Item = OsString>,
    ) -> Result<bool, UsageError> {
        match flag {
            "--no-journald" => self.journald = false,
            "--no-files" => self.files = false,
            "--no-secrets" => self.secrets = false,
            "--no-writes" => self.writes = false,
            "--no-capture" => self.capture = false,
            "--no-exec" => self.exec = false,
            "--no-connections" => self.connections = false,
            "--no-ports" => self.ports = false,
            "--no-privileged" => self.privileged = false,
            "--no-extensions" => self.extensions = false,
            "--no-firewall" => self.firewall = false,
            "--no-detour" => self.detour = false,
            "--no-work" => self.work = false,
            "--no-downloads" => self.downloads = false,
            "--no-skills" => self.skills = false,
            "--no-packages" => self.packages = false,
            "--no-web" => self.web = false,
            "--web-log" => {
                let path = absolute_path(args, "--web-log", "a file")?;
                self.web_logs.push(path);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Refuses flags that say the contrary of each other.
    pub(super) fn check(&self) -> Result<(), UsageError> {
        if !self.web && !self.web_logs.is_empty() {
            return Err(UsageError(
                "--web-log and --no-web cannot go together".to_owned(),
            ));
        }
        Ok(())
    }
}

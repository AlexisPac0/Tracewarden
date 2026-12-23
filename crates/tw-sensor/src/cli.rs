//! Command line of `tw-sensor`: flags only, so the root process parses no file (ADR 0009).

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use crate::store::DEFAULT_STATE_DIR;

/// Default socket, where `tw-core` listens by default.
pub const DEFAULT_SOCKET: &str = "/run/tracewarden/sensor.sock";

/// Default interval between heartbeats, in seconds.
pub const DEFAULT_HEARTBEAT_SECS: u64 = 5;

/// Longest interval between heartbeats accepted, in seconds.
pub const MAX_HEARTBEAT_SECS: u64 = 3600;

/// Help text.
pub const USAGE: &str = "\
Usage: tw-sensor [--socket PATH] [--state-dir PATH] [--no-journald] [--no-files]
                 [--no-secrets] [--no-writes] [--no-capture] [--no-exec] [--no-ports]
                 [--no-privileged] [--no-web | --web-log PATH …] [--heartbeat-secs N]

Collects events and sends them to tw-core over a Unix socket.

Options:
  --socket PATH        socket tw-core listens on (default /run/tracewarden/sensor.sock)
  --state-dir PATH     where to remember what was seen, a directory only this user can change
                       (default /var/lib/tracewarden-sensor)
  --no-journald        do not read the system journal: logins are not watched
  --no-files           do not watch the files that matter
  --no-secrets         do not watch who opens passwords and private keys
  --no-writes          do not watch for files turned to noise, as ransomware does
  --no-capture         do not watch who opens the webcams and the microphones
  --no-exec            do not watch which programs start
  --no-ports           do not watch which programs wait on a port
  --no-privileged      do not look for new programs with more rights (setuid)
  --no-web             do not read the access logs of web servers
  --web-log PATH       an access log to read besides those of nginx and Apache found in
                       /var/log; may be given again
  --heartbeat-secs N   seconds between heartbeat events, 1 to 3600 (default 5)
  -h, --help           show this help
  -V, --version        show the version";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Run {
    /// Run the sensor.
    Sensor(Options),
    /// Print the help.
    Help,
    /// Print the version.
    Version,
}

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
    /// Whether to watch which programs wait on a port.
    pub ports: bool,
    /// Whether to look for new programs with more rights than whoever starts them.
    pub privileged: bool,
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
            ports: true,
            privileged: true,
            web: true,
            web_logs: Vec::new(),
            heartbeat: Duration::from_secs(DEFAULT_HEARTBEAT_SECS),
        }
    }
}

/// A command line that cannot be understood. The message quotes the offending argument with
/// every control character escaped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct UsageError(String);

/// Parses the arguments, without the program name.
///
/// # Errors
///
/// An unknown flag, a missing or invalid value, or a positional argument.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Run, UsageError> {
    let mut options = Options::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(Run::Help),
            Some("-V" | "--version") => return Ok(Run::Version),
            Some("--socket") => {
                options.socket = absolute_path(&mut args, "--socket", "a file")?;
            }
            Some("--state-dir") => {
                options.state_dir = absolute_path(&mut args, "--state-dir", "a directory")?;
            }
            Some("--no-journald") => options.journald = false,
            Some("--no-files") => options.files = false,
            Some("--no-secrets") => options.secrets = false,
            Some("--no-writes") => options.writes = false,
            Some("--no-capture") => options.capture = false,
            Some("--no-exec") => options.exec = false,
            Some("--no-ports") => options.ports = false,
            Some("--no-privileged") => options.privileged = false,
            Some("--no-web") => options.web = false,
            Some("--web-log") => {
                let path = absolute_path(&mut args, "--web-log", "a file")?;
                options.web_logs.push(path);
            }
            Some("--heartbeat-secs") => {
                let raw = value(&mut args, "--heartbeat-secs")?;
                let secs = raw
                    .to_str()
                    .and_then(|text| text.parse::<u64>().ok())
                    .filter(|secs| (1..=MAX_HEARTBEAT_SECS).contains(secs))
                    .ok_or_else(|| {
                        UsageError(format!(
                            "--heartbeat-secs takes a whole number from 1 to {MAX_HEARTBEAT_SECS}, \
                             not {}",
                            quoted(&raw)
                        ))
                    })?;
                options.heartbeat = Duration::from_secs(secs);
            }
            _ => return Err(UsageError(format!("unexpected argument {}", quoted(&arg)))),
        }
    }
    if !options.web && !options.web_logs.is_empty() {
        return Err(UsageError(
            "--web-log and --no-web cannot go together".to_owned(),
        ));
    }
    Ok(Run::Sensor(options))
}

fn absolute_path(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
    what: &str,
) -> Result<PathBuf, UsageError> {
    let path = PathBuf::from(value(args, flag)?);
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(UsageError(format!(
            "{flag} must be an absolute path to {what}"
        )));
    }
    Ok(path)
}

fn value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString, UsageError> {
    args.next()
        .ok_or_else(|| UsageError(format!("{flag} needs a value")))
}

/// The argument in quotes, with control characters escaped by `Debug`.
fn quoted(arg: &OsString) -> String {
    format!("{:?}", arg.to_string_lossy())
}

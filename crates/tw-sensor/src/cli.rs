//! Command line of `tw-sensor`: flags only, so the root process parses no file (ADR 0009).

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use tw_os::places;

#[cfg_attr(unix, path = "cli/linux.rs")]
#[cfg_attr(windows, path = "cli/windows.rs")]
mod system;

pub use system::{Options, USAGE};

/// Default socket, where `tw-core` listens by default.
pub const DEFAULT_SOCKET: &str = places::SENSOR_SOCKET;

/// Default interval between heartbeats, in seconds.
pub const DEFAULT_HEARTBEAT_SECS: u64 = 5;

/// Longest interval between heartbeats accepted, in seconds.
pub const MAX_HEARTBEAT_SECS: u64 = 3600;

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
            Some(flag) if options.take(flag, &mut args)? => {}
            _ => return Err(UsageError(format!("unexpected argument {}", quoted(&arg)))),
        }
    }
    options.check()?;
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

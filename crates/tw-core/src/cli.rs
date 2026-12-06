//! Command line of `tw-core`: the path of its configuration file, and nothing else.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::config::DEFAULT_CONFIG_PATH;

/// Help text.
pub const USAGE: &str = "\
Usage: tw-core [--config PATH]

Receives events from tw-sensor and writes them to the journal.

Options:
  --config PATH   configuration file (default /etc/tracewarden/config.toml);
                  a missing file means the defaults
  -h, --help      show this help
  -V, --version   show the version";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Run {
    /// Run the daemon with this configuration file.
    Daemon {
        /// The configuration file.
        config: PathBuf,
    },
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
/// An unknown flag, a missing value, or a positional argument.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Run, UsageError> {
    let mut config = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(Run::Help),
            Some("-V" | "--version") => return Ok(Run::Version),
            Some("--config") => {
                config = args
                    .next()
                    .map(PathBuf::from)
                    .ok_or_else(|| UsageError("--config needs a value".to_owned()))?;
            }
            _ => {
                return Err(UsageError(format!(
                    "unexpected argument {:?}",
                    arg.to_string_lossy()
                )));
            }
        }
    }
    Ok(Run::Daemon { config })
}

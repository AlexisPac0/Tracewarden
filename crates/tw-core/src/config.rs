//! Configuration of `tw-core`: a strict TOML file (ADR 0009).
//!
//! A missing file means the defaults; an unknown key, a wrong type or a relative path is an
//! error, so a typo never leaves a setting silently at its default. The file is trusted input:
//! root writes it.
//!
//! ```toml
//! [sensor]
//! socket = "/run/tracewarden/sensor.sock"
//! allowed_uid = 0
//!
//! [journal]
//! dir = "/var/lib/tracewarden/journal"
//! ```

use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Default path of the configuration file.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/tracewarden/config.toml";

/// Why the configuration could not be loaded.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The file exists but could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The configuration file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The file is not valid: syntax, unknown key, wrong type or invalid value.
    #[error("invalid configuration in {path}: {message}")]
    Parse {
        /// The configuration file.
        path: PathBuf,
        /// What is wrong, and where.
        message: String,
    },
}

/// The whole configuration of `tw-core`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct CoreConfig {
    /// The socket `tw-sensor` connects to.
    pub sensor: SensorSection,
    /// The event journal.
    pub journal: JournalSection,
}

/// `[sensor]`: the socket between `tw-sensor` and `tw-core`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct SensorSection {
    /// Path of the socket (default `/run/tracewarden/sensor.sock`). Its directory is set to
    /// mode 0750.
    pub socket: PathBuf,
    /// The only uid allowed to connect, checked with `SO_PEERCRED` (default 0: the sensor runs
    /// as root).
    pub allowed_uid: u32,
}

impl Default for SensorSection {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("/run/tracewarden/sensor.sock"),
            allowed_uid: 0,
        }
    }
}

/// `[journal]`: where events are stored.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct JournalSection {
    /// Directory of the journal (default `/var/lib/tracewarden/journal`), mode 0700.
    pub dir: PathBuf,
}

impl Default for JournalSection {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("/var/lib/tracewarden/journal"),
        }
    }
}

impl CoreConfig {
    /// Loads the configuration from `path`; a missing file gives the defaults.
    ///
    /// # Errors
    ///
    /// Fails if the file exists but cannot be read, or is not a valid configuration.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(ConfigError::Read {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let parse_error = |message: String| ConfigError::Parse {
            path: path.to_path_buf(),
            message,
        };
        let config: Self = toml::from_str(&text).map_err(|error| parse_error(error.to_string()))?;
        config
            .validate()
            .map_err(|message| parse_error(message.to_owned()))?;
        Ok(config)
    }

    /// Builds a configuration in code, for tests and embedding.
    #[must_use]
    pub fn new(socket: PathBuf, allowed_uid: u32, journal_dir: PathBuf) -> Self {
        Self {
            sensor: SensorSection {
                socket,
                allowed_uid,
            },
            journal: JournalSection { dir: journal_dir },
        }
    }

    fn validate(&self) -> Result<(), &'static str> {
        // Relative paths would depend on the directory the daemon happens to start in.
        if !self.sensor.socket.is_absolute() || self.sensor.socket.file_name().is_none() {
            return Err("sensor.socket must be an absolute path to a file");
        }
        if !self.journal.dir.is_absolute() {
            return Err("journal.dir must be an absolute path");
        }
        Ok(())
    }
}

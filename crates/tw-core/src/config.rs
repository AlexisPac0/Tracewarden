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
//!
//! [api]
//! socket = "/run/tracewarden/api.sock"
//! group = "tracewarden"
//!
//! [rules]
//! dir = "/etc/tracewarden/rules"
//!
//! [bans]
//! mode = "simulate"
//! allow = ["203.0.113.10", "198.51.100.0/24"]
//! ban_private = false
//! first = "10m"
//! longest = "7d"
//! file = "/var/lib/tracewarden/bans.json"
//!
//! [devices]
//! usb = true
//! file = "/var/lib/tracewarden/devices.json"
//!
//! [secrets]
//! allow = ["/home/alice/firefox"]
//!
//! [capture]
//! allow = ["/home/alice/apps/obs"]
//! ```

use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tw_schema::{Body, Event, Secret, Target};

use crate::bans::BansConfig;
use crate::devices::DevicesConfig;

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
    /// The local API, for `tracewarden status` (ADR 0010).
    pub api: ApiSection,
    /// The detection rules (ADR 0013).
    pub rules: RulesSection,
    /// Whom to ban (ADR 0019).
    pub bans: BansConfig,
    /// What is plugged into this machine (ADR 0020).
    pub devices: DevicesConfig,
    /// Who may open passwords and private keys (ADR 0022).
    pub secrets: AllowSection,
    /// Who may open the webcam and the microphone (ADR 0023).
    pub capture: AllowSection,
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

/// `[api]`: the read-only local API (ADR 0010).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ApiSection {
    /// Path of the socket (default `/run/tracewarden/api.sock`), under the same directory
    /// rules as the sensor socket.
    pub socket: PathBuf,
    /// The group allowed to ask, besides root (default `tracewarden`). The socket gets this
    /// group and mode 0660. If it does not exist, `tw-core` runs without the API.
    pub group: String,
}

impl Default for ApiSection {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(tw_api::DEFAULT_SOCKET),
            group: "tracewarden".to_owned(),
        }
    }
}

/// `[rules]`: where the detection rules are (ADR 0013).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct RulesSection {
    /// The rules tree (default `/etc/tracewarden/rules`), loaded once at start. It and every
    /// folder above it must be owned by root and not writable by group or others.
    pub dir: PathBuf,
}

impl Default for RulesSection {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("/etc/tracewarden/rules"),
        }
    }
}

/// `[secrets]` and `[capture]`: programs that the owner allows, besides those the rules know.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct AllowSection {
    /// Programs, or folders of programs. Whoever can write there does the same unseen.
    pub allow: Vec<PathBuf>,
}

/// What the owner allows. Two lists: a program for video calls has no reason to read passwords.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Allowed {
    /// Who may open passwords and private keys.
    pub secrets: AllowSection,
    /// Who may open the webcam and the microphone.
    pub capture: AllowSection,
}

impl Allowed {
    /// Whether the owner allows this opening: no rule sees it then. It is in the journal all the same.
    #[must_use]
    pub fn allows(&self, event: &Event) -> bool {
        let Body::Act {
            actor,
            target: Target::File(file),
        } = &event.body
        else {
            return false;
        };
        let section = match file.secret {
            None => return false,
            Some(Secret::Camera | Secret::Microphone) => &self.capture,
            Some(_) => &self.secrets,
        };
        let program = Path::new(actor.exe.as_ref() as &str);
        section
            .allow
            .iter()
            .any(|allowed| program.starts_with(allowed))
    }
}

impl CoreConfig {
    /// What the owner allows, for the engine.
    #[must_use]
    pub fn allowed(&self) -> Allowed {
        Allowed {
            secrets: self.secrets.clone(),
            capture: self.capture.clone(),
        }
    }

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

    /// Builds a configuration in code, for tests and embedding. The API socket is `api.sock`
    /// next to the sensor socket, for the default group. It does not look at the devices of this
    /// machine: set `devices.usb` for that.
    #[must_use]
    pub fn new(socket: PathBuf, allowed_uid: u32, journal_dir: PathBuf) -> Self {
        let api = ApiSection {
            socket: socket.with_file_name("api.sock"),
            ..ApiSection::default()
        };
        let bans = BansConfig {
            file: journal_dir.with_file_name("bans.json"),
            ..BansConfig::default()
        };
        let devices = DevicesConfig {
            usb: false,
            file: journal_dir.with_file_name("devices.json"),
            ..DevicesConfig::default()
        };
        Self {
            sensor: SensorSection {
                socket,
                allowed_uid,
            },
            journal: JournalSection { dir: journal_dir },
            api,
            rules: RulesSection::default(),
            bans,
            devices,
            secrets: AllowSection::default(),
            capture: AllowSection::default(),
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
        if !self.rules.dir.is_absolute() {
            return Err("rules.dir must be an absolute path");
        }
        if !self.api.socket.is_absolute() || self.api.socket.file_name().is_none() {
            return Err("api.socket must be an absolute path to a file");
        }
        if self.api.socket == self.sensor.socket {
            return Err("api.socket and sensor.socket must differ");
        }
        if !self.devices.file.is_absolute() || self.devices.file.file_name().is_none() {
            return Err("devices.file must be an absolute path to a file");
        }
        // `/` would allow everyone.
        let is_place = |path: &PathBuf| path.is_absolute() && path.file_name().is_some();
        if !self.secrets.allow.iter().all(is_place) {
            return Err("secrets.allow must be absolute paths to programs or their folders");
        }
        if !self.capture.allow.iter().all(is_place) {
            return Err("capture.allow must be absolute paths to programs or their folders");
        }
        if self.api.group.is_empty() || self.api.group.chars().any(char::is_control) {
            return Err("api.group must be a group name");
        }
        Ok(())
    }
}

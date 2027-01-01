//! Configuration of `tw-core`: a strict TOML file (ADR 0009).
//!
//! A missing file means the defaults; an unknown key, a wrong type or a relative path is an
//! error, so a typo never leaves a setting silently at its default. The file is trusted input:
//! root writes it.
//!
//! ```toml
//! profile = "pc"              # or "server", or "lab"
//!
//! [severity]
//! TW-NET-019 = "info"
//!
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
//! [tokens]
//! allow = ["/home/alice/.nvm"]
//!
//! [encryption]
//! allow = ["/usr/bin/gpg"]
//!
//! [ransomware]
//! mode = "simulate"          # or "pause" ("end" on Windows), or "off"; without it, `tracewarden stopping` says
//!
//! [theft]
//! mode = "simulate"          # the same
//!
//! [control]
//! mode = "pause"             # "end" on Windows; or "simulate", or "off"
//! allow = ["AnyDesk"]
//!
//! [capture]
//! allow = ["/home/alice/apps/obs"]
//!
//! [input]
//! allow = ["/usr/local/bin/keyd"]
//!
//! [programs]
//! allow = ["/home/alice/Applications"]
//!
//! [mining]
//! allow = ["/home/alice/xmrig/xmrig"]
//!
//! [approvals]
//! file = "/etc/tracewarden/approvals.json"
//!
//! [stopping]
//! file = "/etc/tracewarden/stopping.json"
//! ```

use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
pub use tw_engine::allow::{AllowSection, Allowed};
use tw_engine::profile::{OwnSeverities, ProfileName};
use tw_os::places;

use crate::bans::BansConfig;
use crate::devices::DevicesConfig;
use crate::extensions::ExtensionsSection;
use crate::pauses::{ControlSection, RansomwareSection, TheftSection, control};
use crate::skills::SkillsSection;

/// Default path of the configuration file.
pub const DEFAULT_CONFIG_PATH: &str = places::CONFIG;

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
    /// What this machine is, which says how serious each rule is (ADR 0043).
    pub profile: ProfileName,
    /// How serious the owner says that a rule is, whatever the profile says.
    pub severity: OwnSeverities,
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
    /// What to do when files are being encrypted (ADR 0030).
    pub ransomware: RansomwareSection,
    /// What to do when a program takes passwords away (ADR 0050).
    pub theft: TheftSection,
    /// What to do when a tool that lets someone elsewhere control this machine starts.
    pub control: ControlSection,
    /// What is plugged into this machine (ADR 0020).
    pub devices: DevicesConfig,
    /// The extensions of the browsers (ADR 0053).
    pub extensions: ExtensionsSection,
    /// The skills of coding assistants (ADR 0067).
    pub skills: SkillsSection,
    /// Who may open passwords and private keys (ADR 0022).
    pub secrets: AllowSection,
    /// Who may open the tokens of a developer (ADR 0028).
    pub tokens: AllowSection,
    /// Who may turn files to noise (ADR 0029).
    pub encryption: AllowSection,
    /// Who may open the webcam and the microphone (ADR 0023), and record the screen (ADR 0048).
    pub capture: AllowSection,
    /// Who may listen to the keyboard, and read all that is copied (ADR 0048).
    pub input: AllowSection,
    /// Who may start what is suspicious otherwise (ADR 0027).
    pub programs: AllowSection,
    /// Who may mine cryptocurrency, and keep the processor busy for long (ADR 0058).
    pub mining: AllowSection,
    /// What the owner said is normal, one alert after the other (ADR 0049).
    pub approvals: ApprovalsSection,
    /// What the owner chose to have stopped for real (ADR 0066).
    pub stopping: StoppingSection,
}

/// `[approvals]`: what `tracewarden approve` and the application write (ADR 0049).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ApprovalsSection {
    /// The file (default `/etc/tracewarden/approvals.json`), read again when it changes. On Linux, only root can write it.
    pub file: PathBuf,
}

impl Default for ApprovalsSection {
    fn default() -> Self {
        Self {
            file: PathBuf::from(places::APPROVALS),
        }
    }
}

/// `[stopping]`: what `tracewarden stopping` and the application write (ADR 0066). A `mode` under `[ransomware]` or `[theft]` comes first.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct StoppingSection {
    /// The file (default `/etc/tracewarden/stopping.json`), read again when it changes. On Linux, only root can write it.
    pub file: PathBuf,
}

impl Default for StoppingSection {
    fn default() -> Self {
        Self {
            file: PathBuf::from(places::STOPPING),
        }
    }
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
            socket: PathBuf::from(places::SENSOR_SOCKET),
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
            dir: PathBuf::from(places::JOURNAL),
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
            dir: PathBuf::from(places::RULES),
        }
    }
}

impl CoreConfig {
    /// What the owner allows, for the engine.
    #[must_use]
    pub fn allowed(&self) -> Allowed {
        let mut allowed = Allowed::default();
        allowed.secrets = self.secrets.clone();
        allowed.tokens = self.tokens.clone();
        allowed.encryption = self.encryption.clone();
        allowed.capture = self.capture.clone();
        allowed.input = self.input.clone();
        allowed.programs = self.programs.clone();
        allowed.mining = self.mining.clone();
        allowed.control.allow.clone_from(&self.control.allow);
        allowed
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
        let ransomware = RansomwareSection {
            socket: socket.with_file_name("act.sock"),
            allowed_uid,
            ..RansomwareSection::default()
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
        let approvals = ApprovalsSection {
            file: journal_dir.with_file_name("approvals.json"),
        };
        let stopping = StoppingSection {
            file: journal_dir.with_file_name("stopping.json"),
        };
        let extensions = ExtensionsSection {
            file: journal_dir.with_file_name("extensions.json"),
        };
        let skills = SkillsSection {
            file: journal_dir.with_file_name("skills.json"),
        };
        Self {
            profile: ProfileName::default(),
            severity: OwnSeverities::new(),
            sensor: SensorSection {
                socket,
                allowed_uid,
            },
            journal: JournalSection { dir: journal_dir },
            api,
            rules: RulesSection::default(),
            bans,
            ransomware,
            theft: TheftSection::default(),
            control: ControlSection::default(),
            devices,
            secrets: AllowSection::default(),
            tokens: AllowSection::default(),
            encryption: AllowSection::default(),
            capture: AllowSection::default(),
            input: AllowSection::default(),
            programs: AllowSection::default(),
            mining: AllowSection::default(),
            approvals,
            stopping,
            extensions,
            skills,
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
        if !self.extensions.file.is_absolute() || self.extensions.file.file_name().is_none() {
            return Err("extensions.file must be an absolute path to a file");
        }
        if !self.skills.file.is_absolute() || self.skills.file.file_name().is_none() {
            return Err("skills.file must be an absolute path to a file");
        }
        if !self.approvals.file.is_absolute() || self.approvals.file.file_name().is_none() {
            return Err("approvals.file must be an absolute path to a file");
        }
        if !self.stopping.file.is_absolute() || self.stopping.file.file_name().is_none() {
            return Err("stopping.file must be an absolute path to a file");
        }
        for mode in [self.ransomware.mode, self.theft.mode]
            .into_iter()
            .flatten()
        {
            mode.check()?;
        }
        self.control.mode.check()?;
        control::check(&self.control.allow)?;
        let socket = &self.ransomware.socket;
        if !socket.is_absolute() || socket.file_name().is_none() {
            return Err("ransomware.socket must be an absolute path to a file");
        }
        if *socket == self.sensor.socket || *socket == self.api.socket {
            return Err("ransomware.socket must differ from sensor.socket and api.socket");
        }
        self.allowed().validate()?;
        if self.api.group.is_empty() || self.api.group.chars().any(char::is_control) {
            return Err("api.group must be a group name");
        }
        Ok(())
    }
}

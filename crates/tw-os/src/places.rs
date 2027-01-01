//! Where things are on this system.
//!
//! On Windows, what only changes with an update is in `Program Files`, which only administrators write, and the rest is in
//! `ProgramData`. Each socket has a folder of its own there, because the access list of the folder says who may connect.

use std::path::PathBuf;

#[cfg(unix)]
mod here {
    /// The configuration.
    pub const CONFIG: &str = "/etc/tracewarden/config.toml";
    /// What the owner said is normal (ADR 0049).
    pub const APPROVALS: &str = "/etc/tracewarden/approvals.json";
    /// What is stopped for real (ADR 0066).
    pub const STOPPING: &str = "/etc/tracewarden/stopping.json";
    /// The detection rules.
    pub const RULES: &str = "/etc/tracewarden/rules";
    /// The journal of events.
    pub const JOURNAL: &str = "/var/lib/tracewarden/journal";
    /// What bans remember.
    pub const BANS: &str = "/var/lib/tracewarden/bans.json";
    /// The log of `tw-core` when it is a service of Windows; systemd keeps its own.
    pub const CORE_LOG: &str = "/var/lib/tracewarden/tw-core.log";
    /// The log of `tw-act`, likewise.
    pub const ACT_LOG: &str = "/var/log/tw-act.log";
    /// The devices seen.
    pub const DEVICES: &str = "/var/lib/tracewarden/devices.json";
    /// The extensions of the browsers.
    pub const EXTENSIONS: &str = "/var/lib/tracewarden/extensions.json";
    /// The skills of assistants that look like traps.
    pub const SKILLS: &str = "/var/lib/tracewarden/skills.json";
    /// What `tw-sensor` remembers: not where `tw-core` can write.
    pub const SENSOR_STATE: &str = "/var/lib/tracewarden-sensor";
    /// What an administrator set aside: only they write there (ADR 0063).
    pub const ASIDE: &str = "/var/lib/tracewarden-aside";
    /// Where `tw-sensor` connects.
    pub const SENSOR_SOCKET: &str = "/run/tracewarden/sensor.sock";
    /// Where `tw-act` connects.
    pub const ACT_SOCKET: &str = "/run/tracewarden/act.sock";
    /// Where `tracewarden` and the application connect.
    pub const API_SOCKET: &str = "/run/tracewarden/api.sock";
}

#[cfg(windows)]
mod here {
    /// The configuration.
    pub const CONFIG: &str = r"C:\ProgramData\Tracewarden\config.toml";
    /// What the owner said is normal (ADR 0049).
    pub const APPROVALS: &str = r"C:\ProgramData\Tracewarden\approvals.json";
    /// What is stopped for real (ADR 0066).
    pub const STOPPING: &str = r"C:\ProgramData\Tracewarden\stopping.json";
    /// The detection rules.
    pub const RULES: &str = r"C:\Program Files\Tracewarden\rules";
    /// The journal of events.
    pub const JOURNAL: &str = r"C:\ProgramData\Tracewarden\state\journal";
    /// What bans remember.
    pub const BANS: &str = r"C:\ProgramData\Tracewarden\state\bans.json";
    /// The log of `tw-core` when it is a service of Windows; systemd keeps its own.
    pub const CORE_LOG: &str = r"C:\ProgramData\Tracewarden\state\tw-core.log";
    /// The log of `tw-act`, likewise: not where `tw-core` can write.
    pub const ACT_LOG: &str = r"C:\ProgramData\Tracewarden\act-state\tw-act.log";
    /// The devices seen.
    pub const DEVICES: &str = r"C:\ProgramData\Tracewarden\state\devices.json";
    /// The extensions of the browsers.
    pub const EXTENSIONS: &str = r"C:\ProgramData\Tracewarden\state\extensions.json";
    /// The skills of assistants that look like traps.
    pub const SKILLS: &str = r"C:\ProgramData\Tracewarden\state\skills.json";
    /// What `tw-sensor` remembers: not where `tw-core` can write.
    pub const SENSOR_STATE: &str = r"C:\ProgramData\Tracewarden\sensor-state";
    /// What an administrator set aside: only they write there (ADR 0063).
    pub const ASIDE: &str = r"C:\ProgramData\Tracewarden\aside";
    /// Where `tw-sensor` connects.
    pub const SENSOR_SOCKET: &str = r"C:\ProgramData\Tracewarden\sensor\sensor.sock";
    /// Where `tw-act` connects.
    pub const ACT_SOCKET: &str = r"C:\ProgramData\Tracewarden\act\act.sock";
    /// Where `tracewarden` and the application connect.
    pub const API_SOCKET: &str = r"C:\ProgramData\Tracewarden\api\api.sock";
}

pub use here::{
    ACT_LOG, ACT_SOCKET, API_SOCKET, APPROVALS, ASIDE, BANS, CONFIG, CORE_LOG, DEVICES, EXTENSIONS,
    JOURNAL, RULES, SENSOR_SOCKET, SENSOR_STATE, SKILLS, STOPPING,
};

/// The local socket of the window that this user has open; `None` if there is no folder that is theirs alone.
///
/// On Linux, that folder goes when the session ends. On Windows, it is in the profile, that no other user opens.
#[must_use]
pub fn window_socket() -> Option<PathBuf> {
    let (variable, file) = if cfg!(windows) {
        ("LOCALAPPDATA", r"Tracewarden\window.sock")
    } else {
        ("XDG_RUNTIME_DIR", "tracewarden-window.sock")
    };
    let folder = PathBuf::from(std::env::var_os(variable)?);
    folder.is_absolute().then(|| folder.join(file))
}

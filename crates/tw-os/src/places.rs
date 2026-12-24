//! Where things are on this system.
//!
//! On Windows, what only changes with an update is in `Program Files`, which only administrators write, and the rest is in
//! `ProgramData`. Each socket has a folder of its own there, because the access list of the folder says who may connect.

#[cfg(unix)]
mod here {
    /// The configuration.
    pub const CONFIG: &str = "/etc/tracewarden/config.toml";
    /// The detection rules.
    pub const RULES: &str = "/etc/tracewarden/rules";
    /// The journal of events.
    pub const JOURNAL: &str = "/var/lib/tracewarden/journal";
    /// What bans remember.
    pub const BANS: &str = "/var/lib/tracewarden/bans.json";
    /// The devices seen.
    pub const DEVICES: &str = "/var/lib/tracewarden/devices.json";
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
    /// The detection rules.
    pub const RULES: &str = r"C:\Program Files\Tracewarden\rules";
    /// The journal of events.
    pub const JOURNAL: &str = r"C:\ProgramData\Tracewarden\state\journal";
    /// What bans remember.
    pub const BANS: &str = r"C:\ProgramData\Tracewarden\state\bans.json";
    /// The devices seen.
    pub const DEVICES: &str = r"C:\ProgramData\Tracewarden\state\devices.json";
    /// Where `tw-sensor` connects.
    pub const SENSOR_SOCKET: &str = r"C:\ProgramData\Tracewarden\sensor\sensor.sock";
    /// Where `tw-act` connects.
    pub const ACT_SOCKET: &str = r"C:\ProgramData\Tracewarden\act\act.sock";
    /// Where `tracewarden` and the application connect.
    pub const API_SOCKET: &str = r"C:\ProgramData\Tracewarden\api\api.sock";
}

pub use here::{ACT_SOCKET, API_SOCKET, BANS, CONFIG, DEVICES, JOURNAL, RULES, SENSOR_SOCKET};

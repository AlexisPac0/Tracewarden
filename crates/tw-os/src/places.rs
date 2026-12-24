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
    /// The log of `tw-core` when it is a service of Windows; systemd keeps its own.
    pub const CORE_LOG: &str = "/var/lib/tracewarden/tw-core.log";
    /// The log of `tw-act`, likewise.
    pub const ACT_LOG: &str = "/var/log/tw-act.log";
    /// The devices seen.
    pub const DEVICES: &str = "/var/lib/tracewarden/devices.json";
    /// What `tw-sensor` remembers: not where `tw-core` can write.
    pub const SENSOR_STATE: &str = "/var/lib/tracewarden-sensor";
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
    /// The log of `tw-core` when it is a service of Windows; systemd keeps its own.
    pub const CORE_LOG: &str = r"C:\ProgramData\Tracewarden\state\tw-core.log";
    /// The log of `tw-act`, likewise: not where `tw-core` can write.
    pub const ACT_LOG: &str = r"C:\ProgramData\Tracewarden\act-state\tw-act.log";
    /// The devices seen.
    pub const DEVICES: &str = r"C:\ProgramData\Tracewarden\state\devices.json";
    /// What `tw-sensor` remembers: not where `tw-core` can write.
    pub const SENSOR_STATE: &str = r"C:\ProgramData\Tracewarden\sensor-state";
    /// Where `tw-sensor` connects.
    pub const SENSOR_SOCKET: &str = r"C:\ProgramData\Tracewarden\sensor\sensor.sock";
    /// Where `tw-act` connects.
    pub const ACT_SOCKET: &str = r"C:\ProgramData\Tracewarden\act\act.sock";
    /// Where `tracewarden` and the application connect.
    pub const API_SOCKET: &str = r"C:\ProgramData\Tracewarden\api\api.sock";
}

pub use here::{
    ACT_LOG, ACT_SOCKET, API_SOCKET, BANS, CONFIG, CORE_LOG, DEVICES, JOURNAL, RULES,
    SENSOR_SOCKET, SENSOR_STATE,
};

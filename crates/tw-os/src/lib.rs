//! What differs between Linux and Windows, in one place (ADR 0031).
//!
//! The rest of the code asks this crate, and stays the same on both:
//!
//! - [`net`]: the local sockets between our programs;
//! - [`places`]: where the configuration, the rules and the state are;
//! - [`held`]: a file that does not outlive its writer;
//! - [`stop`]: being asked to stop;
//! - [`service`]: running for as long as the machine does;
//! - `access` (Windows only): who may read or write a folder, which Linux says with a mode;
//! - `family` (Linux only): what a process started;
//! - `registry` (Windows only): the settings of the system;
//! - `tools` (Windows only): the programs of the system that we ask;
//! - [`secrets`]: where passwords, keys and tokens are in a home of Windows;
//! - [`pairs`]: the processes that open one and go to the Internet, which one program knows on Linux, and two on Windows;
//! - [`script`]: what an interpreter runs;
//! - [`approvals`] and [`seal`]: what the owner said is normal, and what was in it;
//! - [`accounts`]: the users, as numbers;
//! - [`command`]: the words of a command of Windows, and what it looks like;
//! - [`control`]: the tools that let someone elsewhere control this machine;
//! - [`firewall`]: which ones are on, and the commands that turn them off;
//! - [`extensions`]: those of the browsers, and how each browser writes which ones it has;
//! - [`downloads`]: whether a file was downloaded, and from where;
//! - [`skills`]: what makes a skill of a coding assistant look like a trap;
//! - [`unseen`]: letters that nobody sees;
//! - [`xml`]: what Windows writes in XML;
//! - [`host_name`], [`user_id`] and [`is_admin`].

pub mod accounts;
pub mod approvals;
pub mod assistants;
pub mod base64;
pub mod certificate;
pub mod command;
pub mod control;
pub mod detour;
pub mod downloads;
pub mod extensions;
pub mod firewall;
pub mod held;
pub mod kept;
pub mod mining;
pub mod net;
pub mod network;
pub mod opener;
pub mod packages;
pub mod pairs;
pub mod pasted;
pub mod places;
pub mod script;
#[cfg(any(windows, test))]
mod sddl;
pub mod seal;
pub mod secrets;
pub mod service;
pub mod skills;
pub mod stop;
mod stopping;
pub mod unseen;
pub mod xml;

#[cfg(unix)]
pub mod family;

#[cfg(windows)]
pub mod access;
#[cfg(windows)]
pub mod registry;
#[cfg(windows)]
pub mod tools;

/// The version of the program. The packages say from which commit they are built, between two versions: see `packaging/version.sh`.
pub const VERSION: &str = match option_env!("TRACEWARDEN_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

/// The name of this machine, if it can be read.
#[must_use]
pub fn host_name() -> Option<String> {
    #[cfg(unix)]
    let name = nix::unistd::gethostname().ok();
    // Windows gives it to every program, services included.
    #[cfg(windows)]
    let name = std::env::var_os("COMPUTERNAME");
    name.map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
}

/// The number of whoever runs this program: see [`accounts`]. On Windows, the largest number if it cannot be known: nobody has it.
#[must_use]
pub fn user_id() -> u32 {
    #[cfg(unix)]
    return nix::unistd::getuid().as_raw();
    #[cfg(windows)]
    access::our_sid()
        .ok()
        .and_then(accounts::number)
        .unwrap_or(u32::MAX)
}

/// Whether this program has the rights of the administrator: root, or an elevated prompt.
#[must_use]
pub fn is_admin() -> bool {
    #[cfg(unix)]
    return nix::unistd::geteuid().is_root();
    #[cfg(windows)]
    access::is_admin()
}

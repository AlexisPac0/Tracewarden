//! Cutting the network of this machine, and giving it back (ADR 0051). On Windows, also shutting one program out of it (ADR 0050).
//!
//! On Linux, that is a table of `nftables` of our own, which a restart takes away. On Windows, rules of its firewall, which win over all those that allow.
//! Neither changes what was there. It takes the rights of an administrator, but for looking.

use tw_schema::{FilePath, ToolName};

#[cfg(unix)]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use linux::{cut, give_back, is_cut};
#[cfg(windows)]
pub use windows::{FUNCTIONS, cut, forget_old_cut, give_back, is_cut, let_in, shut_out_programs};

/// A program that is kept out of the network: on Windows. On Linux, only its connections are closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptOut {
    /// Its path.
    pub program: FilePath,
    /// The tool that it is, if it lets someone control this machine (ADR 0052).
    pub tool: Option<ToolName>,
    /// Whether its owner had it stopped (ADR 0061).
    pub named: bool,
}

/// Why the network cannot be cut here: the error of [`cut`] has the kind `NotFound` then.
pub const NO_FIREWALL: &str = if cfg!(windows) {
    "the firewall of Windows is off, or another one took its place"
} else {
    "nftables is not installed: there is no /usr/sbin/nft"
};

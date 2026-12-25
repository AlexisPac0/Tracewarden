//! Going through the disk (ADR 0025).

mod mounts;
mod walk;

pub use mounts::Mounts;
pub use nix::sys::stat::FileStat;
pub use walk::{Entry, Walk};

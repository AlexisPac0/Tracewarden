//! The homes of the users of Windows (ADR 0034): which files Windows must tell about, and which are turned to noise.
//!
//! - Windows is asked to write in its event log who opens the passwords and the keys, and who changes a few hundred ordinary files, the witnesses.
//!   This only makes the list: the script that reads the event log asks Windows, which takes a call that is unsafe here.
//! - The folders of each user are watched. When a file changes whose name promises something, its start is read, and `noise` says whether it still is
//!   what its name says. Windows does not tell who wrote it: `tw-core` finds it among the changes of the witnesses.

mod witness;

#[cfg(windows)]
mod watch;
#[cfg(windows)]
pub(crate) use watch::LIST;
#[cfg(windows)]
pub use watch::{Homes, of_people};

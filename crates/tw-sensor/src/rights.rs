//! Giving up a right that only the start needs (ADR 0022).

use std::io;

use caps::{CapSet, Capability};

/// Gives up `CAP_SYS_ADMIN`, nearly all of root, for good. To be called before any thread starts: each has rights
/// of its own.
///
/// # Errors
///
/// Fails if it is still there: the process must not go on with it.
pub fn give_up_admin() -> io::Result<()> {
    const ADMIN: Capability = Capability::CAP_SYS_ADMIN;
    // Not even a program started from here may have it back. This takes one more right, which the service
    // does not have: there, `NoNewPrivileges` does the same.
    let _ = caps::drop(None, CapSet::Bounding, ADMIN);
    for set in [CapSet::Effective, CapSet::Permitted, CapSet::Inheritable] {
        if caps::has_cap(None, set, ADMIN).map_err(io::Error::other)? {
            caps::drop(None, set, ADMIN).map_err(io::Error::other)?;
        }
    }
    if caps::has_cap(None, CapSet::Permitted, ADMIN).map_err(io::Error::other)? {
        return Err(io::Error::other("it is still there"));
    }
    Ok(())
}

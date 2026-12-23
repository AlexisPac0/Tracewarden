//! Giving up the rights that only the start needs (ADR 0022, ADR 0027).

use std::io;

use caps::{CapSet, Capability};

/// Those of the start: nearly all of root, then loading programs into the kernel and having them read its memory.
const OF_THE_START: [Capability; 3] = [
    Capability::CAP_SYS_ADMIN,
    Capability::CAP_BPF,
    Capability::CAP_PERFMON,
];

/// Gives them up, for good. To be called before any thread starts: each has rights of its own.
///
/// # Errors
///
/// Fails if one is still there: the process must not go on with it.
pub fn give_up_those_of_the_start() -> io::Result<()> {
    OF_THE_START.into_iter().try_for_each(give_up)
}

fn give_up(right: Capability) -> io::Result<()> {
    // Not even a program started from here may have it back. This takes one more right, which the service
    // does not have: there, `NoNewPrivileges` does the same.
    let _ = caps::drop(None, CapSet::Bounding, right);
    for set in [CapSet::Effective, CapSet::Permitted, CapSet::Inheritable] {
        if caps::has_cap(None, set, right).map_err(io::Error::other)? {
            caps::drop(None, set, right).map_err(io::Error::other)?;
        }
    }
    if caps::has_cap(None, CapSet::Permitted, right).map_err(io::Error::other)? {
        return Err(io::Error::other(format!("{right} is still there")));
    }
    Ok(())
}

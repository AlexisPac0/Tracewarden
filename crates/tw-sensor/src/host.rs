//! The name of this machine, in every event.

use tw_schema::{Hostname, ValidationError};

/// The host name, or `unknown` if the schema refuses it.
///
/// # Errors
///
/// Only if the placeholder no longer satisfies the schema.
pub(crate) fn this_host() -> Result<Hostname, ValidationError> {
    tw_os::host_name()
        .and_then(|name| Hostname::new(name).ok())
        .map_or_else(|| Hostname::new("unknown"), Ok)
}

//! From the settings of the firewall of Windows, which are in the registry.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use crate::registry::Hive;

/// The kinds of networks, by their name in the registry.
const NETWORKS: [(&str, &str); 3] = [
    ("DomainProfile", "company"),
    ("StandardProfile", "private"),
    ("PublicProfile", "public"),
];

/// The start of a service that never starts.
const DISABLED: u64 = 4;

/// The kinds of networks where the firewall of Windows is on: none if its service never starts.
///
/// # Errors
///
/// Fails if the registry cannot be read.
pub fn on(_root: &Path) -> io::Result<BTreeSet<&'static str>> {
    let service = Hive::Machine.number(r"SYSTEM\CurrentControlSet\Services\MpsSvc", "Start")?;
    if service == Some(DISABLED) {
        return Ok(BTreeSet::new());
    }
    let mut on = BTreeSet::new();
    for (key, name) in NETWORKS {
        let policy = format!(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\{key}");
        let own = format!(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{key}"
        );
        // What a company asks for wins.
        let state = match Hive::Machine.number(&policy, "EnableFirewall")? {
            Some(state) => Some(state),
            None => Hive::Machine.number(&own, "EnableFirewall")?,
        };
        if state != Some(0) {
            on.insert(name);
        }
    }
    Ok(on)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_of_this_machine_can_be_read() {
        assert!(on(Path::new(r"C:\")).is_ok());
    }
}

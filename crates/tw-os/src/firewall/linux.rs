//! From what systemd says that it runs.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use super::SERVICES;

/// The units that run now: a link for each, whatever is asked of it. Those that only set something at the start stay there.
const UNITS: &str = "run/systemd/units";

/// Its service runs even when it is off: this says whether it is on.
const UFW: &str = "etc/ufw/ufw.conf";

/// The firewalls that are on, for the machine whose files are in `root`. Whether their rules let everyone in is not looked at.
///
/// # Errors
///
/// Fails if this cannot be known: without systemd, with the kind `NotFound`.
pub fn on(root: &Path) -> io::Result<BTreeSet<&'static str>> {
    let units = root.join(UNITS);
    units.metadata()?;
    let runs = |name: &str| {
        units
            .join(format!("invocation:{name}.service"))
            .is_symlink()
    };
    let is_on = |name: &&str| runs(name) && (*name != "ufw" || is_enabled(&root.join(UFW)));
    Ok(SERVICES.into_iter().filter(is_on).collect())
}

/// Whether the settings of `ufw` say that it is on. As on, if they cannot be read: it is not seen going off by mistake.
fn is_enabled(settings: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(settings) else {
        return true;
    };
    let value = text.lines().rev().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        (name.trim().eq_ignore_ascii_case("enabled")).then_some(value)
    });
    value.is_some_and(|value| value.trim().trim_matches('"').eq_ignore_ascii_case("yes"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn a_firewall_is_on_while_systemd_runs_it() {
        let root = tempfile::tempdir().unwrap();
        let on = || on(root.path()).map(|on| on.into_iter().collect::<Vec<_>>());
        assert_eq!(on().unwrap_err().kind(), io::ErrorKind::NotFound);
        let units = root.path().join(UNITS);
        fs::create_dir_all(&units).unwrap();
        assert_eq!(on().unwrap(), Vec::<&str>::new());
        symlink("016b41", units.join("invocation:firewalld.service")).unwrap();
        symlink("016b42", units.join("invocation:ufw.service")).unwrap();
        fs::create_dir_all(root.path().join("etc/ufw")).unwrap();
        fs::write(root.path().join(UFW), "# x\nENABLED=no\nLOGLEVEL=low\n").unwrap();
        assert_eq!(on().unwrap(), ["firewalld"]);
        fs::write(root.path().join(UFW), "ENABLED=\"yes\"\n").unwrap();
        assert_eq!(on().unwrap(), ["firewalld", "ufw"]);
        fs::remove_file(units.join("invocation:firewalld.service")).unwrap();
        assert_eq!(on().unwrap(), ["ufw"]);
    }
}

//! Which programs were seen waiting, and where.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use tw_schema::Protocol;

use crate::store::Store;

/// The file in the state directory.
const FILE: &str = "ports.json";

/// Most places remembered. A program that takes one more each time has the oldest forgotten: it is told again.
const MAX_PLACES: usize = 2000;

/// Most bytes read back: far more than so many places take.
const MAX_FILE: usize = 16 << 20;

/// The ports the system picks for a program that asks for any.
const PICKED: std::ops::RangeInclusive<u16> = if cfg!(windows) {
    49152..=65535
} else {
    32768..=60999
};

/// The first of them: those of Windows go to the last port.
#[cfg(windows)]
pub(crate) const FIRST_PICKED: u16 = *PICKED.start();

/// Whether the system picks such a port.
pub(super) fn is_picked(port: u16) -> bool {
    PICKED.contains(&port)
}

/// A program, and where it waits.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Place {
    program: String,
    protocol: Protocol,
    /// `None` for a port the system picked: it is another one each time.
    port: Option<u16>,
    /// Whether others than this machine can come.
    open: bool,
}

impl Place {
    pub(super) fn of(program: &str, protocol: Protocol, on: SocketAddr) -> Self {
        let port = on.port();
        Self {
            program: lasting(program),
            protocol,
            port: (!is_picked(port)).then_some(port),
            open: !on.ip().is_loopback(),
        }
    }
}

/// The path of a program without what changes each time: the version of a Flatpak or of a snap, and the number of a process in
/// the path of one that is not where it says. On Windows, a folder named after a version.
fn lasting(program: &str) -> String {
    if program.contains('\\') {
        let parts: Vec<String> = program.split('\\').map(lasting_folder).collect();
        return parts.join("\\");
    }
    let mut parts: Vec<&str> = program.split('/').collect();
    // `/var/lib/flatpak/app/ID/x86_64/stable/COMMIT/files/…`, or the same in a home.
    let flatpak = parts.windows(2).position(|two| two == ["flatpak", "app"]);
    let changes = match (flatpak, parts.get(1)) {
        (Some(at), _) => at + 5,
        // `/snap/NAME/REVISION/…`
        (None, Some(&"snap")) => 3,
        // `/proc/PID/root/…`
        (None, Some(&"proc")) => 2,
        _ => return program.to_owned(),
    };
    if let Some(part) = parts.get_mut(changes) {
        *part = "*";
    }
    parts.join("/")
}

/// `app-1.0.9210` as `app-*`, `4.18.25110.5-0` as `*`, and `Spotify_1.2.3.0_x64__zpd` as `spotify_*_x64__zpd`, for a program of the Store.
/// In lower case, as Windows does not tell capitals apart.
fn lasting_folder(name: &str) -> String {
    let is_version = |part: &str| {
        let is_ours = |c: char| c.is_ascii_digit() || c == '.' || c == '-';
        part.contains('.')
            && part.starts_with(|c: char| c.is_ascii_digit())
            && part.chars().all(is_ours)
    };
    let name = name.to_ascii_lowercase();
    if name.strip_prefix("app-").is_some_and(is_version) {
        return "app-*".to_owned();
    }
    let parts: Vec<&str> = name
        .split('_')
        .map(|part| if is_version(part) { "*" } else { part })
        .collect();
    parts.join("_")
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum Format {
    #[serde(rename = "tw.ports/1")]
    V1,
}

/// Every place seen, the latest last.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Known {
    format: Format,
    places: Vec<Place>,
}

impl Default for Known {
    fn default() -> Self {
        Self {
            format: Format::V1,
            places: Vec::new(),
        }
    }
}

impl Known {
    pub(super) fn has(&self, place: &Place) -> bool {
        self.places.contains(place)
    }

    pub(super) fn learn(&mut self, place: Place) {
        if self.places.len() >= MAX_PLACES {
            self.places.remove(0);
        }
        self.places.push(place);
    }

    pub(super) fn save(&self, store: &Store) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        store.replace(FILE, &bytes)
    }
}

/// What the last run knew; `None` on the first one. A damaged file is reported, and the run is then like the first one.
pub(super) fn load(store: &Store) -> Option<Known> {
    let read = store.read(FILE, MAX_FILE).and_then(|bytes| {
        let parse = |bytes: Vec<u8>| serde_json::from_slice(&bytes).map_err(std::io::Error::other);
        bytes.map(parse).transpose()
    });
    read.unwrap_or_else(|error| {
        tracing::error!(
            path = %store.path(FILE).display(), %error,
            "cannot read the ports seen before: those open now are taken as known"
        );
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(program: &str, on: &str) -> Place {
        Place::of(program, Protocol::Tcp, on.parse().unwrap())
    }

    #[test]
    fn what_changes_each_time_does_not_make_it_new() {
        let app = "/var/lib/flatpak/app/org.x.Y/x86_64/stable";
        let home = "/home/a/.local/share/flatpak/app/org.x.Y/x86_64/stable";
        for (one, other) in [
            (
                format!("{app}/0a1b/files/bin/y"),
                format!("{app}/2c3d/files/bin/y"),
            ),
            (
                format!("{home}/0a1b/files/bin/y"),
                format!("{home}/2c3d/files/bin/y"),
            ),
            ("/snap/x/12/bin/x".to_owned(), "/snap/x/13/bin/x".to_owned()),
            ("/proc/12/root/x".to_owned(), "/proc/13/root/x".to_owned()),
        ] {
            assert_eq!(place(&one, "0.0.0.0:80"), place(&other, "0.0.0.0:80"));
        }
        for (one, other) in [
            (
                format!("{app}/0a1b/files/bin/y"),
                format!("{app}/0a1b/files/bin/z"),
            ),
            (
                "/var/lib/flatpak/app/a/x/s/1/f".to_owned(),
                "/var/lib/flatpak/app/b/x/s/1/f".to_owned(),
            ),
            ("/snap/x/12/bin/x".to_owned(), "/snap/y/12/bin/x".to_owned()),
            ("/opt/snap/12/x".to_owned(), "/opt/snap/13/x".to_owned()),
            ("/usr/bin/a".to_owned(), "/usr/bin/b".to_owned()),
        ] {
            assert_ne!(place(&one, "0.0.0.0:80"), place(&other, "0.0.0.0:80"));
        }
        for odd in ["", "/", "unknown", "/snap", "/proc/1", "/a/flatpak/app"] {
            assert_eq!(place(odd, "0.0.0.0:80"), place(odd, "0.0.0.0:80"));
        }
    }

    #[test]
    fn a_new_version_on_windows_does_not_make_it_new() {
        for (path, expected) in [
            (
                r"C:\Users\Al\AppData\Local\Discord\app-1.0.9210\Discord.exe",
                r"c:\users\al\appdata\local\discord\app-*\discord.exe",
            ),
            (
                r"C:\X\Platform\4.18.25110.5-0\X.exe",
                r"c:\x\platform\*\x.exe",
            ),
            (r"C:\A.B_1.2.3.0_x64__zp\B.exe", r"c:\a.b_*_x64__zp\b.exe"),
            (
                r"C:\python3.12\2024\app-x\1.exe",
                r"c:\python3.12\2024\app-x\1.exe",
            ),
        ] {
            assert_eq!(lasting(path), expected);
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_ports_that_windows_picks_count_as_any_other() {
        let at = |on| place("/x", on);
        assert_eq!(at("0.0.0.0:49152"), at("[::]:65535"));
        assert_ne!(at("0.0.0.0:49151"), at("0.0.0.0:49152"));
    }

    #[cfg(unix)]
    #[test]
    fn a_port_the_system_picks_counts_as_any_other_and_being_open_counts() {
        let at = |on| place("/x", on);
        assert_eq!(at("0.0.0.0:32768"), at("[::]:60999"));
        assert_ne!(at("0.0.0.0:32767"), at("0.0.0.0:32768"));
        assert_ne!(at("0.0.0.0:60999"), at("0.0.0.0:61000"));
        assert_ne!(at("127.0.0.1:80"), at("0.0.0.0:80"));
        assert_eq!(at("127.0.0.1:80"), at("[::1]:80"));
        assert_eq!(at("192.0.2.1:80"), at("0.0.0.0:80"));
    }

    #[test]
    fn the_oldest_is_forgotten_and_a_damaged_file_is_a_first_run() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        assert!(load(&store).is_none());
        let mut known = Known::default();
        let name = |n: usize| place(&format!("/{n}"), "0.0.0.0:80");
        for n in 0..=MAX_PLACES {
            known.learn(name(n));
        }
        known.save(&store).unwrap();
        let read = load(&store).unwrap();
        assert!(!read.has(&name(0)) && read.has(&name(1)) && read.has(&name(MAX_PLACES)));
        std::fs::write(
            store.path(FILE),
            "{\"format\":\"tw.ports/2\",\"places\":[]}",
        )
        .unwrap();
        assert!(load(&store).is_none());
    }
}

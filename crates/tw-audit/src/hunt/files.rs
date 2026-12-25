//! What is on the disk and should not: programs changed or added among those of the system, those that give the rights of root, and those
//! that take the place of another.

use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

use tw_program::disk::{Entry, Mounts, Walk};
use tw_schema::Privilege;
use tw_schema::alert::Severity;
use tw_schema::escape::escaped;

use super::{Kind, Notes, Place};
use crate::checks::accounts::FIRST_USER;
use crate::packages::{Change, compare_some};

const CHANGED: Kind = Kind {
    feature: "TW-FIL-002",
    check: "changed_program",
    title: "A program of the system is not the one that its package installed",
    severity: Severity::High,
    why: "`ssh`, `sudo` or `ps` replaced by a copy that keeps your passwords, or that hides the rest",
    honest: "you replaced it yourself, or `pip` did as root",
    next: "`sudo dnf reinstall PACKAGE` or `sudo apt install --reinstall PACKAGE`, then `sudo tracewarden verify`. See `tracewarden learn changed-programs`",
};

const STRANGER: Kind = Kind {
    feature: "TW-SUP-003",
    check: "stranger",
    title: "A program among those of the system comes from no package",
    severity: Severity::Medium,
    why: "Only packages put programs there. By hand, they go to /usr/local or to a home, so this one may want to pass for one of the system",
    honest: "the installer of a printer, of a driver or of an old program",
    next: "find what it is by its date: `ls -l FILE`. If nothing was installed that day, keep a copy and remove it",
};

const LOGIN_MODULE: Kind = Kind {
    feature: "TW-IDN-009",
    check: "stranger_module",
    title: "A module that checks passwords comes from no package",
    severity: Severity::Critical,
    why: "It sees each password that is typed, and can let someone in with one of its own",
    honest: "a reader of fingerprints or a login by face, installed by hand",
    next: "if you did not install it, unplug the network, and change your passwords from another device",
};

const PRELOAD: Kind = Kind {
    feature: "TW-EXE-008",
    check: "preload_everywhere",
    title: "A library is loaded into every program",
    severity: Severity::Critical,
    why: "Rootkits do it to hide files and processes from every tool, and to keep passwords. Nearly nobody else does",
    honest: "a few tools for memory or for logs. You would know",
    next: "read /etc/ld.so.preload. What tools say from now on may be false: start from a live USB key, then `tracewarden hunt --root /mnt`",
};

const ROOT_FOR_ALL: Kind = Kind {
    feature: "TW-EXE-010",
    check: "more_rights",
    title: "A program gives the rights of the system to whoever starts it, and comes from no package",
    severity: Severity::High,
    why: "A copy of a shell with this bit makes anyone root: the simplest way to come back",
    honest: "a virtual machine or a browser installed by hand has one",
    next: "`sudo chmod u-s,g-s FILE` takes the rights away without removing it. See `tracewarden learn setuid-programs`",
};

const IN_PLACE_OF: Kind = Kind {
    feature: "TW-EXE-007",
    check: "in_place_of",
    title: "A program has the name of one of the system, and comes before it",
    severity: Severity::High,
    why: "When you type `sudo` or `ssh`, this one starts, and can keep your password",
    honest: "a tool of yours that adds something to it",
    next: "read it. Until then, type the whole path: `/usr/bin/sudo`",
};

const DROPPED: Kind = Kind {
    feature: "TW-EXE-005",
    check: "dropped",
    title: "A program is hidden in a folder that anyone can write",
    severity: Severity::Medium,
    why: "This is where a program is dropped first, under a name that starts with a dot so that `ls` does not show it",
    honest: "the remains of an installer",
    next: "`file FILE` and its date say more. Do not run it. These folders are emptied by a restart",
};

const IN_DEV: Kind = Kind {
    feature: "TW-AUD-005",
    check: "file_in_dev",
    title: "An ordinary file is among the devices",
    severity: Severity::High,
    why: "/dev only holds devices. Nobody looks for a file there, which is why some rootkits keep theirs in it",
    honest: "a command that wrote to a device that was not there, such as `dd of=/dev/sdz`: its size says it",
    next: "look at what it holds before you remove it",
};

/// Where the programs of the system are.
const PROGRAMS: &[&str] = &["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"];

/// Where its libraries are.
const LIBRARIES: &[&str] = &[
    "/usr/lib/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
    "/usr/lib/x86_64-linux-gnu/",
    "/usr/lib/aarch64-linux-gnu/",
    "/lib/x86_64-linux-gnu/",
    "/lib/aarch64-linux-gnu/",
];

/// Commands that are given a password, or that show what an intruder hides.
const WORTH_FAKING: &[&str] = &[
    "sudo",
    "su",
    "doas",
    "pkexec",
    "run0",
    "passwd",
    "ssh",
    "ssh-add",
    "ssh-agent",
    "gpg",
    "login",
    "ps",
    "ss",
    "netstat",
    "lsof",
];

/// Folders of a home where shells look for programs, often before those of the system.
const OF_A_HOME: &[&str] = &[
    ".local/bin",
    "bin",
    ".cargo/bin",
    ".npm-global/bin",
    "go/bin",
];

pub(super) fn look(place: &Place<'_>, is_live: bool, done: &AtomicU64, notes: &mut Notes) {
    preload(place, notes);
    if place.owned.is_some() {
        changed(place, done, notes);
        strangers(place, notes);
    }
    fakes(place, notes);
    walk(place, is_live, notes);
}

/// Whether the file is right in one of these folders, and not further.
fn is_in(path: &[u8], folders: &[&str]) -> bool {
    folders.iter().any(|folder| {
        path.strip_prefix(folder.as_bytes())
            .is_some_and(|name| !name.contains(&b'/'))
    })
}

fn is_a_library(path: &[u8]) -> bool {
    let name = path.rsplit(|byte| *byte == b'/').next().unwrap_or(path);
    let is_one = name.ends_with(b".so") || name.windows(4).any(|part| part == b".so.");
    is_one && is_in(path, LIBRARIES)
}

/// The modules of PAM are in `security`, beside the libraries.
fn is_a_login_module(path: &[u8]) -> bool {
    let Some(at) = path.iter().rposition(|byte| *byte == b'/') else {
        return false;
    };
    let folder = path[..at].strip_suffix(b"security");
    path.ends_with(b".so")
        && folder.is_some_and(|folder| LIBRARIES.iter().any(|known| known.as_bytes() == folder))
}

fn preload(place: &Place<'_>, notes: &mut Notes) {
    let Some(text) = place.text("/etc/ld.so.preload", notes) else {
        return;
    };
    let libraries = text
        .split(|c: char| c.is_whitespace() || c == ':')
        .filter(|library| !library.is_empty());
    for library in libraries.filter(|library| !library.starts_with('#') && !place.is_owned(library))
    {
        notes.sign(&PRELOAD, format!("/etc/ld.so.preload: {library}"));
    }
}

fn changed(place: &Place<'_>, done: &AtomicU64, notes: &mut Notes) {
    let is_wanted = |path: &[u8]| {
        is_in(path, PROGRAMS)
            || is_a_library(path)
            || is_a_login_module(path)
            || path.starts_with(b"/usr/lib/systemd/")
            || path.starts_with(b"/lib/systemd/")
    };
    let found = match compare_some(place.machine, done, is_wanted) {
        Ok(found) => found,
        Err(error) => {
            notes.unknown(format!(
                "whether programs are those of their packages: {error}"
            ));
            return;
        }
    };
    notes.done.programs = found.files;
    if found.unreadable > 0 {
        notes.unknown(super::NOT_ROOT.to_owned());
    }
    for file in found.changed {
        // A mode or an owner that changed is for `verify`, unless it gives something.
        let matters = file
            .changes
            .iter()
            .any(|change| !matches!(change, Change::Owner));
        if matters {
            notes.sign(
                &CHANGED,
                format!(
                    "{} ({})",
                    escaped(file.path.as_bytes()).with_plain_backslashes(),
                    file.package
                ),
            );
        }
    }
}

/// Files that no package put there.
fn strangers(place: &Place<'_>, notes: &mut Notes) {
    let folders = PROGRAMS
        .iter()
        .chain(LIBRARIES)
        .map(|folder| folder.trim_end_matches('/').to_owned());
    let modules = LIBRARIES.iter().map(|folder| format!("{folder}security"));
    let mut seen = std::collections::BTreeSet::new();
    for folder in folders.chain(modules) {
        // `/bin` is `/usr/bin` on most systems.
        let Some(real) = place.tree.real(folder.as_bytes()) else {
            continue;
        };
        let real = String::from_utf8_lossy(&real).into_owned();
        if !seen.insert(real.clone()) {
            continue;
        }
        for name in place.names(&real, notes) {
            let path = format!("{real}/{name}");
            let bytes = path.as_bytes();
            let is_module = is_a_login_module(bytes);
            if !is_module && !is_a_library(bytes) && !is_in(bytes, PROGRAMS)
                || place.is_owned(&path)
            {
                continue;
            }
            // A link leads to a file that is looked at where it is.
            let Some(meta) = place
                .tree
                .meta(bytes, false)
                .filter(std::fs::Metadata::is_file)
            else {
                continue;
            };
            if meta.len() > 0 {
                notes.sign(if is_module { &LOGIN_MODULE } else { &STRANGER }, path);
            }
        }
    }
}

fn fakes(place: &Place<'_>, notes: &mut Notes) {
    let mut folders = vec!["/usr/local/bin".to_owned(), "/usr/local/sbin".to_owned()];
    for home in &place.homes {
        folders.extend(OF_A_HOME.iter().map(|folder| format!("{home}/{folder}")));
    }
    for folder in folders {
        for name in WORTH_FAKING {
            let path = format!("{folder}/{name}");
            if place
                .tree
                .meta(path.as_bytes(), true)
                .is_some_and(|meta| meta.is_file())
                && !place.is_owned(&path)
            {
                notes.sign(&IN_PLACE_OF, path);
            }
        }
    }
}

/// Goes through the disk, for what can be anywhere.
fn walk(place: &Place<'_>, is_live: bool, notes: &mut Notes) {
    // On the disk of another machine, everything is in one place.
    let text = if is_live {
        std::fs::read("/proc/self/mountinfo").unwrap_or_default()
    } else {
        Vec::new()
    };
    let mounts = Mounts::parse(&text);
    let stop = AtomicBool::new(false);
    let mut walk = Walk {
        root: place.machine.root(),
        borders: mounts.borders(),
        stop: &stop,
        pause: Duration::ZERO,
        looked_at: 0,
    };
    let folders = if is_live {
        mounts.to_walk()
    } else {
        vec![Path::new("/")]
    };
    let mut rights = |entry: &Entry<'_>| {
        let Some(stat) = entry.stat() else {
            return;
        };
        let Some(privilege) = entry.privilege(&stat, FIRST_USER) else {
            return;
        };
        let path = entry.path();
        if place.owned.is_none() || place.is_owned(&path) {
            return;
        }
        let how = match privilege {
            Privilege::Setuid => "setuid",
            Privilege::Setgid => "setgid",
            _ => "capabilities",
        };
        notes.sign(&ROOT_FOR_ALL, format!("{path} ({how})"));
    };
    for folder in folders {
        walk.go(folder, None, &mut rights);
    }
    let mut hidden = |entry: &Entry<'_>| {
        let path = entry.path();
        let is_mounted = path.contains("/.mount_");
        if !is_mounted
            && (path.contains("/.") || path.starts_with("/dev/shm/"))
            && is_a_program(entry)
        {
            notes.sign(&DROPPED, path);
        }
    };
    for folder in ["/tmp", "/var/tmp", "/dev/shm"] {
        walk.go(Path::new(folder), Some(4), &mut hidden);
    }
    if is_live {
        let mut device = |entry: &Entry<'_>| {
            let size = entry.stat().map_or(0, |stat| stat.st_size);
            notes.sign(&IN_DEV, format!("{} ({size} bytes)", entry.path()));
        };
        walk.go(Path::new("/dev"), Some(2), &mut device);
    }
    notes.done.files = walk.looked_at;
}

/// Whether it starts as a program of Linux does.
fn is_a_program(entry: &Entry<'_>) -> bool {
    let mut start = [0; 4];
    let opened = entry.stat().and_then(|stat| entry.open(&stat).ok());
    opened.is_some_and(|mut file| file.read_exact(&mut start).is_ok()) && start == *b"\x7fELF"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_compared_is_what_matters() {
        for path in ["/usr/bin/ssh", "/sbin/x"] {
            assert!(is_in(path.as_bytes(), PROGRAMS), "{path}");
        }
        assert!(!is_in(b"/usr/bin/x/y", PROGRAMS) && !is_in(b"/usr/lib/x", PROGRAMS));
        for path in [
            "/usr/lib64/libc.so.6",
            "/lib/x86_64-linux-gnu/libpam.so.0.85.1",
            "/usr/lib/a.so",
        ] {
            assert!(is_a_library(path.as_bytes()), "{path}");
        }
        assert!(
            !is_a_library(b"/usr/lib64/python3.14/a.so") && !is_a_library(b"/usr/lib64/a.sock")
        );
        for path in [
            "/usr/lib64/security/pam_unix.so",
            "/usr/lib/x86_64-linux-gnu/security/pam_x.so",
        ] {
            assert!(is_a_login_module(path.as_bytes()), "{path}");
        }
        assert!(
            !is_a_login_module(b"/usr/lib64/security/pam_filter/upperLOWER")
                && !is_a_login_module(b"/opt/security/a.so")
        );
    }
}

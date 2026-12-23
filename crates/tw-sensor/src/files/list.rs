//! Which files are watched, and one look at all of them.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use tw_schema::FileKind;

use super::known::{Known, Seen};
use super::look::Place;

/// Files that decide who gets in, who is root, and what runs with their rights.
const FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/crontab",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/environment",
    "/etc/profile",
    "/etc/bashrc",
    "/etc/bash.bashrc",
    "/etc/rc.local",
    "/etc/nsswitch.conf",
    "/etc/selinux/config",
    "/etc/ssh/sshd_config",
];

/// Folders whose every file counts, and how deep.
const FOLDERS: &[(&str, u32)] = &[
    ("/etc/sudoers.d", 1),
    ("/etc/pam.d", 1),
    // On Fedora, the common files of PAM and nsswitch.conf are links to these.
    ("/etc/authselect", 1),
    ("/etc/ssh/sshd_config.d", 1),
    ("/etc/ld.so.conf.d", 1),
    ("/etc/profile.d", 1),
    ("/etc/cron.d", 1),
    ("/etc/cron.hourly", 1),
    ("/etc/cron.daily", 1),
    ("/etc/cron.weekly", 1),
    ("/etc/cron.monthly", 1),
    // Fedora's, then Debian's.
    ("/var/spool/cron", 1),
    ("/var/spool/cron/crontabs", 1),
    // With the settings added to a unit, and what each target starts.
    ("/etc/systemd/system", 2),
    ("/etc/systemd/user", 2),
    ("/etc/udev/rules.d", 1),
    ("/etc/modules-load.d", 1),
    ("/etc/modprobe.d", 1),
    ("/etc/NetworkManager/dispatcher.d", 1),
    ("/etc/update-motd.d", 1),
    ("/etc/xdg/autostart", 1),
    ("/etc/tracewarden", 3),
];

/// In each home: who may log in with a key. The folder too: swapped for a link, it would lead
/// `sshd` elsewhere.
const IN_HOMES: &[&str] = &[
    ".ssh",
    ".ssh/authorized_keys",
    ".ssh/authorized_keys2",
    ".ssh/rc",
];

/// The name of [`IN_HOMES`] in [`Known::lists`].
const HOMES: &str = "homes";

/// Most files watched in folders. Real machines have a few hundred; past that, someone is filling a folder.
const MAX_FILES: usize = 8192;

/// A file found.
#[derive(Debug, Clone, Copy)]
pub(super) struct Found {
    pub(super) seen: Seen,
    /// The entry of the list it was found by.
    pub(super) list: &'static str,
}

/// One look at every file.
#[derive(Debug, Default)]
pub(super) struct Scan {
    /// What is there, by path.
    pub(super) found: BTreeMap<String, Found>,
    /// Paths that could not be looked at, and why: nothing is known of what is under them.
    pub(super) hidden: Vec<(String, String)>,
    /// Homes no account has any more, or not while `/etc/passwd` is being written. Not looked at:
    /// their files are neither gone nor of any use, and are compared again if the account is back.
    pub(super) left: BTreeSet<String>,
    /// The entries of the list looked at.
    pub(super) lists: BTreeSet<&'static str>,
    /// The file system of each home whose files were found.
    pub(super) homes: BTreeMap<String, u64>,
}

impl Scan {
    /// Whether nothing can be said of `path`.
    pub(super) fn is_hidden(&self, path: &str) -> bool {
        let hidden = self.hidden.iter().map(|(hidden, _)| hidden);
        hidden
            .chain(&self.left)
            .any(|hidden| is_under(path, hidden))
    }

    fn hide(&mut self, path: &str, error: &io::Error) {
        self.hidden.push((path.to_owned(), error.to_string()));
    }

    /// Looks at one file; returns its kind if it is there.
    fn look(
        &mut self,
        place: &Place,
        relative: &Path,
        path: String,
        list: &'static str,
        known: &Known,
    ) -> Option<FileKind> {
        match place.look(relative, known.files.get(&path)) {
            Ok(Some(seen)) => {
                self.found.insert(path, Found { seen, list });
                Some(seen.state.kind)
            }
            Ok(None) => None,
            Err(error) => {
                self.hide(&path, &error);
                None
            }
        }
    }

    /// Looks at what is in a folder, `depth` levels down.
    fn walk(
        &mut self,
        root: &Path,
        place: &Place,
        folder: &str,
        depth: u32,
        list: &'static str,
        known: &Known,
    ) {
        let entries = fs::read_dir(root.join(folder.trim_start_matches('/')))
            .and_then(|entries| entries.collect::<io::Result<Vec<_>>>());
        let entries = match entries {
            Ok(entries) => entries,
            Err(error) => return self.hide(folder, &error),
        };
        for entry in entries {
            if self.found.len() >= MAX_FILES {
                let full = io::Error::other(format!("more than {MAX_FILES} files to watch"));
                return self.hide(folder, &full);
            }
            let name = entry.file_name();
            let relative = Path::new(folder.trim_start_matches('/')).join(&name);
            let path = format!("{folder}/{}", readable(&name));
            let kind = self.look(place, &relative, path.clone(), list, known);
            // A name that had to be rewritten does not lead back to the folder.
            if kind == Some(FileKind::Folder) && depth > 1 && name.to_str().is_some() {
                self.walk(root, place, &path, depth - 1, list, known);
            }
        }
    }
}

/// Whether `path` is `folder` or in it.
pub(super) fn is_under(path: &str, folder: &str) -> bool {
    let rest = path.strip_prefix(folder);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Looks at every watched file under `root`, reading again only those that moved since `known`.
pub(super) fn scan(root: &Path, known: &Known) -> Scan {
    let mut scan = Scan::default();
    let place = match Place::system(root) {
        Ok(place) => place,
        Err(error) => {
            scan.hide("", &error);
            return scan;
        }
    };
    for list in FILES {
        scan.lists.insert(list);
        let relative = Path::new(list.trim_start_matches('/'));
        scan.look(&place, relative, (*list).to_owned(), list, known);
    }
    for (list, depth) in FOLDERS {
        scan.lists.insert(list);
        let relative = Path::new(list.trim_start_matches('/'));
        let kind = scan.look(&place, relative, (*list).to_owned(), list, known);
        if kind == Some(FileKind::Folder) {
            scan.walk(root, &place, list, *depth, list, known);
        }
    }
    scan.lists.insert(HOMES);
    match fs::read(root.join("etc/passwd")) {
        Ok(passwd) => {
            let homes = homes(&String::from_utf8_lossy(&passwd));
            for home in &homes {
                in_home(&mut scan, root, home, known);
            }
            let left = known.homes.keys().filter(|home| !homes.contains(*home));
            scan.left = left.cloned().collect();
        }
        // Without the list of homes, nothing is known of any.
        Err(error) => {
            for home in known.homes.keys() {
                scan.hide(home, &error);
            }
        }
    }
    scan
}

/// The homes of people and of root in `/etc/passwd`, which only root writes.
pub(crate) fn homes(passwd: &str) -> BTreeSet<String> {
    let home = |line: &str| {
        let mut fields = line.split(':').skip(2);
        let uid: u32 = fields.next()?.parse().ok()?;
        let home = fields.nth(2)?.trim_end_matches('/');
        let person = uid == 0 || (uid >= 1000 && uid != 65534);
        (person && home.starts_with('/')).then(|| home.to_owned())
    };
    passwd.lines().filter_map(home).collect()
}

fn in_home(scan: &mut Scan, root: &Path, home: &str, known: &Known) {
    let place = match Place::home(&root.join(home.trim_start_matches('/'))) {
        Ok(place) => place,
        Err(error) => return scan.hide(home, &error),
    };
    let before = scan.found.len();
    for name in IN_HOMES {
        scan.look(
            &place,
            Path::new(name),
            format!("{home}/{name}"),
            HOMES,
            known,
        );
    }
    if scan.found.len() > before {
        scan.homes.insert(home.to_owned(), place.device());
    } else if known
        .homes
        .get(home)
        .is_some_and(|device| *device != place.device())
    {
        scan.hide(home, &io::Error::other("this home is not mounted"));
    }
}

/// A file name as text. One that is not UTF-8 has its odd bytes written `\xff`, and its backslashes
/// doubled, so that two names never read the same.
pub(crate) fn readable(name: &OsStr) -> String {
    if let Some(name) = name.to_str() {
        return name.to_owned();
    }
    let mut text = String::new();
    for chunk in name.as_bytes().utf8_chunks() {
        text.push_str(&chunk.valid().replace('\\', "\\\\"));
        for byte in chunk.invalid() {
            // Writing to a `String` cannot fail.
            let _ = write!(text, "\\x{byte:02x}");
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_people_and_root_have_a_home_to_watch() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
                      alice:x:1000:1000:A,B:/home/alice/:/bin/bash\n\
                      toor:x:0:0::/root:/bin/sh\n\
                      nobody:x:65534:65534::/nonexistent:/bin/false\n\
                      none:x:1001:1001:::/bin/sh\n\
                      slash:x:1002:1002::/:/bin/sh\n\
                      odd:x:1003\n\nword\n";
        assert_eq!(Vec::from_iter(homes(passwd)), ["/home/alice", "/root"]);
    }

    #[test]
    fn two_names_never_read_the_same() {
        let read = |bytes: &[u8]| readable(OsStr::from_bytes(bytes));
        // As systemd writes them: left alone.
        assert_eq!(
            read(br"dev-disk-by\x2duuid.swap"),
            r"dev-disk-by\x2duuid.swap"
        );
        assert_eq!(read(b"a\xffb"), r"a\xffb");
        assert_eq!(read(b"a\\xff\xff"), r"a\\xff\xff");
        assert_ne!(read(b"\xff"), read(b"\xfe"));
    }

    #[test]
    fn what_is_under_a_hidden_path_is_hidden() {
        let mut scan = Scan::default();
        scan.hide("/etc/cron.d", &io::Error::other("x"));
        for (path, hidden) in [
            ("/etc/cron.d", true),
            ("/etc/cron.d/x", true),
            ("/etc/cron.daily", false),
            ("/etc", false),
        ] {
            assert_eq!(scan.is_hidden(path), hidden, "{path}");
        }
    }
}

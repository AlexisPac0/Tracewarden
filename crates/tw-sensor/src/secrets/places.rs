//! Where secrets are, in each home, and the marks that make the kernel ask.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::OFlag;
use tw_schema::Secret;

use crate::files::list::homes;
use crate::files::look::Place;

/// The passwords of Firefox, the key they are locked with, and its cookies, those just written included.
const FIREFOX: &[&str] = &[
    "logins.json",
    "logins-backup.json",
    "key4.db",
    "cookies.sqlite",
    "cookies.sqlite-wal",
];

/// The same for Chrome, with the cards it fills in forms.
const CHROME: &[&str] = &[
    "Login Data",
    "Login Data For Account",
    "Cookies",
    "Web Data",
];

/// Where Firefox and those made from it keep their profiles, in a home or in what stands for one.
const FIREFOX_PROFILES: &[&str] = &[
    ".mozilla/firefox",
    ".config/mozilla/firefox",
    ".librewolf",
    ".config/librewolf/librewolf",
    ".waterfox",
    ".zen",
    ".config/zen",
    ".thunderbird",
];

/// Where Chrome and those made from it keep theirs, in the folder of settings.
const CHROME_PROFILES: &[&str] = &[
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-unstable",
    "chromium",
    "BraveSoftware/Brave-Browser",
    "microsoft-edge",
    "vivaldi",
    "opera",
];

/// Most names followed at one `*`, and most files watched in all: past that, someone is filling a folder.
const MAX_NAMES: usize = 256;
const MAX_FILES: usize = 4096;

/// Whether a file of this name, in a folder that holds this kind of secret, is one.
pub(super) fn is_named(secret: Secret, name: &str) -> bool {
    match secret {
        Secret::Browser => FIREFOX.contains(&name) || CHROME.contains(&name),
        Secret::SshKey => name.starts_with("id_") && !name.ends_with(".pub"),
        Secret::Keyring => [".keyring", ".keystore", ".kwl"]
            .iter()
            .any(|end| name.ends_with(end)),
        Secret::GpgKey => name.ends_with(".key"),
        // Devices, not files of a home: see `capture`.
        Secret::Camera | Secret::Microphone => false,
    }
}

/// Whether a file of this name may be a secret, whatever its folder.
pub(super) fn may_be_named(name: &str) -> bool {
    Secret::ALL.into_iter().any(|secret| is_named(secret, name))
}

/// The folders to look in, in a home. A `*` stands for each name there is.
fn folders() -> Vec<(Secret, String)> {
    let mut all = Vec::new();
    // Flatpak gives each program a home of its own, and so does Snap.
    for (home, settings) in [
        ("", ".config/"),
        (".var/app/*/", ".var/app/*/config/"),
        ("snap/*/common/", "snap/*/common/"),
        ("snap/*/*/", "snap/*/*/.config/"),
    ] {
        for profiles in FIREFOX_PROFILES {
            all.push((Secret::Browser, format!("{home}{profiles}/*")));
        }
        if !home.is_empty() {
            // Where Flatpak puts what is in `~/.config` elsewhere.
            all.push((Secret::Browser, format!("{settings}mozilla/firefox/*")));
        }
        for profiles in CHROME_PROFILES {
            for inside in ["", "/*", "/*/Network"] {
                all.push((Secret::Browser, format!("{settings}{profiles}{inside}")));
            }
        }
    }
    all.extend([
        (Secret::SshKey, ".ssh".to_owned()),
        (Secret::Keyring, ".local/share/keyrings".to_owned()),
        (Secret::Keyring, ".local/share/kwalletd".to_owned()),
        (Secret::GpgKey, ".gnupg/private-keys-v1.d".to_owned()),
    ]);
    all
}

/// A file: its device and its inode.
pub(super) type FileId = (u64, u64);

/// What is watched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Watched {
    /// The secrets, by what they are: a name can change.
    pub(super) files: HashMap<FileId, (Secret, String)>,
    /// The folders they are in, which are watched for those to come.
    pub(super) folders: BTreeMap<String, (Secret, FileId)>,
}

/// Looks for every secret of the machine at `root`. `mark` is given each file and folder that `before` did not
/// have. What could not be looked at is given to `hidden`, with the reason.
pub(super) fn look(
    root: &Path,
    before: &Watched,
    mark: &mut dyn FnMut(&File, bool) -> io::Result<()>,
    hidden: &mut dyn FnMut(&str, &io::Error),
) -> Watched {
    let mut watched = Watched::default();
    let passwd = match fs::read(root.join("etc/passwd")) {
        Ok(passwd) => String::from_utf8_lossy(&passwd).into_owned(),
        Err(error) => {
            hidden("/etc/passwd", &error);
            return before.clone();
        }
    };
    let marked: HashSet<FileId> = before
        .files
        .keys()
        .copied()
        .chain(before.folders.values().map(|(_, id)| *id))
        .collect();
    let folders = folders();
    for home in homes(&passwd) {
        let place = match Place::home(&root.join(home.trim_start_matches('/'))) {
            Ok(place) => place,
            // An account whose home was never made.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                hidden(&home, &error);
                continue;
            }
        };
        for (secret, pattern) in &folders {
            for folder in expand(&place, pattern) {
                let mut look = Look {
                    place: &place,
                    home: &home,
                    marked: &marked,
                    watched: &mut watched,
                    mark,
                    hidden,
                };
                look.folder(*secret, &folder);
            }
        }
    }
    watched
}

struct Look<'a> {
    place: &'a Place,
    home: &'a str,
    marked: &'a HashSet<FileId>,
    watched: &'a mut Watched,
    mark: &'a mut dyn FnMut(&File, bool) -> io::Result<()>,
    hidden: &'a mut dyn FnMut(&str, &io::Error),
}

impl Look<'_> {
    /// Watches the secrets of a folder, and the folder if it has any.
    fn folder(&mut self, secret: Secret, folder: &str) {
        // Two patterns can lead to it.
        if self
            .watched
            .folders
            .contains_key(&format!("{}/{folder}", self.home))
        {
            return;
        }
        let names = match self.place.list(Path::new(folder)) {
            Ok(names) => names,
            Err(Errno::ENOENT | Errno::ENOTDIR) => return,
            Err(error) => return self.hide(folder, &error.into()),
        };
        let mut found = false;
        for name in names.iter().filter(|name| is_named(secret, name)) {
            let path = format!("{folder}/{name}");
            match self.secret(secret, &path) {
                Ok(is_there) => found |= is_there,
                Err(error) => self.hide(&path, &error),
            }
        }
        if !found {
            return;
        }
        let watched = self.open(folder).and_then(|opened| {
            let Some((file, id)) = opened else {
                return Ok(());
            };
            self.watch(&file, id, true)?;
            let path = format!("{}/{folder}", self.home);
            self.watched.folders.insert(path, (secret, id));
            Ok(())
        });
        if let Err(error) = watched {
            self.hide(folder, &error);
        }
    }

    /// Watches a secret; returns whether it is there.
    fn secret(&mut self, secret: Secret, path: &str) -> io::Result<bool> {
        if self.watched.files.len() >= MAX_FILES {
            return Err(io::Error::other(format!("more than {MAX_FILES} secrets")));
        }
        let Some((file, id)) = self.open(path)? else {
            return Ok(false);
        };
        let kind = file.metadata()?.file_type();
        if kind.is_symlink() {
            return Err(io::Error::other("it is a link, and is not followed"));
        }
        if !kind.is_file() {
            return Ok(false);
        }
        self.watch(&file, id, false)?;
        let path = format!("{}/{path}", self.home);
        self.watched.files.insert(id, (secret, path));
        Ok(true)
    }

    fn hide(&mut self, path: &str, error: &io::Error) {
        (self.hidden)(&format!("{}/{path}", self.home), error);
    }

    /// Holds a file without opening it.
    fn open(&self, path: &str) -> io::Result<Option<(File, FileId)>> {
        let file = match self.place.at(Path::new(path), OFlag::O_PATH) {
            Ok(file) => File::from(file),
            // Gone since the folder was listed.
            Err(Errno::ENOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let meta = file.metadata()?;
        Ok(Some((file, (meta.dev(), meta.ino()))))
    }

    fn watch(&mut self, file: &File, id: FileId, is_folder: bool) -> io::Result<()> {
        if self.marked.contains(&id) {
            return Ok(());
        }
        (self.mark)(file, is_folder)
    }
}

/// The folders that `pattern` stands for. Those that cannot be listed have none.
fn expand(place: &Place, pattern: &str) -> Vec<String> {
    let mut found = vec![String::new()];
    let mut parts = pattern.split('/').peekable();
    while let Some(part) = parts.next() {
        found = found
            .into_iter()
            .flat_map(|folder| {
                let join = |name: &str| match folder.is_empty() {
                    true => name.to_owned(),
                    false => format!("{folder}/{name}"),
                };
                if part != "*" {
                    return vec![join(part)];
                }
                let names = place.list(Path::new(&folder)).unwrap_or_default();
                let names = names.iter().take(MAX_NAMES);
                names.map(|name| join(name)).collect()
            })
            .collect();
        // Nothing to look for further down in a folder that is not there.
        if parts.peek().is_some() && part != "*" {
            found.retain(|folder| place.at(Path::new(folder), OFlag::O_PATH).is_ok());
        }
    }
    found
}

/// What the file at `path` is.
pub(super) fn id(path: &Path) -> Option<FileId> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// The name of an open file for calls that take a path: the file itself, wherever it is by now.
pub(super) fn itself(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

#[cfg(test)]
mod tests;

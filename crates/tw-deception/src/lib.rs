//! Decoys: false secrets that nothing has a reason to open (`TW-DEC-002`, ADR 0056).
//!
//! Anything that touches a decoy is suspicious by definition, which gives alerts with almost no false positives.
//!
//! The owner puts them in their home, and nobody else. Each ends with a word that has a [mark](is_decoy), computed from the rest of it: `tw-sensor` knows a decoy by
//! what is in it, and whoever wants to tell it from a real file has to open it, which is what is told. Nothing in a decoy opens anything.
//!
//! The SSH tarpit (`TW-DEC-001`) and the honeypots will come here too.

mod content;
mod place;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde::Serialize;
use tw_os::secrets;

pub use content::{MOST_BYTES, is_decoy};

/// What a decoy seems to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The passwords of someone who writes them down.
    Passwords,
    /// The key of a wallet of cryptocurrency.
    Wallet,
    /// The key that opens a whole account of a cloud.
    Cloud,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 3] = [Self::Passwords, Self::Wallet, Self::Cloud];

    /// Its names, one for each [`Wording`]. All are in [`secrets::DECOYS`].
    #[must_use]
    pub fn name(self, wording: Wording) -> &'static str {
        match (self, wording) {
            (Self::Passwords, Wording::English) => "passwords.txt",
            (Self::Passwords, Wording::French) => "mots de passe.txt",
            (Self::Wallet, Wording::English) => "wallet private key.txt",
            (Self::Wallet, Wording::French) => "wallet cle privee.txt",
            // Amazon gives it this name whatever the language.
            (Self::Cloud, _) => "rootkey.csv",
        }
    }

    fn of_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| {
            [Wording::English, Wording::French]
                .into_iter()
                .any(|wording| kind.name(wording) == name)
        })
    }
}

/// The language that a decoy is written in: the one of its owner, or it would stand out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Wording {
    /// English.
    #[default]
    English,
    /// French.
    French,
}

/// A decoy that is there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decoy {
    /// What it seems to be.
    pub kind: Kind,
    /// Where it is.
    pub path: PathBuf,
}

/// What became of a decoy that was to be put.
#[derive(Debug)]
pub enum Put {
    /// It was written.
    New(Decoy),
    /// One of this kind was there.
    Known(Decoy),
    /// Its place is taken by a file that is not a decoy, which was left alone.
    Taken(PathBuf),
    /// It could not be written.
    Failed(PathBuf, io::Error),
}

/// Puts what is missing of the decoys in `home`. It is for the owner of the home to do, and never for root: whoever owns it could lead root elsewhere.
#[must_use]
pub fn put(home: &Path, wording: Wording) -> Vec<Put> {
    let there = list(home);
    let put_one = |kind: Kind| {
        if let Some(known) = there.iter().find(|decoy| decoy.kind == kind) {
            return Put::Known(known.clone());
        }
        let path = place::of(home, kind).join(kind.name(wording));
        match write(&path, kind, wording) {
            Ok(()) => Put::New(Decoy { kind, path }),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Put::Taken(path),
            Err(error) => Put::Failed(path, error),
        }
    };
    Kind::ALL.into_iter().map(put_one).collect()
}

/// The decoys of `home`, wherever its owner moved them, as long as `tw-sensor` looks there: in the home, or in a folder of it that is not hidden.
#[must_use]
pub fn list(home: &Path) -> Vec<Decoy> {
    let mut found = Vec::new();
    for folder in place::all(home) {
        for name in secrets::DECOYS {
            let path = folder.join(name);
            if let Some(kind) = Kind::of_name(name).filter(|_| has_the_mark(&path)) {
                found.push(Decoy { kind, path });
            }
        }
    }
    found.sort_by_key(|decoy| Kind::ALL.iter().position(|kind| *kind == decoy.kind));
    found
}

/// Takes away the decoys of `home`, and nothing else: a file without the mark is one of the owner. Says what became of each.
#[must_use]
pub fn remove(home: &Path) -> Vec<(Decoy, io::Result<()>)> {
    let take = |decoy: Decoy| {
        let done = fs::remove_file(&decoy.path);
        (decoy, done)
    };
    list(home).into_iter().map(take).collect()
}

/// Whether the file at `path` is a decoy. A link is not followed, and nothing larger than a decoy is read.
fn has_the_mark(path: &Path) -> bool {
    let read = || -> io::Result<bool> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.len() > MOST_BYTES {
            return Ok(false);
        }
        let mut content = Vec::new();
        File::open(path)?
            .take(MOST_BYTES)
            .read_to_end(&mut content)?;
        Ok(is_decoy(&content))
    };
    read().unwrap_or(false)
}

fn write(path: &Path, kind: Kind, wording: Wording) -> io::Result<()> {
    let content = content::of(kind, wording)?;
    let mut options = OpenOptions::new();
    // Never over a file, nor through a link.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // As careful as someone who keeps passwords in a file can be.
        options.mode(0o600);
    }
    let written = options.open(path)?.write_all(content.as_bytes());
    if written.is_err() {
        // Half of one has no mark, and would stay for ever.
        let _ = fs::remove_file(path);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        for folder in ["Documents", "Downloads", ".config"] {
            fs::create_dir(home.path().join(folder)).unwrap();
        }
        home
    }

    fn paths(home: &Path) -> Vec<String> {
        let inside = |decoy: Decoy| {
            let path = decoy.path.strip_prefix(home).unwrap().to_path_buf();
            path.to_string_lossy().replace('\\', "/")
        };
        list(home).into_iter().map(inside).collect()
    }

    #[test]
    fn they_are_put_once_found_and_taken_away() {
        let home = home();
        let home = home.path();
        assert!(list(home).is_empty());
        let put_now = put(home, Wording::English);
        assert!(put_now.iter().all(|one| matches!(one, Put::New(_))));
        let there = [
            "Documents/passwords.txt",
            "Documents/wallet private key.txt",
            "Downloads/rootkey.csv",
        ];
        assert_eq!(paths(home), there);

        // Not a second time, even for someone who changed the language of the session.
        let again = put(home, Wording::French);
        assert!(again.iter().all(|one| matches!(one, Put::Known(_))));
        assert_eq!(paths(home), there);

        // Moved by its owner, it is still one.
        fs::rename(
            home.join("Downloads/rootkey.csv"),
            home.join("Documents/rootkey.csv"),
        )
        .unwrap();
        assert_eq!(paths(home)[2], "Documents/rootkey.csv");

        assert!(remove(home).iter().all(|(_, done)| done.is_ok()));
        assert!(list(home).is_empty());
        assert_eq!(fs::read_dir(home.join("Documents")).unwrap().count(), 0);
    }

    #[test]
    fn a_file_of_the_owner_is_left_alone() {
        let home = home();
        let home = home.path();
        let mine = home.join("Documents/mots de passe.txt");
        fs::write(&mine, "gmail: azerty\n").unwrap();
        let done = put(home, Wording::French);
        assert!(matches!(&done[0], Put::Taken(path) if *path == mine));
        assert!(matches!(&done[1], Put::New(_)));
        assert_eq!(paths(home).len(), 2);
        assert_eq!(remove(home).len(), 2);
        assert_eq!(fs::read_to_string(&mine).unwrap(), "gmail: azerty\n");
    }

    #[test]
    fn one_that_its_owner_writes_in_is_theirs() {
        let home = home();
        let home = home.path();
        let _ = put(home, Wording::English);
        let path = home.join("Documents/passwords.txt");
        let mut content = fs::read_to_string(&path).unwrap();
        content.push_str("my real bank: hunter2\n");
        fs::write(&path, content).unwrap();
        assert_eq!(remove(home).len(), 2);
        assert!(path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn nobody_else_reads_them_and_no_link_is_followed() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let home = home();
        let home = home.path();
        let elsewhere = tempfile::tempdir().unwrap();
        fs::remove_dir(home.join("Downloads")).unwrap();
        symlink(elsewhere.path(), home.join("Downloads")).unwrap();
        let _ = put(home, Wording::English);
        assert_eq!(fs::read_dir(elsewhere.path()).unwrap().count(), 0);
        assert_eq!(paths(home)[2], "Documents/rootkey.csv");
        let mode = |path: &str| fs::metadata(home.join(path)).unwrap().permissions().mode();
        assert_eq!(mode("Documents/passwords.txt") & 0o777, 0o600);

        // A link to a decoy is not one: it may lead to the one of someone else.
        fs::rename(
            home.join("Documents/passwords.txt"),
            elsewhere.path().join("passwords.txt"),
        )
        .unwrap();
        symlink(
            elsewhere.path().join("passwords.txt"),
            home.join("Documents/passwords.txt"),
        )
        .unwrap();
        assert_eq!(paths(home).len(), 2);
    }

    #[test]
    fn each_name_is_one_that_the_sensor_looks_for() {
        for kind in Kind::ALL {
            for wording in [Wording::English, Wording::French] {
                let name = kind.name(wording);
                assert!(secrets::DECOYS.contains(&name), "{name}");
                assert_eq!(Kind::of_name(name), Some(kind));
            }
        }
        for name in secrets::DECOYS {
            assert!(Kind::of_name(name).is_some(), "{name}");
        }
    }
}

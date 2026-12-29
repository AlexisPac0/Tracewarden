//! Where decoys go in a home, and where they are looked for.

use std::fs;
use std::path::{Path, PathBuf};

use crate::Kind;

/// Most folders looked at in a home.
const MOST_FOLDERS: usize = 256;

/// The folder where the owner would keep this.
pub(crate) fn of(home: &Path, kind: Kind) -> PathBuf {
    let documents = || own_folder(home, "DOCUMENTS", "Documents");
    let folder = match kind {
        Kind::Passwords | Kind::Wallet => documents(),
        Kind::Cloud => own_folder(home, "DOWNLOAD", "Downloads").or_else(documents),
    };
    folder.unwrap_or_else(|| home.to_owned())
}

/// The home, and its folders that are not hidden. None is a link: `tw-sensor` follows none.
pub(crate) fn all(home: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(home).into_iter().flatten().flatten();
    let mut folders: Vec<PathBuf> = entries
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .map(|entry| entry.path())
        .filter(|folder| is_of(home, folder))
        .take(MOST_FOLDERS)
        .collect();
    folders.sort();
    folders.insert(0, home.to_owned());
    folders
}

/// The folder of `home` that the desktop calls `key`, in the language of its owner: `Téléchargements`, `Dokumente`. Without a desktop that says it, `usual`.
fn own_folder(home: &Path, key: &str, usual: &str) -> Option<PathBuf> {
    let settings = fs::read_to_string(home.join(".config/user-dirs.dirs")).unwrap_or_default();
    let named = settings.lines().find_map(|line| {
        let value = line.trim().strip_prefix("XDG_")?.strip_prefix(key)?;
        value.strip_prefix("_DIR=\"$HOME/")?.strip_suffix('"')
    });
    [named, Some(usual)]
        .into_iter()
        .flatten()
        // One right in the home, where decoys are looked for.
        .filter(|name| !name.is_empty() && !name.starts_with('.') && !name.contains('/'))
        .map(|name| home.join(name))
        .find(|folder| is_of(home, folder))
}

/// Whether it is a folder, on the same disk as the home: `tw-sensor` looks no further.
fn is_of(home: &Path, folder: &Path) -> bool {
    let is_folder = fs::symlink_metadata(folder).is_ok_and(|meta| meta.is_dir());
    #[cfg(unix)]
    let is_near = {
        use std::os::unix::fs::MetadataExt as _;
        let device = |path: &Path| fs::metadata(path).ok().map(|meta| meta.dev());
        device(home) == device(folder)
    };
    #[cfg(windows)]
    let is_near = home.is_dir();
    is_folder && is_near
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn they_go_where_the_owner_keeps_such_things() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        // A server has no such folder.
        assert_eq!(of(home, Kind::Cloud), home);
        fs::create_dir(home.join("Documents")).unwrap();
        assert_eq!(of(home, Kind::Cloud), home.join("Documents"));
        for folder in ["Téléchargements", "Downloads", ".config", "Dokumente"] {
            fs::create_dir(home.join(folder)).unwrap();
        }
        assert_eq!(of(home, Kind::Cloud), home.join("Downloads"));
        let settings = |documents: &str| {
            let text = format!(
                "# By xdg-user-dirs-update\nXDG_DOCUMENTS_DIR=\"{documents}\"\nXDG_DOWNLOAD_DIR=\"$HOME/Téléchargements\"\n"
            );
            fs::write(home.join(".config/user-dirs.dirs"), text).unwrap();
        };
        settings("$HOME/Dokumente");
        assert_eq!(of(home, Kind::Cloud), home.join("Téléchargements"));
        assert_eq!(of(home, Kind::Passwords), home.join("Dokumente"));
        // Elsewhere, or deeper: nobody would look there.
        for documents in ["/mnt/data", "$HOME/a/b", "$HOME/", "$HOME/.hidden"] {
            settings(documents);
            assert_eq!(of(home, Kind::Passwords), home.join("Documents"));
        }
    }

    #[test]
    fn hidden_folders_are_not_looked_at() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        for folder in [".config", "Documents", "Music"] {
            fs::create_dir(home.join(folder)).unwrap();
        }
        fs::write(home.join("a file"), "").unwrap();
        let folders = all(home);
        assert_eq!(
            folders,
            [home.to_owned(), home.join("Documents"), home.join("Music")]
        );
    }
}

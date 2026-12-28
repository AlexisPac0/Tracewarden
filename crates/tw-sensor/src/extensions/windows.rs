//! The files of the browsers in the homes of Windows.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use tw_os::extensions::BROWSERS;
use tw_schema::FilePath;

/// Opens each file where a browser writes its extensions, at most `most`. No link is followed: whoever made one could have us connect to another machine, and prove who
/// we are (ADR 0042).
pub(super) fn find(root: &Path, most: usize) -> BTreeMap<FilePath, File> {
    let mut found = BTreeMap::new();
    for home in folders_in(&root.join("Users")) {
        for browser in BROWSERS {
            let Some(profiles) = folder(&home, browser.profiles) else {
                continue;
            };
            for profile in folders_in(&profiles) {
                for name in browser.family.files() {
                    let path = profile.join(name);
                    if !fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()) {
                        continue;
                    }
                    let shown = FilePath::new(path.to_string_lossy());
                    if let (Ok(shown), Ok(file)) = (shown, File::open(&path)) {
                        found.insert(shown, file);
                    }
                    if found.len() >= most {
                        return found;
                    }
                }
            }
        }
    }
    found
}

/// The folder at `path` in `home`, if none of its parts is a link.
fn folder(home: &Path, path: &str) -> Option<PathBuf> {
    let mut place = home.to_path_buf();
    for part in Path::new(path).components() {
        place.push(part);
        if !is_a_folder(&place) {
            return None;
        }
    }
    Some(place)
}

fn folders_in(path: &Path) -> Vec<PathBuf> {
    let names = fs::read_dir(path).into_iter().flatten().flatten();
    names
        .map(|entry| entry.path())
        .filter(|path| is_a_folder(path))
        .collect()
}

/// A folder, and not a link to one.
fn is_a_folder(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

//! The witnesses: ordinary files of a user that Windows is asked to watch.
//!
//! A ransomware goes through every file, so it changes them too, and Windows says who did. They are real files, spread over the folders: nothing is
//! added to a home, and someone who works changes one or two at a time.

use std::collections::BTreeSet;
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};

use crate::noise;

/// How many for each user.
pub(super) const WANTED: usize = 200;

/// How many files are looked at, at most: a home can have a million.
const MOST_SEEN: usize = 50_000;

/// How deep to go.
const DEPTH: usize = 6;

/// Folders of a home that hold no work of the user, or that tools fill by themselves.
const LEFT_OUT: &[&str] = &["appdata", "node_modules", "target", "__pycache__", "venv"];

/// Whether a folder of this name is left out. One that begins with a dot belongs to a program.
pub(super) fn is_left_out(name: &str) -> bool {
    name.starts_with(['.', '$']) || LEFT_OUT.iter().any(|one| one.eq_ignore_ascii_case(name))
}

/// Whether the content of a file is on this disk. One that is only in the cloud would be fetched by whoever reads it.
pub(super) fn is_here(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        /// Offline, or fetched when it is opened, or when it is read.
        const ELSEWHERE: u32 = 0x1000 | 0x4_0000 | 0x40_0000;
        meta.file_attributes() & ELSEWHERE == 0
    }
    #[cfg(unix)]
    {
        meta.is_file()
    }
}

/// Files of `home` to be its witnesses: those of `kept` that are still there, and others if there are too few.
pub(super) fn choose(home: &Path, kept: &BTreeSet<PathBuf>) -> BTreeSet<PathBuf> {
    let is_file = |path: &&PathBuf| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file());
    let mut chosen: BTreeSet<PathBuf> = kept.iter().filter(is_file).cloned().collect();
    if chosen.len() >= WANTED {
        return chosen;
    }
    let mut folders = files_by_folder(home);
    // One of each folder in turn, the first then the last: whatever the order, one of them comes early.
    let mut from_start = true;
    while chosen.len() < WANTED && !folders.is_empty() {
        for files in &mut folders {
            let next = if from_start {
                files.pop_front()
            } else {
                files.pop_back()
            };
            if let Some(file) = next {
                chosen.insert(file);
            }
            if chosen.len() >= WANTED {
                break;
            }
        }
        folders.retain(|files| !files.is_empty());
        from_start = !from_start;
    }
    chosen
}

/// The files whose name promises something, in order, for each folder of a home that has any.
fn files_by_folder(home: &Path) -> Vec<std::collections::VecDeque<PathBuf>> {
    let mut found = Vec::new();
    let mut seen = 0;
    let mut level = vec![home.to_owned()];
    for _ in 0..DEPTH {
        let mut next = Vec::new();
        for folder in level {
            let mut files = Vec::new();
            for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
                seen += 1;
                if seen > MOST_SEEN {
                    return found;
                }
                // Of the entry itself: a link is neither.
                let Ok(meta) = entry.metadata() else { continue };
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if meta.is_dir() && !is_left_out(&name) {
                    next.push(entry.path());
                } else if meta.is_file()
                    && meta.len() >= noise::LEAST as u64
                    && is_here(&meta)
                    && noise::has_a_promise(&name)
                {
                    files.push(entry.path());
                }
            }
            if !files.is_empty() {
                files.sort();
                found.push(files.into());
            }
        }
        level = next;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(home: &Path, file: &str, size: usize) {
        let path = home.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![b'a'; size]).unwrap();
    }

    fn names(home: &Path, chosen: &BTreeSet<PathBuf>) -> Vec<String> {
        let name = |path: &PathBuf| {
            path.strip_prefix(home)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        };
        chosen.iter().map(name).collect()
    }

    #[test]
    fn witnesses_are_ordinary_files_spread_over_the_folders() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        for index in 0..300 {
            write(home, &format!("Pictures/{index:03}.jpg"), 300);
        }
        for file in ["Documents/a.docx", "Documents/work/b.pdf", "top.txt"] {
            write(home, file, 300);
        }
        for (file, size) in [
            ("Documents/small.txt", 10),
            ("Documents/data.bin", 300),
            ("AppData/Local/x.json", 300),
            ("code/node_modules/x/y.js", 300),
            (".ssh/x.txt", 300),
        ] {
            write(home, file, size);
        }
        let chosen = choose(home, &BTreeSet::new());
        assert_eq!(chosen.len(), WANTED);
        let names = names(home, &chosen);
        for wanted in [
            "Documents/a.docx",
            "Documents/work/b.pdf",
            "top.txt",
            "Pictures/000.jpg",
            "Pictures/299.jpg",
        ] {
            assert!(names.iter().any(|name| name == wanted), "{wanted}");
        }
        assert!(
            names.iter().all(|name| !name.contains("small")
                && !name.contains(".bin")
                && !name.contains("AppData")
                && !name.contains("node_modules")
                && !name.contains(".ssh")),
            "{names:?}"
        );
    }

    #[test]
    fn they_stay_the_same_as_long_as_they_are_there() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        for name in ["b.txt", "c.txt"] {
            write(home, name, 300);
        }
        let first = choose(home, &BTreeSet::new());
        assert_eq!(names(home, &first), ["b.txt", "c.txt"]);
        write(home, "a.txt", 300);
        fs::remove_file(home.join("b.txt")).unwrap();
        assert_eq!(names(home, &choose(home, &first)), ["a.txt", "c.txt"]);
        assert!(choose(&home.join("nowhere"), &BTreeSet::new()).is_empty());
    }
}

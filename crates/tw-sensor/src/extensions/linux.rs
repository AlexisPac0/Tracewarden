//! The files of the browsers in the homes of Linux.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use nix::fcntl::OFlag;
use tw_os::extensions::BROWSERS;
use tw_schema::FilePath;

use crate::files::look::Place;

/// Opens each file where a browser writes its extensions, at most `most`. A user owns their home: no link is followed there, and nothing is waited for.
pub(super) fn find(root: &Path, most: usize) -> BTreeMap<FilePath, File> {
    let mut found = BTreeMap::new();
    for home in tw_program::homes_of(root) {
        let Ok(place) = Place::home(&root.join(home.trim_start_matches('/'))) else {
            continue;
        };
        for browser in BROWSERS {
            let profiles = Path::new(browser.profiles);
            for profile in place.list(profiles).unwrap_or_default() {
                for name in browser.family.files() {
                    let inside = profiles.join(&profile).join(name);
                    let flags = OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOCTTY;
                    let Ok(file) = place.at(&inside, flags).map(File::from) else {
                        continue;
                    };
                    let shown = format!("{home}/{}", inside.display());
                    let is_file = file.metadata().is_ok_and(|meta| meta.is_file());
                    if let (true, Ok(path)) = (is_file, FilePath::new(shown)) {
                        found.insert(path, file);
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

//! Where the tools are on Windows. The script of the event log says which run.

use std::fs;
use std::path::Path;

use super::{There, look_in};

/// Where to look from.
pub(super) const ROOT: &str = r"C:\";

/// Where programs are, by the names of their folders.
const FOLDERS: &[&str] = &[
    "Program Files",
    "Program Files (x86)",
    r"Program Files\Google",
    r"Program Files (x86)\Google",
    "ProgramData",
];

/// In the folder of each person, what a tool that was used once leaves.
const IN_HOMES: &[&str] = &[
    r"AppData\Local",
    r"AppData\Local\Programs",
    r"AppData\Roaming",
];

/// What is there under `root`. No link is followed: whoever made one could have us connect to another machine, and prove who we are (ADR 0042).
pub(super) fn look(root: &Path) -> There {
    let mut there = There::default();
    for folder in FOLDERS {
        look_in(&root.join(folder), &mut there.places);
    }
    for home in fs::read_dir(root.join("Users"))
        .into_iter()
        .flatten()
        .flatten()
    {
        for folder in IN_HOMES {
            let mut place = home.path();
            let is_ours = is_a_folder(&place)
                && Path::new(folder).components().all(|part| {
                    place.push(part);
                    is_a_folder(&place)
                });
            if is_ours {
                look_in(&place, &mut there.places);
            }
        }
    }
    there
}

/// A folder, and not a link to one.
fn is_a_folder(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

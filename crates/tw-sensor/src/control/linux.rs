//! Where the tools are on Linux, and which run.

use std::fs;
use std::path::Path;

use tw_os::control;
use tw_program::{Programs, Running, homes_of, machine};
use tw_schema::{FilePath, Process};

use super::{There, look_in};

/// Where to look from.
pub(super) const ROOT: &str = "/";

/// Where programs are: their files, or their folders.
const FOLDERS: &[&str] = &[
    "usr/bin",
    "usr/local/bin",
    "usr/NX/bin",
    "opt",
    "opt/google",
    "snap",
];

/// In each home, what a tool that was used once leaves: `~/.anydesk`, `~/.config/rustdesk`.
const IN_HOMES: &[&str] = &["", ".config", ".local/share", ".local/bin"];

/// Where Flatpaks are, by a name whose last part is that of the program: `com.rustdesk.RustDesk`.
const FLATPAKS: &str = "flatpak/app";

/// What is there under `root`, and what runs.
pub(super) fn look(root: &Path) -> There {
    let mut there = There::default();
    let homes = homes_of(root);
    let mut places: Vec<_> = FOLDERS.iter().map(|folder| root.join(folder)).collect();
    let mut flatpaks = vec![root.join("var/lib").join(FLATPAKS)];
    for home in &homes {
        let home = root.join(home.trim_start_matches('/'));
        places.extend(IN_HOMES.iter().map(|folder| home.join(folder)));
        flatpaks.push(home.join(".local/share").join(FLATPAKS));
    }
    for place in places {
        look_in(&place, &mut there.places);
    }
    for folder in flatpaks {
        for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let program = name.to_str().and_then(|name| name.rsplit('.').next());
            if let (Some(tool), Ok(place)) = (
                program.and_then(control::tool_called),
                FilePath::new(entry.path().to_string_lossy()),
            ) {
                there.places.entry(tool).or_insert(place);
            }
        }
    }
    let mut programs = Programs::default();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let name = entry.file_name();
        let pid = name.to_str().and_then(|name| name.parse().ok());
        let Some(running) = pid.and_then(Running::of) else {
            continue;
        };
        let exe = programs.path(&running, machine(), &homes);
        // An AppImage can have any name. What it holds has its own.
        let tool = control::tool_of(running.inside_image().unwrap_or(&exe), &[]);
        if let (Some(tool), Ok(exe)) = (tool, FilePath::new(exe)) {
            let actor = Process {
                pid: running.pid,
                ppid: Some(running.parent),
                uid: running.user,
                exe,
            };
            there.running.push((tool, actor));
        }
    }
    there
}

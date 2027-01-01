//! Goes through the folders, and finds the projects.

use std::path::{Path, PathBuf};

use super::read::Reader;
use super::settings::Look;
use super::skills::{self, Skills};
use super::{Project, Projects};

/// Deepest folder that is looked at, from the one that was asked for.
const DEEPEST: usize = 8;

/// Most folders.
const MOST_FOLDERS: u64 = 100_000;

/// Most names read of one folder. One that has more holds no project.
const MOST_NAMES: usize = 20_000;

/// What tools bring or make, and what is not work: nobody opens these in an editor. Folders whose name starts with a dot are not looked at either.
const LEFT_OUT: &[&str] = &[
    "node_modules",
    "bower_components",
    "site-packages",
    "__pycache__",
    "venv",
    "target",
    "vendor",
    "snap",
    "AppData",
    "OneDriveTemp",
];

/// What makes a folder a project.
const MARKS: &[&str] = &[
    ".git",
    ".claude",
    ".gemini",
    ".qwen",
    ".cursor",
    ".codex",
    ".windsurf",
    ".github",
    ".grok",
    ".vscode",
    ".devcontainer",
    ".devcontainer.json",
    ".mcp.json",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "package.json",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "AGENTS.override.md",
    "GEMINI.md",
    "QWEN.md",
];

pub(super) fn look(folder: &Path, home: Option<&Path>) -> std::io::Result<Projects> {
    let reader = Reader::new(folder)?;
    // Silverblue writes `/home/al` for `/var/home/al`, and Windows has its own sign before what was followed.
    let mut homes = Vec::new();
    if let Some(home) = home {
        homes.push(home.to_owned());
        if let Ok(real) = home.canonicalize() {
            homes.push(PathBuf::from(shown(&real)));
            homes.push(real);
        }
    }
    let mut all = Projects::default();
    let mut folders: Vec<(PathBuf, usize)> = vec![(reader.root().to_owned(), 0)];
    let mut seen = 0_u64;
    let mut all_skills = Skills::new();
    while let Some((folder, depth)) = folders.pop() {
        if seen >= MOST_FOLDERS {
            all.is_cut = true;
            break;
        }
        seen += 1;
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        let mut names = Vec::new();
        for entry in entries.flatten().take(MOST_NAMES) {
            // A name that is no text is none of those that count, and a folder that has one is looked at.
            let name = entry.file_name().to_string_lossy().into_owned();
            // A link is no folder: what it leads to is found where it is.
            let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
            let is_left_out = name.starts_with('.')
                || LEFT_OUT.contains(&&*name)
                || entry.path().ends_with("go/pkg");
            if is_folder && !is_left_out && depth < DEEPEST {
                folders.push((entry.path(), depth + 1));
            }
            names.push(name);
        }
        let is_project = names.iter().any(|name| {
            MARKS.iter().any(|mark| mark.eq_ignore_ascii_case(name))
                || name.ends_with(".code-workspace")
        });
        names.sort_unstable();
        let is_home = homes.contains(&folder);
        skills::find(reader.root(), &folder, &names, is_home, &mut all_skills);
        if !is_project {
            continue;
        }
        all.looked_at += 1;
        let mut look = Look::new(&reader, &folder, &homes);
        look.all(&names);
        add(&mut all, &folder, look);
    }
    for (folder, tool) in all_skills {
        all.skills += 1;
        let mut look = Look::new(&reader, &folder, &homes);
        look.skill(tool);
        add(&mut all, &folder, look);
    }
    all.projects
        .sort_by(|a, b| (!a.is_odd(), &a.folder).cmp(&(!b.is_odd(), &b.folder)));
    all.unread.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(all)
}

fn add(all: &mut Projects, folder: &Path, mut look: Look<'_>) {
    all.unread.append(&mut look.unread);
    let mut found = look.found;
    if !found.is_empty() {
        found.sort_by_key(|found| found.odd.is_empty());
        all.projects.push(Project {
            folder: shown(folder),
            found,
        });
    }
}

/// A path as people write it: Windows adds a sign before those whose links were followed.
pub(super) fn shown(path: &Path) -> String {
    let path = path.to_string_lossy();
    path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned()
}

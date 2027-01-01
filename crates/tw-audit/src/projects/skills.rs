//! The skills that assistants have in a project or in a home (TW-AI-004, ADR 0067).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use tw_os::skills::{self, FOLDERS, IN_A_HOME, TEXT, gather, run_when_read, traps};
use tw_schema::Trap;

use super::settings::{Look, MOST_LINES};
use super::{Odd, Tool, When, judge};

/// Deepest folder where a skill is, from the one where they are kept.
const DEEPEST: usize = 8;

/// Most skills of one place.
const MOST: usize = 2000;

/// The folder of each skill, without any link in it, and who follows it.
pub(super) type Skills = BTreeMap<PathBuf, Tool>;

/// Adds to `found` the skills of a project or of a home, whose files have these `names`. None is out of `root`.
pub(super) fn find(
    root: &Path,
    folder: &Path,
    names: &[String],
    is_home: bool,
    found: &mut Skills,
) {
    let has = |wanted: &str| names.iter().any(|name| name.eq_ignore_ascii_case(wanted));
    if has(TEXT) {
        found.entry(folder.to_owned()).or_insert(Tool::Assistants);
    }
    for settings in FOLDERS.iter().filter(|settings| has(settings)) {
        let place = folder.join(settings).join("skills");
        search(root, &place, tool_of(settings), 0, found);
    }
    if is_home {
        for place in IN_A_HOME {
            let settings = place.split('/').next().unwrap_or_default();
            search(root, &folder.join(place), tool_of(settings), 0, found);
        }
    }
}

fn tool_of(settings: &str) -> Tool {
    match settings {
        ".claude" => Tool::Claude,
        ".codex" => Tool::Codex,
        ".copilot" | ".github" => Tool::Copilot,
        ".cursor" => Tool::Cursor,
        ".gemini" => Tool::Gemini,
        ".grok" => Tool::Grok,
        ".qwen" => Tool::Qwen,
        ".windsurf" => Tool::Windsurf,
        _ => Tool::Assistants,
    }
}

fn search(root: &Path, folder: &Path, tool: Tool, depth: usize, found: &mut Skills) {
    // Tools keep one copy, and a link to it for each assistant.
    let Ok(folder) = folder.canonicalize() else {
        return;
    };
    if !folder.starts_with(root) || found.len() >= MOST {
        return;
    }
    let entries = std::fs::read_dir(&folder).into_iter().flatten().flatten();
    let mut inside = Vec::new();
    for entry in entries {
        if entry.file_name().eq_ignore_ascii_case(TEXT) {
            found.entry(folder).or_insert(tool);
            return;
        }
        // What is no folder has nothing in it.
        if entry.file_name() != "node_modules" {
            inside.push(entry.path());
        }
    }
    if depth < DEEPEST {
        for path in inside {
            search(root, &path, tool, depth + 1, found);
        }
    }
}

impl Look<'_> {
    /// Reads a skill, whose folder is the one that is looked at.
    pub(super) fn skill(&mut self, tool: Tool) {
        let pieces = gather(self.folder, |path, most| self.reader.start(path, most));
        let all = traps(&pieces);
        let text = pieces
            .iter()
            .find(|piece| piece.name.eq_ignore_ascii_case(TEXT));
        if let Some(piece) = text {
            let text = String::from_utf8_lossy(&piece.start);
            for command in run_when_read(&text) {
                self.runs(&piece.name, tool, When::Loaded, command);
            }
            for command in hooks(&text) {
                self.runs(&piece.name, tool, When::Step, command);
            }
            let place = self.place(&piece.name);
            for (line, mut odd) in judge::reading(place, &text).into_iter().take(MOST_LINES) {
                // Skills about safety show how a shell is given away, and the others are looked for below.
                odd.retain(|odd| *odd == Odd::HiddenScript);
                if !odd.is_empty() {
                    self.add(&piece.name, tool, When::Read, &line, odd);
                }
            }
        }
        for skills::Found { trap, file, text } in all {
            let (when, odd) = match trap {
                Trap::KnownMalicious | Trap::HiddenCode => (When::Carried, Odd::HiddenCode),
                Trap::CarriedPackages => (When::Carried, Odd::CarriedPackages),
                Trap::CarriedProgram => (When::Carried, Odd::CarriedProgram),
                Trap::FetchedAndRun => (When::Loaded, Odd::FetchesAndRuns),
                Trap::UnseenText => (When::Read, Odd::Invisible),
                Trap::RunAtOnce => (When::Read, Odd::RunAtOnce),
            };
            let is_told = |found: &super::Found| {
                found.when == When::Loaded && when == When::Loaded && found.odd.contains(&odd)
            };
            if !self.found.iter().any(is_told) {
                self.add(&file, tool, when, &text, vec![odd]);
            }
        }
    }
}

/// The commands of the hooks that a skill has above its text.
fn hooks(text: &str) -> Vec<&str> {
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return Vec::new();
    }
    let above = lines.take_while(|line| line.trim_end() != "---");
    let of_hooks = above
        .skip_while(|line| !line.starts_with("hooks:"))
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with([' ', '\t', '-', '#']));
    of_hooks
        .filter_map(|line| {
            let line = line.trim_start_matches([' ', '\t', '-']);
            let command = line.strip_prefix("command:")?.trim();
            let plain = command.trim_matches(['"', '\'']);
            (!plain.is_empty()).then_some(plain)
        })
        .collect()
}

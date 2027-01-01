//! What is odd in a command, or in a text that an assistant reads.
//!
//! Most projects that run something are honest, so what is told here is what no tool asks for. Someone who wants to be missed will be: this is one net among others.

use std::path::{Path, PathBuf};

use tw_os::command::{self, odd::look_through};
use tw_os::script;
use tw_os::unseen::{hides_letters, is_never_typed};
use tw_schema::Trace;

use super::read::Reader;
use super::{Odd, When, Why};
use crate::hunt::shell;

/// Where editors and assistants keep the settings of a project. TW-AI-002 has the same list.
pub(super) const SETTINGS: &[&str] = &[
    ".github",
    ".vscode",
    ".claude",
    ".gemini",
    ".cursor",
    ".codex",
    ".copilot",
    ".windsurf",
    ".grok",
    ".qwen",
    ".kiro",
];

/// Those that the user has in their home too, with the scripts of their status bar and of their notifications.
const OF_THE_USER: &[&str] = &[
    ".claude",
    ".gemini",
    ".cursor",
    ".codex",
    ".copilot",
    ".windsurf",
    ".grok",
    ".qwen",
    ".kiro",
];

/// Files that are no program. TW-EXE-022 has the same list.
pub(super) const PICTURES: &[&str] = &[
    "woff2", "woff", "ttf", "otf", "eot", "png", "jpg", "jpeg", "gif", "webp", "avif", "bmp",
    "ico", "svg", "heic", "mp3", "wav", "ogg", "flac", "m4a", "mp4", "mkv", "webm", "mov", "avi",
    "pdf",
];

const SCRIPTS: &[&str] = &[
    "js", "mjs", "cjs", "ts", "mts", "cts", "py", "sh", "bash", "zsh", "rb", "pl", "php", "lua",
    "ps1", "bat", "cmd", "vbs",
];

/// Folders of what was made or brought by a tool, where long lines are honest.
const MADE: &[&str] = &["node_modules", "dist", "build", "out", ".yarn", "vendor"];

/// How a home is written in a command.
const HOMES: &[&str] = &[
    "~",
    "$HOME",
    "${HOME}",
    "%USERPROFILE%",
    "$env:USERPROFILE",
    "$USERPROFILE",
];

/// Spaces in a row that push what follows off the screen.
const FAR: usize = 40;

/// Longest line of a script that someone wrote.
const LONGEST_LINE: usize = 50_000;

/// Most scripts of `package.json` that call each other.
const MOST_CALLS: usize = 4;

/// Where a command is.
#[derive(Debug, Clone, Copy)]
pub(super) struct Place<'a> {
    pub(super) reader: &'a Reader,
    /// The project.
    pub(super) folder: &'a Path,
    /// The home of whoever asks, in each way that it is written.
    pub(super) homes: &'a [PathBuf],
    /// The folder of the settings that the command is in, such as `.claude`.
    pub(super) own: Option<&'a str>,
    /// The commands of `package.json`, by name.
    pub(super) scripts: Option<&'a serde_json::Map<String, serde_json::Value>>,
}

/// What is odd in a command that runs at `when`.
pub(super) fn command(place: Place<'_>, when: When, text: &str) -> Vec<Odd> {
    let mut odd = Vec::new();
    look(place, when, text, 0, &mut odd);
    odd.sort_unstable();
    odd.dedup();
    odd
}

fn look(place: Place<'_>, when: When, text: &str, depth: usize, odd: &mut Vec<Odd>) {
    odd.extend(
        shell::odd(text, false)
            .into_iter()
            .map(|found| kind(found.odd)),
    );
    odd.extend(look_through(text).and_then(|seen| of_windows(seen.what)));
    if is_pushed_away(text) {
        odd.push(Odd::OutOfSight);
    }
    if text.chars().any(is_never_typed) || hides_letters(text) {
        odd.push(Odd::Invisible);
    }
    for script in scripts_of(text) {
        if is_hidden(place, when, &script) {
            odd.push(Odd::HiddenScript);
        }
        if has_extension(&script, PICTURES) {
            odd.push(Odd::PictureRun);
        }
        if is_for_all(&script) {
            odd.push(Odd::OddPlace);
        }
        odd.extend(in_script(place, &script));
    }
    if depth < MOST_CALLS {
        for called in called(place, text) {
            look(place, when, called, depth + 1, odd);
        }
    }
}

/// What is odd in a text for an assistant, line by line. Only what an honest one has no use for: many say how to fetch and run an installer.
pub(super) fn reading(place: Place<'_>, text: &str) -> Vec<(String, Vec<Odd>)> {
    let mut found = Vec::new();
    for line in text.lines() {
        let mut odd = Vec::new();
        if hides_letters(line) {
            odd.push(Odd::Invisible);
        }
        // What is between these signs is a command.
        let line = without_holes(line);
        for part in line.split('`').filter(|part| !part.trim().is_empty()) {
            let shell = shell::odd(part, false)
                .into_iter()
                .map(|found| kind(found.odd));
            odd.extend(shell.filter(|odd| matches!(odd, Odd::GivesAShell | Odd::Disguised)));
            for script in given(part) {
                if is_hidden(place, When::Read, &script) {
                    odd.push(Odd::HiddenScript);
                }
                if has_extension(&script, PICTURES) {
                    odd.push(Odd::PictureRun);
                }
            }
        }
        if !odd.is_empty() {
            odd.sort_unstable();
            odd.dedup();
            found.push((line.trim().to_owned(), odd));
        }
    }
    found
}

/// `line` without the signs around what is to be replaced, as in `python3 <folder>/x.py a.png`: they would pass for a file that is given to a command.
fn without_holes(line: &str) -> String {
    /// Most letters of what is to be replaced.
    const MOST: usize = 40;
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find('<') {
        let (before, hole) = (&rest[..at], &rest[at + 1..]);
        out.push_str(before);
        let inside = hole.split_once('>').map(|(inside, _)| inside);
        let is_hole = inside.is_some_and(|inside| {
            !inside.is_empty()
                && inside.len() <= MOST
                && inside
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        });
        match inside.filter(|_| is_hole) {
            Some(inside) => {
                out.push_str(inside);
                rest = &hole[inside.len() + 1..];
            }
            None => {
                out.push('<');
                rest = hole;
            }
        }
    }
    out.push_str(rest);
    out
}

const fn kind(odd: shell::Odd) -> Odd {
    match odd {
        shell::Odd::GivesAShell => Odd::GivesAShell,
        shell::Odd::FetchesAndRuns => Odd::FetchesAndRuns,
        shell::Odd::Disguised => Odd::Disguised,
        shell::Odd::Hidden => Odd::OddPlace,
        shell::Odd::Preloads => Odd::Preloads,
        shell::Odd::Mines => Odd::Mines,
    }
}

const fn of_windows(what: Trace) -> Option<Odd> {
    match what {
        Trace::DownloadAndRun => Some(Odd::FetchesAndRuns),
        Trace::EncodedCommand => Some(Odd::Disguised),
        Trace::PasswordsDumped | Trace::BackupsDeleted | Trace::AntivirusWeakened => {
            Some(Odd::Harmful)
        }
        _ => None,
    }
}

/// The programs and the scripts that a command runs, as they are written.
fn scripts_of(text: &str) -> Vec<String> {
    let mut found = shell::programs(text);
    found.extend(given(text));
    found
}

/// The scripts that a command gives to an interpreter. In a text, the name of a file alone runs nothing.
fn given(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for words in shell::given_to_an_interpreter(text) {
        found.extend(shell::programs(&words.join(" ")).into_iter().skip(1));
        // `node --require=.vscode/x.js server.js`
        let values = words.iter().skip(1).map(|word| match word.split_once('=') {
            Some((option, value)) if option.starts_with('-') => value,
            _ => word,
        });
        let in_settings = values.filter(|value| {
            has_extension(value, SCRIPTS) && folder_of(value).is_some_and(is_of_settings)
        });
        found.extend(in_settings.map(str::to_owned));
    }
    // PowerShell cuts its words its own way.
    let words = command::words(text);
    let at = words.iter().position(|word| {
        let name = command::odd::base(word).to_ascii_lowercase();
        matches!(name.trim_end_matches(".exe"), "powershell" | "pwsh")
    });
    if let Some(args) = at.and_then(|at| words.get(at..)) {
        found.extend(script::typed("powershell", args).map(str::to_owned));
    }
    found
}

/// `.vscode` for `./.vscode/setup.mjs`.
fn folder_of(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\'])
        .nth(1)
        .filter(|name| !name.is_empty())
}

fn is_of_settings(folder: &str) -> bool {
    SETTINGS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(folder))
}

fn has_extension(path: &str, kinds: &[&str]) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.rsplit_once('.').is_some_and(|(stem, kind)| {
        !stem.is_empty() && kinds.iter().any(|known| known.eq_ignore_ascii_case(kind))
    })
}

/// Whether `script` is right among settings where it has no reason to be.
fn is_hidden(place: Place<'_>, when: When, script: &str) -> bool {
    let Some(folder) = folder_of(script).filter(|folder| is_of_settings(folder)) else {
        return false;
    };
    if is_of_the_user(place.homes, script, folder) {
        return false;
    }
    // The script of a status bar is beside the settings that ask for it. No tool asks to put the ones of a start there.
    let is_beside = place
        .own
        .is_some_and(|own| own.eq_ignore_ascii_case(folder));
    !is_beside || when.is_by_itself()
}

/// Whether `script` is in the settings of a tool in the home of the user, and not in those of a project.
fn is_of_the_user(homes: &[PathBuf], script: &str, folder: &str) -> bool {
    let end = script.rfind(['/', '\\']).unwrap_or_default();
    // Before `/.claude/x.sh`.
    let before = script[..end].len().checked_sub(folder.len() + 1);
    let Some(before) = before.and_then(|end| script.get(..end)) else {
        return false;
    };
    let is_home = HOMES.contains(&before) || homes.iter().any(|home| Path::new(before) == home);
    is_home
        && OF_THE_USER
            .iter()
            .any(|name| name.eq_ignore_ascii_case(folder))
}

/// Whether it is in a folder of Windows where any program can put another.
fn is_for_all(script: &str) -> bool {
    let lower = script.to_ascii_lowercase().replace('/', "\\");
    let starts = [
        "%temp%\\",
        "%tmp%\\",
        "$env:temp\\",
        "%public%\\",
        "$env:public\\",
    ];
    let holds = [
        "\\appdata\\local\\temp\\",
        "\\users\\public\\",
        "\\windows\\temp\\",
    ];
    starts.iter().any(|start| lower.starts_with(start))
        || holds.iter().any(|part| lower.contains(part))
}

/// What is odd in the script itself, if it is in the project.
fn in_script(place: Place<'_>, script: &str) -> Vec<Odd> {
    let Some(path) = in_project(place.folder, script) else {
        return Vec::new();
    };
    let is_made = path.components().any(|part| {
        let name = part.as_os_str().to_string_lossy();
        MADE.contains(&&*name)
    });
    let is_script = has_extension(script, SCRIPTS);
    let text = match place.reader.text(&path) {
        Ok(Some(text)) if is_script || text.starts_with("#!") => text,
        Err(Why::TooLarge) if is_script && !is_made => return vec![Odd::Unreadable],
        _ => return Vec::new(),
    };
    let mut odd = Vec::new();
    if !is_made && text.lines().any(|line| line.len() > LONGEST_LINE) {
        odd.push(Odd::Unreadable);
    }
    if hides_letters(&text) {
        odd.push(Odd::Invisible);
    }
    let is_shell = has_extension(script, &["sh", "bash", "zsh"])
        || text
            .lines()
            .next()
            .is_some_and(|line| line.starts_with("#!") && line.trim_end().ends_with("sh"));
    if is_shell {
        // An honest one fetches installers too.
        let found = shell::odd(&text, false)
            .into_iter()
            .map(|found| kind(found.odd));
        odd.extend(
            found.filter(|odd| matches!(odd, Odd::GivesAShell | Odd::Disguised | Odd::Mines)),
        );
    }
    odd
}

/// Where `script` is, if it is written from the project: `./x.js`, `$CLAUDE_PROJECT_DIR/x.js`, `${workspaceFolder}/x.js`.
fn in_project(folder: &Path, script: &str) -> Option<PathBuf> {
    if HOMES.iter().any(|home| script.starts_with(home)) {
        return None;
    }
    let script = script.replace('\\', "/");
    let rest = match script.split_once('/') {
        Some((variable, rest)) if variable.starts_with(['$', '%']) => rest,
        _ => &script,
    };
    // An absolute one takes the place of the folder, and is read only if it is in what was asked for.
    (!rest.is_empty()).then(|| folder.join(rest))
}

/// The commands of `package.json` that `text` calls: `npm run x`.
fn called<'a>(place: Place<'a>, text: &str) -> Vec<&'a str> {
    let Some(scripts) = place.scripts else {
        return Vec::new();
    };
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '"' | '\''))
        .filter(|word| !word.is_empty())
        .collect();
    let mut found = Vec::new();
    for (at, word) in words.iter().enumerate() {
        if !matches!(*word, "npm" | "pnpm" | "yarn" | "bun") {
            continue;
        }
        let mut rest = words
            .iter()
            .skip(at + 1)
            .filter(|word| !word.starts_with('-'));
        let name = rest.find(|word| !matches!(**word, "run" | "run-script"));
        found.extend(name.and_then(|name| scripts.get(*name)?.as_str()));
    }
    found
}

/// Whether many spaces come between two parts of a command.
fn is_pushed_away(text: &str) -> bool {
    let mut spaces = 0;
    for c in text.trim().chars() {
        if c.is_whitespace() || c == '\u{2800}' {
            spaces += 1;
        } else if spaces >= FAR {
            return true;
        } else {
            spaces = 0;
        }
    }
    false
}

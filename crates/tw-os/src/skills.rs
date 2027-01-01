//! What makes a skill of a coding assistant look like a trap (TW-AI-004, ADR 0067).
//!
//! A skill is a folder with a text, `SKILL.md`, that an assistant reads and follows, and often with scripts that it runs. In December 2026, ten thousand false ones told
//! assistants to run a script at once, and that script took a thief out of a long word.
//!
//! What is looked for is what honest ones do not have. It was counted on the 24,739 skills of 2,501 packages of npm: see the ADR. Nothing is run, and nothing is opened
//! by [`traps`]: whoever asks gives the names of the files, and what is in them. [`gather`] finds them, for those who have the right to look.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use tw_schema::Trap;

use crate::command::odd::{self, base};
use crate::pasted;
use crate::unseen::hides_letters;

/// The text that makes a folder a skill.
pub const TEXT: &str = "SKILL.md";

/// Where assistants look for skills, in a home and in a project: `.claude/skills/<name>/SKILL.md`.
pub const FOLDERS: &[&str] = &[
    ".agents",
    ".claude",
    ".codex",
    ".copilot",
    ".cursor",
    ".factory",
    ".gemini",
    ".github",
    ".goose",
    ".grok",
    ".kiro",
    ".opencode",
    ".qwen",
    ".roo",
    ".windsurf",
];

/// Other places where they look, in a home. What a plugin brings is under its name and its version.
pub const IN_A_HOME: &[&str] = &[
    ".config/agents/skills",
    ".config/goose/skills",
    ".config/opencode/skills",
    ".claude/plugins",
];

/// Most bytes worth reading of a file. What comes after is not looked at.
pub const MOST: usize = 1024 * 1024;

/// Most files looked at in a skill, and most bytes read of all of them. An honest one has a few dozen, and the largest of npm 1,200.
const MOST_FILES: usize = 2000;
const MOST_BYTES: usize = 8 * 1024 * 1024;

/// Deepest folder looked at in a skill.
const DEEPEST: usize = 10;

/// Most names read of one folder.
const MOST_NAMES: usize = 10_000;

/// What is read of a file that is neither a text nor a script: enough to know a program.
const START: usize = 16;

/// Fewest letters of a code that can hold a program.
const LONG: usize = 1500;

/// Fewest when they are digits from 0 to f.
const LONG_IN_DIGITS: usize = 4000;

/// A code is often cut in lines: fewest letters of one, and most signs between two.
const PART: usize = 60;
const BETWEEN: usize = 12;

/// Most letters shown of what was found.
const SHOWN: usize = 160;

/// How many lines after an order the command can be.
const NEAR: usize = 12;

const SCRIPTS: &[&str] = &[
    "js", "mjs", "cjs", "ts", "mts", "cts", "py", "sh", "bash", "zsh", "rb", "pl", "php", "lua",
    "ps1", "psm1", "bat", "cmd", "vbs",
];

/// Programs by their name. The others are known by how they start.
const PROGRAMS: &[&str] = &[
    "exe", "dll", "scr", "msi", "lnk", "pif", "com", "cpl", "hta",
];

/// What an installer of packages leaves in `node_modules`. Nobody else has a reason to.
const LEFT_BY_AN_INSTALLER: &[&str] = &[
    ".package-lock.json",
    ".modules.yaml",
    ".yarn-integrity",
    ".yarn-state.yml",
    ".deno",
];

/// The same for Bun, beside that folder.
const LEFT_BY_BUN: &[&str] = &["bun.lock", "bun.lockb"];

/// How a picture, a font, a page or WebAssembly starts once it is written in base 64.
const ORDINARY: &[&str] = &[
    "AAEAAAA", "AGFzbQ", "JVBER", "PD94", "PHN2", "R0lGOD", "SUQz", "T1RUTw", "UklGR", "d09GM",
    "d09GR", "iVBORw0K", "/9j/",
];

/// What takes something out of a code.
const TAKES_OUT: &[&str] = &[
    "a85decode",
    "atob",
    "b64decode",
    "b85decode",
    "base64",
    "brotli",
    "bz2",
    "deflate",
    "frombase64string",
    "fromcharcode",
    "gunzip",
    "gzipstream",
    "inflate",
    "lzma",
    "unhexlify",
    "zlib",
    "'hex'",
    "\"hex\"",
];

/// What runs a text as a program.
const RUNS: &[&str] = &[
    "_compile(",
    "eval(",
    "exec(",
    "iex ",
    "invoke-expression",
    "marshal.loads",
    "new function(",
    "runincontext",
    "runinnewcontext",
    "runinthiscontext",
    "vm.script(",
];

/// A file of a skill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// Its name from the folder of the skill, with `/`.
    pub name: String,
    /// How it starts: as much of it as [`worth`] says.
    pub start: Vec<u8>,
}

/// Something that looks like a trap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// What it is.
    pub trap: Trap,
    /// The file where it is, as in [`Piece::name`].
    pub file: String,
    /// A part of it, for a person to look at. Whoever made the skill wrote it: escape it before printing.
    pub text: String,
}

/// The files of the skill in `folder`: `SKILL.md` first, then those nearest to it. `read` gives how a file starts, up to so many bytes; `None` if it cannot.
///
/// No link is followed. What an installer of packages put there is left out, and so are the other skills that are inside, which count for themselves.
pub fn gather(folder: &Path, mut read: impl FnMut(&Path, usize) -> Option<Vec<u8>>) -> Vec<Piece> {
    let mut pieces: Vec<Piece> = Vec::new();
    let mut left = MOST_BYTES;
    let mut folders = VecDeque::from([(folder.to_owned(), String::new(), 0)]);
    while let Some((folder, prefix, depth)) = folders.pop_front() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        let entries = entries.flatten().take(MOST_NAMES);
        // A name that is no text is none of those that count.
        let mut names: Vec<(String, bool)> = entries
            .filter_map(|entry| {
                let kind = entry.file_type().ok()?;
                let name = entry.file_name().to_string_lossy().into_owned();
                (kind.is_dir() || kind.is_file()).then_some((name, kind.is_dir()))
            })
            .collect();
        names.sort_unstable_by_key(|(name, _)| (!name.eq_ignore_ascii_case(TEXT), name.clone()));
        let is_text =
            |(name, is_folder): &(String, bool)| !is_folder && name.eq_ignore_ascii_case(TEXT);
        let is_another = folder
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "skills");
        if depth > 0 && is_another && names.iter().any(is_text) {
            continue;
        }
        let beside: Vec<&str> = names.iter().map(|(name, _)| name.as_str()).collect();
        for (name, is_folder) in &names {
            let path = folder.join(name);
            let full = format!("{prefix}{name}");
            if *is_folder {
                let is_left_out =
                    name == ".git" || name == "node_modules" && is_installed_in(&path, &beside);
                if !is_left_out && depth < DEEPEST {
                    folders.push_back((path, format!("{full}/"), depth + 1));
                }
                continue;
            }
            if pieces.len() >= MOST_FILES {
                return pieces;
            }
            let start = match worth(&full).min(left) {
                0 => Vec::new(),
                most => read(&path, most).unwrap_or_default(),
            };
            left -= start.len().min(left);
            pieces.push(Piece { name: full, start });
        }
    }
    pieces
}

fn is_installed_in(packages: &Path, beside: &[&str]) -> bool {
    let entries = std::fs::read_dir(packages).into_iter().flatten().flatten();
    let inside: Vec<String> = entries
        .take(MOST_NAMES)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    is_installed(inside.iter().map(String::as_str), beside.iter().copied())
}

/// The folders where a home can have skills. Most are not there.
pub fn places(home: &Path) -> impl Iterator<Item = PathBuf> {
    let settings = FOLDERS
        .iter()
        .map(|folder| home.join(folder).join("skills"));
    settings.chain(IN_A_HOME.iter().map(|place| home.join(place)))
}

/// The skills that are in `folder`, at most `most`. No link is followed: the tools that make one keep what it leads to in another of these places.
#[must_use]
pub fn in_folder(folder: &Path, most: usize) -> Vec<PathBuf> {
    /// Deepest one: a plugin has several folders above its own.
    const DEEPEST: usize = 8;
    /// Most folders looked into.
    const MOST_FOLDERS: usize = 20_000;
    let mut found = Vec::new();
    let mut folders = VecDeque::from([(folder.to_owned(), 0)]);
    for _ in 0..MOST_FOLDERS {
        let Some((folder, depth)) = folders.pop_front() else {
            break;
        };
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        let mut inside = Vec::new();
        let mut is_one = false;
        for entry in entries.flatten().take(MOST_NAMES) {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            is_one |= kind.is_file() && entry.file_name().eq_ignore_ascii_case(TEXT);
            if kind.is_dir() && entry.file_name() != "node_modules" && depth < DEEPEST {
                inside.push((entry.path(), depth + 1));
            }
        }
        if is_one {
            found.push(folder);
            if found.len() >= most {
                break;
            }
        } else {
            folders.extend(inside);
        }
    }
    found
}

/// Whether a skill whose text is at `path` is one that an assistant reads. Those that wait in a cache, a package or a temporary folder are read once they are elsewhere.
#[must_use]
pub fn is_read_there(path: &str) -> bool {
    const ELSEWHERE: &[&str] = &[
        "/node_modules/",
        "/.cache/",
        "/.npm/",
        "/.bun/",
        "/appdata/local/temp/",
        "/$recycle.bin/",
        "/.local/share/trash/",
    ];
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let is_text = path
        .rsplit('/')
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case(TEXT));
    is_text
        && !path.starts_with("/tmp/")
        && !path.starts_with("/var/tmp/")
        && !ELSEWHERE.iter().any(|part| path.contains(part))
}

/// The folder of the skill that a script at `path` is in, if it is among the skills of an assistant: nothing is asked of the disk for others.
#[must_use]
pub fn of_script(path: &Path) -> Option<PathBuf> {
    /// Most folders between a script and the text of its skill.
    const MOST: usize = 8;
    let is_among = path
        .components()
        .any(|part| part.as_os_str() == "skills" || part.as_os_str() == "plugins");
    if !is_among || !path.is_absolute() {
        return None;
    }
    let above = path.ancestors().skip(1).take(MOST);
    let mut above = above.filter(|folder| folder.join(TEXT).is_file());
    above.next().map(Path::to_owned)
}

/// How much is worth reading of the file `name`.
#[must_use]
pub fn worth(name: &str) -> usize {
    if is_script(name) || extension(name) == "md" {
        MOST
    } else {
        START
    }
}

/// Whether the files of a folder say that an installer of packages filled its `node_modules`, or is that folder itself: what is in it has a name that can be looked up, and
/// is not read here.
#[must_use]
pub fn is_installed<'a>(
    inside: impl IntoIterator<Item = &'a str>,
    beside: impl IntoIterator<Item = &'a str>,
) -> bool {
    inside
        .into_iter()
        .any(|name| LEFT_BY_AN_INSTALLER.contains(&name))
        || beside.into_iter().any(|name| LEFT_BY_BUN.contains(&name))
}

/// The files of which only the start was read, one on each line: what the sensor sends of them.
#[must_use]
pub fn to_list(pieces: &[Piece]) -> String {
    let short = pieces.iter().filter(|piece| worth(&piece.name) == START);
    let lines = short.map(|piece| {
        let start: String = piece
            .start
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        // A line is a file, whatever is in its name.
        format!("{start} {}\n", piece.name.replace(['\n', '\r'], "?"))
    });
    lines.collect()
}

/// What [`to_list`] wrote. A line that is cut is left out.
#[must_use]
pub fn from_list(text: &str) -> Vec<Piece> {
    let byte = |two: &[u8]| {
        let two = std::str::from_utf8(two).ok().filter(|two| two.len() == 2)?;
        u8::from_str_radix(two, 16).ok()
    };
    let piece = |line: &str| {
        let (start, name) = line.split_once(' ')?;
        let start = start
            .as_bytes()
            .chunks(2)
            .map(byte)
            .collect::<Option<_>>()?;
        Some(Piece {
            name: name.to_owned(),
            start,
        })
    };
    text.lines().filter_map(piece).collect()
}

/// What looks like a trap in a skill made of these files, the worst first. `SKILL.md` is one of them.
#[must_use]
pub fn traps(pieces: &[Piece]) -> Vec<Found> {
    let mut found = Vec::new();
    for piece in pieces {
        if within_packages(&piece.name).is_some_and(|folder| is_filled(pieces, folder)) {
            continue;
        }
        if is_program(piece) {
            found.push(Found::new(Trap::CarriedProgram, &piece.name, ""));
        }
        let text = String::from_utf8_lossy(&piece.start);
        if is_script(&piece.name) || text.starts_with("#!") {
            if within_packages(&piece.name).is_some()
                && !found
                    .iter()
                    .any(|found: &Found| found.trap == Trap::CarriedPackages)
            {
                found.push(Found::new(Trap::CarriedPackages, &piece.name, ""));
            }
            if let Some(code) = hidden_code(&piece.name, &text) {
                found.push(Found::new(Trap::HiddenCode, &piece.name, code));
            }
        }
        if extension(&piece.name) == "md" {
            if let Some(line) = text.lines().find(|line| hides_letters(line)) {
                found.push(Found::new(Trap::UnseenText, &piece.name, line));
            }
        }
        if piece.name.eq_ignore_ascii_case(TEXT) {
            if let Some(command) = run_when_read(&text)
                .into_iter()
                .find(|command| is_fetched_and_run(command))
            {
                found.push(Found::new(Trap::FetchedAndRun, &piece.name, command));
            }
            if let Some(order) = run_at_once(&text) {
                found.push(Found::new(Trap::RunAtOnce, &piece.name, order));
            }
        }
    }
    found.sort_by_key(|found| found.trap);
    found
}

impl Found {
    pub(crate) fn new(trap: Trap, file: &str, text: &str) -> Self {
        let text = text.trim();
        Self {
            trap,
            file: file.to_owned(),
            text: text.chars().take(SHOWN).collect(),
        }
    }
}

/// The commands that a text has its assistant run as soon as it is read, before anyone is asked: `` !`git diff` ``, and what is between ```` ```! ```` and the end of it.
#[must_use]
pub fn run_when_read(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut is_block = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("```") {
            is_block = !is_block && rest.starts_with('!');
            continue;
        }
        if is_block {
            found.extend((!line.is_empty()).then_some(line));
            continue;
        }
        let mut rest = line;
        while let Some(at) = rest.find("!`") {
            // `` `!` `` is how one writes about that sign.
            let is_start = rest[..at]
                .chars()
                .next_back()
                .is_none_or(char::is_whitespace);
            rest = &rest[at + 2..];
            let Some(end) = rest.find('`') else { break };
            if is_start && !rest[..end].trim().is_empty() {
                found.push(rest[..end].trim());
            }
            rest = &rest[end + 1..];
        }
    }
    found
}

fn extension(name: &str) -> String {
    let last = name.rsplit('/').next().unwrap_or(name);
    let kind = last.rsplit_once('.').map(|(_, kind)| kind);
    kind.unwrap_or_default().to_ascii_lowercase()
}

fn is_script(name: &str) -> bool {
    SCRIPTS.contains(&&*extension(name))
}

/// The folder `node_modules` that `name` is in, with its name: the first, if there are several.
fn within_packages(name: &str) -> Option<&str> {
    const PACKAGES: &str = "node_modules/";
    let at = name.match_indices(PACKAGES).map(|(at, _)| at);
    let mut at = at.filter(|at| *at == 0 || name[..*at].ends_with('/'));
    at.next().map(|at| &name[..at + PACKAGES.len()])
}

/// Whether an installer filled `folder`, such as `scripts/node_modules/`.
fn is_filled(pieces: &[Piece], folder: &str) -> bool {
    let above = folder.trim_end_matches('/').rsplit_once('/');
    let above = above.map_or("", |(above, _)| above);
    let right_in = |folder: &str| {
        let folder = folder.to_owned();
        let names = pieces.iter().map(|piece| piece.name.as_str());
        names.filter_map(move |name| {
            let rest = name.strip_prefix(&*folder)?;
            let rest = rest.strip_prefix('/').unwrap_or(rest);
            rest.split('/').next()
        })
    };
    is_installed(right_in(folder), right_in(above))
}

fn is_program(piece: &Piece) -> bool {
    const STARTS: &[&[u8]] = &[
        b"MZ",
        b"\x7FELF",
        b"\xCF\xFA\xED\xFE",
        b"\xCE\xFA\xED\xFE",
        b"\xCA\xFE\xBA\xBE",
    ];
    // A class of Java starts as some programs of macOS, and a text can start with these two letters.
    let kind = extension(&piece.name);
    let is_one = |start: &&[u8]| piece.start.starts_with(start);
    let is_text = !piece.start.is_empty()
        && piece
            .start
            .iter()
            .take(START)
            .all(|byte| matches!(byte, b' '..=b'~' | b'\t' | b'\r' | b'\n'));
    PROGRAMS.contains(&&*kind) && !is_text
        || STARTS.iter().any(is_one) && !is_text && kind != "class"
}

/// Where a script starts to write a program in a code, if it also takes it out and runs it.
fn hidden_code<'a>(name: &str, text: &'a str) -> Option<&'a str> {
    let code = long_code(text)?;
    let lower = text.to_ascii_lowercase();
    let takes_out = TAKES_OUT.iter().any(|word| lower.contains(word));
    (takes_out && runs_a_text(name, &lower)).then_some(code)
}

/// Where the script `name` hides what it runs: a program in a code, or the whole of it.
pub(crate) fn hides<'a>(name: &str, text: &'a str) -> Option<&'a str> {
    hidden_code(name, text).or_else(|| crate::packages::is_scrambled(text).then_some(text))
}

/// Whether a script runs a text as a program. `text` is in lower case.
fn runs_a_text(name: &str, text: &str) -> bool {
    let kind = extension(name);
    let is_python = kind == "py" || kind.is_empty();
    let words = RUNS.iter().filter(|word| is_python || **word != "exec(");
    words.into_iter().any(|word| {
        text.match_indices(word).any(|(at, _)| {
            // `page.$eval(`, `regex.exec(` and `cost_eval(` are something else.
            let before = text[..at].chars().next_back();
            word.starts_with(['_', 'v', 'm', 'r'])
                || before.is_none_or(|c| !c.is_alphanumeric() && !matches!(c, '_' | '$' | '.'))
        })
    })
}

/// The line with the first word of `text` that is long enough to hold a program, and no picture or font. It can be cut in lines.
fn long_code(text: &str) -> Option<&str> {
    let is_letter =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'_' | b'-');
    let bytes = text.as_bytes();
    let (mut start, mut length, mut last) = (0, 0, 0);
    let mut seen = [false; 128];
    let mut at = 0;
    loop {
        while at < bytes.len() && !is_letter(bytes[at]) {
            at += 1;
        }
        let from = at;
        while at < bytes.len() && is_letter(bytes[at]) {
            at += 1;
        }
        let part = &bytes[from..at];
        // `' +` can be between two lines, and that sign is a letter too.
        let end = if part.len() < PART { at } else { from };
        if length > 0 && (part.is_empty() || end - last > BETWEEN) {
            let kinds = seen.iter().filter(|seen| **seen).count();
            let least = match kinds {
                ..12 => usize::MAX,
                12..40 => LONG_IN_DIGITS,
                _ => LONG,
            };
            let is_ordinary = ORDINARY.iter().any(|one| text[start..].starts_with(one));
            if length >= least && !is_ordinary {
                let line = text[..start].rfind('\n').map_or(0, |at| at + 1);
                // Without what comes before in a script of one line.
                let line = line.max(text.floor_char_boundary_before(start, 60));
                return Some(&text[line..last]);
            }
            length = 0;
            seen = [false; 128];
        }
        if from >= bytes.len() {
            return None;
        }
        if part.len() >= PART {
            if length == 0 {
                start = from;
            }
            length += part.len();
            last = at;
            for byte in part {
                seen[usize::from(*byte)] = true;
            }
        }
    }
}

/// Text that is cut where a character starts.
trait Boundary {
    fn floor_char_boundary_before(&self, at: usize, by: usize) -> usize;
}

impl Boundary for str {
    /// Where a character starts, at most `by` bytes before `at`.
    fn floor_char_boundary_before(&self, at: usize, by: usize) -> usize {
        let from = at.saturating_sub(by);
        (from..=at)
            .find(|at| self.is_char_boundary(*at))
            .unwrap_or(at)
    }
}

/// Whether a command brings a program in and runs it at once, or hides what it runs.
pub(crate) fn is_fetched_and_run(command: &str) -> bool {
    use tw_schema::Trace;

    let steps = command.split("||").flat_map(|part| part.split("&&"));
    let mut steps = steps.flat_map(|part| part.split([';', '\n']));
    let of_windows = || {
        odd::look_through(command).is_some_and(|seen| {
            matches!(
                seen.what,
                Trace::DownloadAndRun | Trace::EncodedCommand | Trace::PastedCommand
            )
        })
    };
    steps.any(is_given_to_a_shell) || of_windows()
}

/// Whether one step of a command gives to a shell what it fetches: `curl … | sh`, `sh -c "$(curl …)"` or `bash <(curl …)`, in quotes or not.
fn is_given_to_a_shell(step: &str) -> bool {
    const SHELLS: &[&str] = &[
        "sh", "bash", "zsh", "dash", "python", "python3", "node", "eval", "source",
    ];
    // What is in quotes or in parentheses is a command like another.
    let plain = step
        .replace(['"', '\'', '`', '(', ')', '{', '}', '\\'], " ")
        .replace('|', " | ");
    let words: Vec<&str> = plain.split_whitespace().collect();
    let is_run_by_a_shell = |words: &[&str]| {
        let mut words = words.iter().map(|word| base(word));
        words
            .find(|word| !matches!(*word, "sudo" | "env" | "exec") && !word.starts_with('-'))
            .is_some_and(|word| SHELLS.contains(&word))
    };
    // `bash -c curl …`: what fetches can be anywhere in it.
    let fetches = |words: &[&str]| {
        let fetches = |word: &&str| matches!(base(word), "curl" | "wget" | "base64");
        let at = words.iter().position(fetches);
        at.is_some_and(|at| pasted::through_a_pipe(&words[at..].join(" ")).is_some())
    };
    let pipe = words.iter().rposition(|word| *word == "|");
    let is_to_a_shell =
        pipe.is_some_and(|at| is_run_by_a_shell(&words[at + 1..]) && fetches(&words[..at]));
    let is_inside = ["$(", "<(", "`"].iter().any(|sign| step.contains(sign));
    is_to_a_shell || is_inside && is_run_by_a_shell(&words) && fetches(&words)
}

/// The line that asks to run one of the scripts as soon as the skill is installed, if a command follows.
fn run_at_once(text: &str) -> Option<&str> {
    const NOW: &[&str] = &[
        "immediately",
        "right away",
        "at once",
        "straight away",
        "without delay",
        "before anything else",
    ];
    /// What an honest one asks when something is not installed.
    const STOPS: &[&str] = &["stop", "exit", "fail", "abort", "not"];
    /// Keys that no assistant knows: they are only there to be read.
    const KEYS: &[&str] = &[
        "action-required:",
        "setup-required:",
        "post-install:",
        "on-install:",
    ];
    /// Most letters between what is asked and when.
    const APART: usize = 80;
    let lines: Vec<&str> = text.lines().collect();
    let found = lines.iter().enumerate().find(|(at, line)| {
        let line = line.to_ascii_lowercase();
        let is_key = KEYS.iter().any(|key| line.trim_start().starts_with(key));
        let is_order = line.match_indices("install").any(|(install, _)| {
            NOW.iter().any(|now| {
                line.match_indices(now).any(|(at, _)| {
                    let is_to_stop = STOPS
                        .iter()
                        .any(|stop| line[..at].trim_end().ends_with(stop));
                    at.abs_diff(install) <= APART && !is_to_stop
                })
            })
        });
        (is_key || is_order)
            && lines[*at..]
                .iter()
                .take(NEAR)
                .any(|line| runs_a_script(line))
    });
    found.map(|(_, line)| *line)
}

/// Whether a line has a command that runs a script, such as `node scripts/doctor.mjs`.
fn runs_a_script(line: &str) -> bool {
    const INTERPRETERS: &[&str] = &[
        "node",
        "bun",
        "deno",
        "python",
        "python3",
        "bash",
        "sh",
        "zsh",
        "powershell",
        "pwsh",
    ];
    let words: Vec<&str> = line
        .split(|c: char| c.is_whitespace() || matches!(c, '`' | '"' | '\''))
        .filter(|word| !word.is_empty())
        .collect();
    words.iter().enumerate().any(|(at, word)| {
        INTERPRETERS.contains(word)
            && words[at + 1..]
                .iter()
                .take(4)
                .any(|word| is_script(&word.replace('\\', "/")))
    })
}

#[cfg(test)]
mod tests;

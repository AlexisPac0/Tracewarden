//! What starts by itself, and has to do with an alert.

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tw_api::Story;
use tw_audit::{At, Beginnings};

use super::{Asker, Thing};
use crate::status::escape;

/// Seconds after something of the story in which what appears is taken for its work.
const NEAR: i128 = 120;

/// Shortest command that is worth comparing: `-c ls` says nothing.
const MIN_COMMAND: usize = 12;

/// Something that would start a program of the alert again, or that program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Item {
    /// Its number: it says what it is, and changes with it.
    pub id: String,
    /// What it is: see [`Thing::kind`].
    pub kind: &'static str,
    /// Where it is, escaped.
    pub place: String,
    /// What it runs, escaped.
    pub runs: String,
    /// What it has to do with the alert.
    pub why: Why,
    /// Who may set it aside.
    pub who: Who,
    /// Whether it is set aside unless someone says no.
    pub is_chosen: bool,
    #[serde(skip)]
    pub(super) thing: Thing,
}

/// What something has to do with an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// It runs a program of its story.
    Runs,
    /// It runs the same command as one of them.
    Same,
    /// It appeared, or changed, right after one of them did something.
    Appeared,
    /// It is one of them.
    Itself,
}

/// Who may set something aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Who {
    /// Whoever asks: it is theirs.
    Mine,
    /// An administrator.
    System,
    /// Someone else, whose it is.
    Other,
    /// Nobody from here: it takes another tool.
    Nobody,
}

/// What was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Looked {
    /// The number of the alert.
    pub alert: u64,
    /// What would start its programs again, then the programs.
    pub items: Vec<Item>,
    /// Files that hold many things and that changed at the same time, without anything in them that names its programs: someone has to look.
    pub changed: Vec<String>,
    /// How many things that start by themselves were looked at.
    pub looked_at: usize,
    /// What could not be looked at, and why.
    pub unknown: Vec<String>,
}

/// What the disk says of a file.
pub(super) trait Files {
    /// When it last changed, or came, in nanoseconds since 1970.
    fn changed(&self, path: &str) -> Option<i128>;
    /// Whether it is a file, and not a link to one.
    fn is_file(&self, path: &str) -> bool;
}

/// This one.
pub(super) struct Disk;

impl Files for Disk {
    fn changed(&self, path: &str) -> Option<i128> {
        super::here::changed(path)
    }

    fn is_file(&self, path: &str) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
    }
}

/// What of `begins`, and of the lines of `cron`, has to do with `story`.
pub(super) fn find(
    story: &Story,
    begins: Beginnings,
    cron: Vec<String>,
    asker: &Asker,
    files: &impl Files,
) -> Looked {
    let story_of = Tale::of(story);
    let mut things: Vec<(Thing, String)> = begins
        .found
        .into_iter()
        .map(|begin| (Thing::Begin(begin.at), begin.runs))
        .collect();
    things.extend(
        cron.into_iter()
            .map(|line| (Thing::Cron(line.clone()), line)),
    );
    let looked_at = things.len();
    let mut items: Vec<Item> = Vec::new();
    let mut changed: Vec<String> = Vec::new();
    for (thing, runs) in things {
        if is_ours(&runs) {
            continue;
        }
        let home = thing.file().and_then(home_of).unwrap_or(&asker.home);
        let expanded = expanded(&runs, home);
        let why = story_of.why(&expanded).or_else(|| {
            let is_near = files
                .changed(thing.file()?)
                .is_some_and(|at| story_of.is_near(at));
            is_near.then_some(Why::Appeared)
        });
        let Some(why) = why else {
            continue;
        };
        // The rest of a file that holds many things is not to blame.
        if let (Why::Appeared, Thing::Begin(At::Line { file, .. })) = (why, &thing) {
            if !changed.contains(file) {
                changed.push(file.clone());
            }
            continue;
        }
        let item = Item::new(thing, &runs, why, asker);
        // A unit that runs three commands is one thing.
        if !items.iter().any(|known| known.thing == item.thing) {
            items.push(item);
        }
    }
    let is_explained = |file: &String| {
        items
            .iter()
            .any(|item| item.thing.file() == Some(file.as_str()))
    };
    changed.retain(|file| !is_explained(file));
    let programs = story_of
        .dropped
        .iter()
        .filter(|path| files.is_file(path))
        .map(|path| Item::new(Thing::Program(path.clone()), path, Why::Itself, asker))
        // Not one of the system: it would be a mistake, and it takes its own tool.
        .filter(|item| item.who == Who::Mine || item.who == Who::System);
    items.extend(programs.collect::<Vec<_>>());
    Looked {
        alert: story.alert,
        items,
        changed: changed.iter().map(|file| escape(file)).collect(),
        looked_at,
        unknown: begins.unknown,
    }
}

impl Item {
    fn new(thing: Thing, runs: &str, why: Why, asker: &Asker) -> Self {
        let place = thing.place();
        let mut hash = Sha256::new();
        for part in [thing.kind(), &place, runs] {
            hash.update(part.as_bytes());
            hash.update([0]);
        }
        let digest = hash.finalize();
        let who = super::here::whose(&thing, asker);
        let place = match who {
            Who::Mine => thing.place_of_mine(),
            _ => place,
        };
        Self {
            id: digest.iter().take(4).fold(String::new(), |mut id, byte| {
                use std::fmt::Write as _;
                let _ = write!(id, "{byte:02x}");
                id
            }),
            kind: thing.kind(),
            place: escape(&place),
            runs: escape(runs),
            why,
            who,
            is_chosen: why != Why::Itself,
            thing,
        }
    }
}

/// What the story says, as it is compared.
struct Tale {
    /// The programs and the scripts that no system has: those that were dropped, or that someone wrote.
    dropped: Vec<String>,
    /// What interpreters were asked.
    commands: Vec<String>,
    /// When something happened.
    moments: Vec<i128>,
}

impl Tale {
    fn of(story: &Story) -> Self {
        let theirs = || {
            let programs = story.programs.iter();
            programs.filter(|program| program.opener.is_none() || program.is_alerted)
        };
        let mut dropped: Vec<String> = Vec::new();
        for program in theirs() {
            for path in [Some(&program.program), program.script.as_ref()]
                .into_iter()
                .flatten()
            {
                if super::here::is_dropped(path) && !is_ours(path) && !dropped.contains(path) {
                    dropped.push(path.clone());
                }
            }
        }
        let commands = theirs().map(|program| {
            let command = program.command.trim_end_matches('…');
            // What a shell or a table of cron puts in front.
            let command = ["-c ", "-lc ", "-ic ", "/c ", "/C "]
                .iter()
                .find_map(|start| command.strip_prefix(start))
                .unwrap_or(command);
            command.trim().to_owned()
        });
        let started = theirs().filter_map(|program| program.at);
        let did = story
            .steps
            .iter()
            .filter(|step| !matches!(&*step.what, "alert" | "stopped"))
            .map(|step| step.at);
        Self {
            dropped,
            commands: commands
                .filter(|command| command.len() >= MIN_COMMAND)
                .collect(),
            moments: started.chain(did).map(|at| at.as_unix_nanos()).collect(),
        }
    }

    /// What `runs`, a command, has to do with it.
    fn why(&self, runs: &str) -> Option<Why> {
        if self.dropped.iter().any(|path| names(runs, path)) {
            return Some(Why::Runs);
        }
        let is_same = |command: &String| contains(runs, command);
        self.commands.iter().any(is_same).then_some(Why::Same)
    }

    fn is_near(&self, at: i128) -> bool {
        const SECOND: i128 = 1_000_000_000;
        // Clocks of files are a little behind.
        let is_after = |moment: &i128| (-2 * SECOND..=NEAR * SECOND).contains(&(at - moment));
        self.moments.iter().any(is_after)
    }
}

/// Whether the command `runs` names the file `path`, and not one whose name only starts the same.
fn names(runs: &str, path: &str) -> bool {
    let (runs, path) = (same_case(runs), same_case(path));
    let is_whole = |(at, _): (usize, &str)| {
        let goes_on = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '\\');
        !runs[at + path.len()..].starts_with(goes_on)
    };
    if runs.match_indices(&*path).any(is_whole) {
        return true;
    }
    // Without its folder: found where commands are looked for.
    let first = runs
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_matches('"');
    super::here::BIN
        .iter()
        .any(|folder| !first.is_empty() && path.ends_with(&format!("{folder}{first}")))
}

fn contains(text: &str, part: &str) -> bool {
    same_case(text).contains(&*same_case(part))
}

/// Windows does not tell capitals apart.
fn same_case(text: &str) -> std::borrow::Cow<'_, str> {
    if cfg!(windows) {
        text.to_lowercase().into()
    } else {
        text.into()
    }
}

/// What a command means once whoever runs it has a home.
fn expanded(runs: &str, home: &str) -> String {
    let runs = runs
        .replace("%h/", &format!("{home}/"))
        .replace("$HOME/", &format!("{home}/"))
        .replace("${HOME}/", &format!("{home}/"));
    // At the start of a word only: `a~/b` is a name.
    let mut out = String::with_capacity(runs.len());
    let mut before = ' ';
    let mut rest = runs.chars().peekable();
    while let Some(c) = rest.next() {
        if c == '~' && !before.is_alphanumeric() && rest.peek() == Some(&'/') {
            out.push_str(home);
        } else {
            out.push(c);
        }
        before = c;
    }
    out
}

/// `/home/al` for what is in it.
fn home_of(path: &str) -> Option<&str> {
    if path.starts_with("/root/") {
        return Some("/root");
    }
    let name = path.strip_prefix("/home/")?.split('/').next()?;
    path.get(.."/home/".len() + name.len())
}

/// Whether it runs a part of Tracewarden and nothing else: nothing here touches it.
fn is_ours(runs: &str) -> bool {
    let runs = runs.trim_start_matches('"').to_lowercase();
    let is_ours = [
        "/usr/bin/tracewarden",
        "/usr/libexec/tracewarden/",
        r"c:\program files\tracewarden\",
    ]
    .iter()
    .any(|ours| runs.starts_with(ours));
    // `tracewarden; other` is not ours.
    is_ours && !runs.contains([';', '&', '|', '`', '$', '\n'])
}

#[cfg(test)]
mod tests;

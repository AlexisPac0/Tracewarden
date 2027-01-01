//! `tracewarden story` (TW-ENG-007, ADR 0062): what happened around an alert, in the order it happened.
//!
//! `tw-core` has it; here it is laid out, for a terminal and for the application. What programs are called and asked was chosen by whoever wrote or started them: all
//! of it is escaped.

use std::collections::HashMap;
use std::path::Path;

use serde::Serialize;
use tw_api::{Story, StoryProgram};
use tw_schema::{Timestamp, UNKNOWN_ADDRESS};

use crate::language::Language;
use crate::status::{self, escape, plural};
use crate::words::{Tale, Words};

/// Why an alert has no story.
pub(crate) const NO_STORY: &str = "there is no story for this alert: either no alert has this number, or it is about no program that Tracewarden saw, or it is too old";

/// A story as it is told: one thing after the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Told {
    /// Where the first program was opened from, the nearest last.
    pub from: Vec<From>,
    /// What happened, in order.
    pub lines: Vec<Line>,
    /// How much is not told: the programs, then what they did.
    pub programs_more: u64,
    /// See [`Self::programs_more`].
    pub steps_more: u64,
}

/// What the first program was opened from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct From {
    /// `terminal`, `browser`, `desktop`...
    pub kind: String,
    /// The program.
    pub program: String,
}

/// Something that happened. The names are those of [`tw_api::StoryStep`], and `starts` for a program that started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Line {
    /// When. `None` for a program that was there before Tracewarden looked.
    #[serde(serialize_with = "in_ms")]
    pub at: Option<Timestamp>,
    /// Which program, by its short name. `None` if nobody saw who.
    pub who: Option<String>,
    /// Its path and its process, on the line where it starts.
    pub program: Option<String>,
    /// Which one started it, on that line too.
    pub by: Option<String>,
    /// What it did.
    pub what: String,
    /// About which kind of thing.
    pub which: String,
    /// What it is called: a file, what a program was asked, the title of an alert.
    pub name: Option<String>,
    /// How many times.
    pub times: u32,
    /// Whether it is the program of the alert.
    pub is_alerted: bool,
}

/// For a page: thousandths of a second since 1970.
fn in_ms<S: serde::Serializer>(at: &Option<Timestamp>, serializer: S) -> Result<S::Ok, S::Error> {
    let at = at.map(|at| at.as_unix_nanos() / 1_000_000);
    at.and_then(|at| i64::try_from(at).ok())
        .serialize(serializer)
}

/// Lays `story` out.
#[must_use]
pub fn tell(story: &Story) -> Told {
    // From an opener on, it is the story. The one of the alert may be a terminal itself.
    let is_before = |program: &&StoryProgram| program.opener.is_some() && !program.is_alerted;
    let names = names(&story.programs);
    let name = |id: Option<u32>| id.and_then(|id| names.get(&id).cloned());
    let alerted = story
        .programs
        .iter()
        .find(|program| program.is_alerted)
        .map(|program| program.id);
    let started = story
        .programs
        .iter()
        .filter(|program| !is_before(program))
        .map(|program| Line {
            at: program.at,
            who: name(Some(program.id)),
            program: Some(escape(&program.program)),
            by: name(program.by),
            what: "starts".to_owned(),
            which: String::new(),
            name: said(program),
            times: 1,
            is_alerted: program.is_alerted,
        });
    let did = story.steps.iter().map(|step| Line {
        at: Some(step.at),
        who: name(step.by),
        program: None,
        by: None,
        what: escape(&step.what),
        which: escape(&step.which),
        name: step.name.as_deref().map(escape),
        times: step.times,
        is_alerted: step.by.is_some() && step.by == alerted,
    });
    let mut lines: Vec<Line> = started.chain(did).collect();
    // Those of the same moment stay in this order: a program starts, then does something.
    lines.sort_by_key(|line| line.at);
    Told {
        from: story
            .programs
            .iter()
            .filter(is_before)
            .map(|program| From {
                kind: program.opener.clone().unwrap_or_default(),
                program: escape(&program.program),
            })
            .collect(),
        lines,
        programs_more: story.programs_more,
        steps_more: story.steps_more,
    }
}

/// What a program was asked, or the script that it runs if the command does not say it.
fn said(program: &StoryProgram) -> Option<String> {
    match (&program.script, &*program.command) {
        (Some(script), "") => Some(escape(script)),
        (None, "") => None,
        (_, command) => Some(escape(command)),
    }
}

/// The short name of each: its script if it is an interpreter, with its process when two are called the same.
fn names(programs: &[StoryProgram]) -> HashMap<u32, String> {
    let short = |program: &StoryProgram| {
        let path = program.script.as_deref().unwrap_or(&program.program);
        let last = path.rsplit(['/', '\\']).next().unwrap_or(path);
        escape(if last.is_empty() { path } else { last })
    };
    let mut count: HashMap<String, usize> = HashMap::new();
    for program in programs {
        *count.entry(short(program)).or_default() += 1;
    }
    let named = programs.iter().map(|program| {
        let name = short(program);
        let is_alone = count.get(&name) == Some(&1);
        let name = match is_alone {
            true => name,
            false => format!("{name} ({})", program.pid),
        };
        (program.id, name)
    });
    named.collect()
}

/// The story of the alert `alert`, that the `tw-core` behind `socket` has, with what only the session of its user knows: where Firefox took a file (ADR 0064).
///
/// # Errors
///
/// As [`status::story`].
pub fn of(socket: &Path, alert: u64) -> Result<Option<Story>, status::StatusError> {
    let mut story = status::story(socket, alert)?;
    if let Some(story) = &mut story {
        complete(story, asked_of_the_desktop);
    }
    Ok(story)
}

/// Asks `address` where each file came from that nobody knows it of.
fn complete(story: &mut Story, address: impl Fn(&str) -> Option<String>) {
    for step in &mut story.steps {
        if step.what != "came" || step.which != UNKNOWN_ADDRESS {
            continue;
        }
        let program = story
            .programs
            .iter()
            .find(|program| Some(program.id) == step.by);
        let path = program.map(|program| program.script.as_ref().unwrap_or(&program.program));
        if let Some(address) = path.and_then(|path| address(path)) {
            step.which = address;
        }
    }
}

/// Where the desktop says that the file at `path` was downloaded from. Its owner can change it: it is no proof.
#[cfg(unix)]
fn asked_of_the_desktop(path: &str) -> Option<String> {
    const ATTRIBUTE: &str = "metadata::download-uri";
    // Only for a file of this user: `gio` would ask the session of root for nothing.
    if tw_os::is_admin() || !path.starts_with('/') {
        return None;
    }
    let out = std::process::Command::new("/usr/bin/gio")
        .args(["info", "-a", ATTRIBUTE, "--", path])
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(ATTRIBUTE)?.strip_prefix(':'))?;
    tw_os::downloads::address(None, Some(line.trim().as_bytes()))
}

/// Windows writes it beside the file, where the sensor reads it.
#[cfg(windows)]
fn asked_of_the_desktop(_: &str) -> Option<String> {
    None
}

/// Asks the `tw-core` behind `socket` for the story of the alert `alert`. Gives what to print.
///
/// # Errors
///
/// Fails if it cannot be asked, or has none.
pub fn show(socket: &Path, alert: u64, json: bool) -> Result<String, String> {
    let story = of(socket, alert).map_err(|error| error.to_string())?;
    let Some(story) = story else {
        return Err(NO_STORY.to_owned());
    };
    if json {
        return serde_json::to_string_pretty(&story)
            .map(|text| text + "\n")
            .map_err(|error| error.to_string());
    }
    let words = Words::new(Language::English, "").map_err(|error| error.to_string())?;
    Ok(render(&story, &words.story))
}

fn render(story: &Story, words: &Tale) -> String {
    let told = tell(story);
    let mut text = String::new();
    if let Some(about) = story.programs.iter().find(|program| program.is_alerted) {
        text += &format!(
            "The alert {} is about {} (process {}).\n",
            story.alert,
            escape(about.script.as_deref().unwrap_or(&about.program)),
            about.pid
        );
    }
    let from: Vec<String> = told
        .from
        .iter()
        .map(|from| {
            let kind = words.openers.get(&from.kind).unwrap_or(&from.kind);
            format!("{} ({})", escape(kind), from.program)
        })
        .collect();
    if !from.is_empty() {
        text += &format!("It was opened from {}.\n", from.join(", then "));
    }
    text += "\n";
    for line in &told.lines {
        text += &one(line, words);
    }
    if told.programs_more > 0 {
        let more = plural(told.programs_more, "more program", "more programs");
        text += &format!("{more} started, not shown\n");
    }
    if told.steps_more > 0 {
        let more = plural(told.steps_more, "more thing", "more things");
        text += &format!("{more} happened, not shown\n");
    }
    text
}

fn one(line: &Line, words: &Tale) -> String {
    let at = line.at.map_or_else(
        || "before          ".to_owned(),
        // The second is enough, and the time of a computer is told in UTC, as in the journal.
        |at| {
            let at = at.to_string();
            at.get(..19).unwrap_or(&at).replace('T', " ")
        },
    );
    let mut text = format!("{at:<19}  ");
    let did = match &line.by {
        Some(by) => format!("is started by {by}"),
        None => words.step(&line.what, &line.which),
    };
    text += &match (&line.who, &*line.what) {
        (Some(who), "alert" | "stopped") => format!("{did}, about {who}"),
        (Some(who), "changed" | "file" | "extension") => format!("{who}: {did}"),
        (Some(who), _) => format!("{who} {did}"),
        (None, _) => format!("(nobody saw who) {did}"),
    };
    if let Some(name) = &line.name {
        text += &format!(": {name}");
    }
    if line.times > 1 {
        text += &format!(" ({} times)", line.times);
    }
    if line.is_alerted && line.what == "starts" {
        text += "  <- the alert is about this one";
    }
    text + "\n"
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tw_api::StoryStep;
    use tw_schema::{Secret, Trace, Work};

    use super::*;

    fn at(seconds: u64) -> Timestamp {
        Timestamp::from_unix_nanos(
            1_798_725_600_000_000_000 + Duration::from_secs(seconds).as_nanos() as i128,
        )
        .unwrap()
    }

    fn program(id: u32, by: Option<u32>, program: &str, command: &str) -> StoryProgram {
        StoryProgram {
            id,
            by,
            pid: 4100 + id,
            at: Some(at(u64::from(id))),
            uid: Some(1000),
            program: program.to_owned(),
            script: None,
            command: command.to_owned(),
            opener: None,
            is_alerted: false,
        }
    }

    fn step(
        seconds: u64,
        by: Option<u32>,
        what: &str,
        which: &str,
        name: Option<&str>,
    ) -> StoryStep {
        StoryStep {
            at: at(seconds),
            by,
            what: what.to_owned(),
            which: which.to_owned(),
            name: name.map(str::to_owned),
            times: 1,
        }
    }

    pub(super) fn story() -> Story {
        let opener = |id, by, path, kind: &str| StoryProgram {
            at: None,
            opener: Some(kind.to_owned()),
            ..program(id, by, path, "")
        };
        Story {
            alert: 812,
            programs: vec![
                opener(0, None, "/usr/bin/ptyxis", "terminal"),
                opener(1, Some(0), "/usr/bin/bash", "terminal"),
                program(2, Some(1), "/usr/bin/npm", "install left-pad-pro"),
                program(3, Some(2), "/usr/bin/sh", "-c node setup.js"),
                StoryProgram {
                    script: Some("/home/al/app/setup.js".to_owned()),
                    is_alerted: true,
                    ..program(4, Some(3), "/usr/bin/node", "setup.js")
                },
            ],
            programs_more: 0,
            steps: vec![
                step(
                    4,
                    Some(4),
                    "read",
                    "ssh_key",
                    Some("/home/al/.ssh/id_ed25519"),
                ),
                StoryStep {
                    times: 3,
                    ..step(5, Some(4), "went", "203.0.113.7:443", None)
                },
                step(5, Some(4), "alert", "TW-SEC-009", Some("A key left")),
                step(9, None, "file", "created", Some("/etc/cron.d/x")),
            ],
            steps_more: 2,
        }
    }

    fn words(language: Language) -> Words {
        Words::new(language, "").unwrap()
    }

    #[test]
    fn it_is_told_in_the_order_it_happened() {
        assert_eq!(
            render(&story(), &words(Language::English).story),
            "The alert 812 is about /home/al/app/setup.js (process 4104).
It was opened from a terminal (/usr/bin/ptyxis), then a terminal (/usr/bin/bash).

2026-12-31 14:00:02  npm is started by bash: install left-pad-pro
2026-12-31 14:00:03  sh is started by npm: -c node setup.js
2026-12-31 14:00:04  setup.js is started by sh: setup.js  <- the alert is about this one
2026-12-31 14:00:04  setup.js reads an SSH key: /home/al/.ssh/id_ed25519
2026-12-31 14:00:05  setup.js goes to 203.0.113.7:443 (3 times)
2026-12-31 14:00:05  Tracewarden tells you, about setup.js: A key left
2026-12-31 14:00:09  (nobody saw who) a file appeared: /etc/cron.d/x
2 more things happened, not shown\n"
        );
    }

    #[test]
    fn the_desktop_is_asked_where_a_file_came_from_if_nobody_knows() {
        let mut told = story();
        told.steps = vec![
            step(4, Some(4), "came", UNKNOWN_ADDRESS, None),
            step(5, Some(2), "came", "https://a.example/npm", None),
        ];
        complete(&mut told, |path| {
            assert_eq!(path, "/home/al/app/setup.js");
            Some("https://b.example/setup.js".to_owned())
        });
        let text = render(&told, &words(Language::English).story);
        assert!(
            text.contains("setup.js comes from https://b.example/setup.js\n"),
            "{text}"
        );
        assert!(text.contains("npm comes from https://a.example/npm\n"));
        told.steps[0].which = UNKNOWN_ADDRESS.to_owned();
        complete(&mut told, |_| None);
        let text = render(&told, &words(Language::English).story);
        assert!(
            text.contains("setup.js was downloaded: its browser"),
            "{text}"
        );
    }

    #[test]
    fn two_programs_of_the_same_name_are_told_apart_and_nothing_hostile_is_printed() {
        let mut told = story();
        told.programs[3].program = "/tmp/npm".to_owned();
        told.programs[2].command = "\u{1b}[2Jinstall".to_owned();
        told.steps[0].name = Some("/home/al/\u{202e}cod.exe".to_owned());
        let text = render(&told, &words(Language::English).story);
        assert!(text.contains("npm (4102) is started by bash"), "{text}");
        assert!(
            text.contains("npm (4103) is started by npm (4102)"),
            "{text}"
        );
        assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
    }

    #[test]
    fn a_terminal_that_the_alert_is_about_is_in_the_story_itself() {
        let mut told = story();
        told.programs.truncate(2);
        told.programs[1].is_alerted = true;
        let laid = tell(&told);
        assert_eq!(laid.from.len(), 1);
        assert_eq!(laid.lines[0].who.as_deref(), Some("bash"));
    }

    #[test]
    fn each_thing_that_can_happen_has_its_words_in_each_language() {
        for language in [Language::English, Language::French] {
            let words = words(language);
            let any = |what: &str| words.story.step(what, "?");
            for what in [
                "starts",
                "came",
                "read",
                "used",
                "encrypted",
                "went",
                "waits",
                "controls",
                "works",
                "file",
                "extension",
                "skill",
                "package",
                "changed",
                "alert",
                "stopped",
            ] {
                assert_ne!(any(what), format!("{what} ?"), "{language:?}");
            }
            for secret in Secret::ALL {
                let name = secret.as_str();
                let (read, used) = (
                    words.story.step("read", name),
                    words.story.step("used", name),
                );
                assert!(
                    read != any("read") || used != any("used"),
                    "{language:?} {name}"
                );
            }
            for trace in Trace::ALL {
                let name = trace.as_str();
                // Those five are commands: the story shows them as they are.
                let is_command = name.contains("command")
                    || name.contains("run")
                    || name == "shell_from_document";
                let is_said = words.story.step("changed", name) != any("changed");
                assert_ne!(is_said, is_command, "{language:?} {name}");
            }
            assert_ne!(words.story.step("works", Work::Busy.as_str()), any("works"));
        }
    }
}

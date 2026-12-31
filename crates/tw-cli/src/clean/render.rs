//! What `tracewarden clean` prints.

use std::fmt::Write as _;

use super::{Aside, Done, Item, Looked, Who, Why};
use crate::status::{escape, plural};

/// What each kind of thing is called.
fn kind(kind: &str) -> &str {
    match kind {
        "unit" => "unit of systemd",
        "file" => "file that starts with the session or the machine",
        "line" => "line of a file",
        "value" => "value of the registry",
        "task" => "planned task",
        "service" => "service",
        "cron" => "line of your crontab",
        "program" => "program",
        _ => "somewhere else",
    }
}

/// What would start the programs of an alert again, for a person to read.
#[must_use]
pub fn render_looked(looked: &Looked, is_admin: bool) -> String {
    let alert = looked.alert;
    let mut text = String::new();
    let (starts, programs): (Vec<_>, Vec<_>) = looked
        .items
        .iter()
        .partition(|item| item.why != Why::Itself);
    if starts.is_empty() {
        let _ = writeln!(
            text,
            "Nothing starts the programs of the alert {alert} again, among {}.",
            plural(
                looked.looked_at as u64,
                "thing that starts by itself",
                "things that start by themselves"
            )
        );
    } else {
        let _ = writeln!(
            text,
            "What would start the programs of the alert {alert} again:\n"
        );
    }
    for item in starts {
        let _ = writeln!(text, "  {}  {}: {}", item.id, kind(item.kind), item.place);
        let _ = writeln!(text, "            it runs: {}", item.runs);
        let _ = writeln!(
            text,
            "            {}{}",
            match item.why {
                Why::Runs => "it runs a program of the alert",
                Why::Same => "it runs the same command",
                Why::Appeared => "it appeared right after a program of the alert did something",
                Why::Itself => "",
            },
            match item.who {
                Who::Mine => "",
                Who::System if is_admin => "",
                Who::System if cfg!(windows) => "; it takes an administrator",
                Who::System => "; it takes sudo",
                Who::Other if cfg!(windows) => "; it belongs to someone else, who has to do it",
                Who::Other => "; it is in a home: its owner sets it aside, without sudo",
                Who::Nobody => "; it cannot be set aside from here",
            }
        );
    }
    if !programs.is_empty() {
        text += "\nThe programs themselves, which are left there unless you say so:\n\n";
        for item in programs {
            let _ = writeln!(text, "  {}  {}", item.id, item.place);
        }
    }
    if !looked.changed.is_empty() {
        text += "\nThese files changed at the same time. Nothing in them names a program of the alert: open them and look.\n\n";
        for file in &looked.changed {
            let _ = writeln!(text, "  {file}");
        }
    }
    if !looked.unknown.is_empty() {
        text += "\nNot looked at:\n";
        for why in &looked.unknown {
            let _ = writeln!(text, "  {}", escape(why));
        }
    }
    if !looked.items.is_empty() {
        let _ = write!(
            text,
            "\nNothing was changed. To set aside all that starts by itself:  tracewarden clean {alert} --all\nOr what you choose, by its number:                        tracewarden clean {alert} --set-aside {}\nNothing is deleted: `tracewarden clean` says how to put it back.\n",
            looked.items.first().map_or("", |item| &item.id)
        );
    }
    text
}

/// What was set aside.
///
/// # Errors
///
/// Fails if something was not, with why.
pub fn render_done(done: &[Done]) -> Result<String, String> {
    let mut text = String::new();
    let mut failed = String::new();
    for one in done {
        match &one.failed {
            None => {
                let _ = writeln!(text, "Set aside: {} ({})", one.place, kind(one.kind));
            }
            Some(why) => {
                let _ = write!(failed, "\n  {}: {}", one.place, escape(why));
            }
        }
    }
    if done.is_empty() {
        text += "Nothing of yours to set aside.\n";
    } else if !text.is_empty() {
        text += "Nothing was deleted: `tracewarden clean` lists what was set aside, and how to put it back.\n";
    }
    if failed.is_empty() {
        Ok(text)
    } else {
        Err(format!("{text}not set aside:{failed}"))
    }
}

/// What is left for an administrator, once whoever asks set aside what is theirs; empty if nothing is.
#[must_use]
pub fn render_left(looked: &Looked, is_admin: bool) -> String {
    let is_left = |item: &&Item| item.is_chosen && item.who == Who::System;
    let left = looked.items.iter().filter(is_left).count() as u64;
    if left == 0 || is_admin {
        return String::new();
    }
    let what = plural(left, "more thing is", "more things are");
    if cfg!(windows) {
        format!("{what} of the system: run it again as an administrator.\n")
    } else {
        format!(
            "{what} of the system: sudo tracewarden clean {} --all\n",
            looked.alert
        )
    }
}

/// All that was set aside, for a person to read.
#[must_use]
pub fn render_aside(all: &[Aside]) -> String {
    if all.is_empty() {
        return "Nothing was set aside. `tracewarden clean` with the number of an alert looks for what would start its programs again.\n".to_owned();
    }
    let mut text = "Set aside. Nothing was deleted, and each can be put back:\n\n".to_owned();
    for one in all {
        let _ = writeln!(text, "  {}  {}: {}", one.id, kind(one.kind), one.place);
        let _ = writeln!(text, "            it runs: {}", one.runs);
        let _ = writeln!(text, "            {}, from the alert {}", one.at, one.alert);
        let sudo = match (one.of_system, cfg!(windows)) {
            (true, false) => "sudo ",
            _ => "",
        };
        let note = match (one.of_system, cfg!(windows)) {
            (true, true) => ", as an administrator",
            _ => "",
        };
        let _ = writeln!(
            text,
            "            to put it back: {sudo}tracewarden clean --back {}{note}",
            one.id
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use tw_audit::At;

    use super::super::Thing;
    use super::*;

    fn item(id: &str, who: Who, why: Why) -> Item {
        Item {
            id: id.to_owned(),
            kind: "unit",
            place: format!("/{id}"),
            runs: "/tmp/x".to_owned(),
            why,
            who,
            is_chosen: why != Why::Itself,
            thing: Thing::Begin(At::Unit(format!("/{id}"))),
        }
    }

    fn looked(items: Vec<Item>) -> Looked {
        Looked {
            alert: 812,
            items,
            changed: Vec::new(),
            looked_at: 40,
            unknown: Vec::new(),
        }
    }

    #[test]
    fn what_is_found_is_said_with_what_to_do() {
        let found = looked(vec![
            item("aa", Who::Mine, Why::Runs),
            item("bb", Who::System, Why::Appeared),
            item("cc", Who::Mine, Why::Itself),
        ]);
        let text = render_looked(&found, false);
        assert!(text.contains("aa  unit of systemd: /aa"), "{text}");
        assert!(text.contains("it runs a program of the alert\n"));
        assert!(text.contains("The programs themselves"));
        assert!(text.contains("tracewarden clean 812 --set-aside aa"));
        let left = render_left(&found, false);
        assert!(left.starts_with("1 more thing is of the system"), "{left}");
        assert_eq!(render_left(&found, true), "");
        let none = render_looked(&looked(Vec::new()), false);
        assert!(none.starts_with("Nothing starts the programs of the alert 812 again, among 40"));
        assert!(!none.contains("--all"));
    }

    #[test]
    fn what_failed_is_an_error_with_what_worked() {
        let done = |failed: Option<&str>| Done {
            id: "aa".to_owned(),
            kind: "cron",
            place: "crontab".to_owned(),
            failed: failed.map(str::to_owned),
        };
        assert!(
            render_done(&[done(None)])
                .unwrap()
                .contains("Set aside: crontab")
        );
        let mixed = render_done(&[done(None), done(Some("no"))]).unwrap_err();
        assert!(mixed.contains("Set aside: crontab") && mixed.ends_with("crontab: no"));
        assert!(render_done(&[]).is_ok());
    }
}

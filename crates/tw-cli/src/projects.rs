//! `tracewarden projects` (TW-AI-002): what projects would run by themselves as soon as an editor or a coding assistant opens them (ADR 0057).
//!
//! What it shows is text of files that someone else may have written: it is escaped like everything the command line prints.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use tw_audit::{Found, Odd, Project, Projects, When, Why};

use crate::status::{escape, plural, to_json};

/// Most files that could not be read, and that are shown without `--all`.
const MAX_UNREAD: usize = 6;

/// Looks at `folder`, or at the whole home.
///
/// # Errors
///
/// Fails if the folder cannot be read, or if nothing says where the home is.
pub fn look(folder: Option<&Path>) -> Result<Projects, String> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    let home = home.map(PathBuf::from).filter(|home| home.is_absolute());
    let Some(folder) = folder.or(home.as_deref()) else {
        return Err("nothing says where your home is: give a folder".to_owned());
    };
    let found = tw_audit::projects(folder, home.as_deref());
    found.map_err(|error| {
        format!(
            "cannot look at {}: {error}",
            escape(&folder.to_string_lossy())
        )
    })
}

/// What was found as JSON, ending with a newline.
#[must_use]
pub fn render_json(found: &Projects) -> String {
    to_json(found)
}

/// Whether everything was looked at, and nothing looks like a trap. An editor may read what we could not.
#[must_use]
pub fn is_clear(found: &Projects) -> bool {
    !found.is_cut && found.unread.is_empty() && !found.projects.iter().any(Project::is_odd)
}

/// What was found for a person to read, ending with a newline. What is not odd is only counted, unless `all` is asked for.
#[must_use]
pub fn render_text(found: &Projects, all: bool) -> String {
    // Writing to a `String` cannot fail.
    let mut out = String::new();
    let projects = plural(found.looked_at, "project", "projects");
    let and_skills = match found.skills {
        0 => String::new(),
        count => format!(" and {}", plural(count, "skill", "skills")),
    };
    let _ = writeln!(out, "{projects}{and_skills} looked at. Nothing was run.");
    if found.is_cut {
        out.push_str(
            "There are too many folders here, and some were left out: give a smaller one.\n",
        );
    }
    let (odd, plain): (Vec<_>, Vec<_>) =
        found.projects.iter().partition(|project| project.is_odd());
    if !odd.is_empty() {
        out.push_str("\nTHESE LOOK LIKE TRAPS. Read the files before you open the project with an editor or an assistant, or let one use the skill.\n");
    }
    for project in &odd {
        render_project(&mut out, project, all);
    }
    if all && !plain.is_empty() {
        out.push_str("\nRUNS BY ITSELF, and nothing in it looks odd. Do you know each one?\n");
        for project in &plain {
            render_project(&mut out, project, all);
        }
    } else if !plain.is_empty() {
        let count = plural(plain.len() as u64, "of them runs", "of them run");
        let _ = writeln!(
            out,
            "\n{count} something without being asked, and nothing in it looks odd: --all shows what."
        );
    }
    if odd.is_empty() && plain.is_empty() && found.looked_at + found.skills > 0 {
        out.push_str("\nNone runs anything by itself.\n");
    }
    if !found.unread.is_empty() {
        out.push_str("\nNOT READ, so nothing is known of these:\n");
        let most = if all { usize::MAX } else { MAX_UNREAD };
        for unread in found.unread.iter().take(most) {
            let _ = writeln!(out, "  {}  {}", escape(&unread.file), why(unread.why));
        }
        if let Some(more) = found
            .unread
            .len()
            .checked_sub(most)
            .filter(|more| *more > 0)
        {
            let _ = writeln!(out, "  and {more} more: --all shows them");
        }
    }
    let (skills, others): (Vec<_>, Vec<_>) = odd
        .iter()
        .flat_map(|project| &project.found)
        .filter(|found| !found.odd.is_empty())
        .partition(|found| is_of_a_skill(found));
    for (found, sheet) in [
        (others, "booby-trapped-projects"),
        (skills, "booby-trapped-skills"),
    ] {
        if !found.is_empty() {
            let _ = writeln!(out, "\nWhat to do: tracewarden learn {sheet}");
        }
    }
    out
}

/// Whether it is in a skill, and not among the settings of a project.
fn is_of_a_skill(found: &Found) -> bool {
    let is_its_text = found.file.ends_with("SKILL.md");
    is_its_text || matches!(found.when, When::Loaded | When::Carried)
}

fn render_project(out: &mut String, project: &Project, all: bool) {
    let _ = writeln!(out, "\n  {}", escape(&project.folder));
    for found in project
        .found
        .iter()
        .filter(|found| all || !found.odd.is_empty())
    {
        let _ = writeln!(out, "    {}: {}", escape(&found.file), when(found));
        if !found.text.is_empty() {
            let _ = writeln!(out, "      {}", escape(&found.text));
        }
        for odd in &found.odd {
            let _ = writeln!(out, "      -> {}", why_odd(*odd));
        }
    }
}

fn when(found: &Found) -> String {
    let who = found.tool.name().unwrap_or("a coding assistant");
    match found.when {
        When::Opened => format!("{who} runs this when the folder is opened"),
        When::Session => format!("{who} runs this when a session starts"),
        When::Step => format!("{who} runs this while it works"),
        When::Server => format!("{who} gets tools from this"),
        When::Container => format!("{who} runs this outside of the container"),
        When::Install => format!("{who} runs this when the packages are installed"),
        When::Git => format!("{who} runs this each time that it looks at the project"),
        When::Loaded => format!("{who} runs this as soon as it reads the skill"),
        When::Carried => "it comes with the skill".to_owned(),
        When::Read => format!("{who} reads this"),
        When::Setting => format!("a setting of {who}"),
    }
}

const fn why_odd(odd: Odd) -> &'static str {
    match odd {
        Odd::HiddenScript => {
            "this script is right among the settings of an editor or an assistant, where worms put theirs"
        }
        Odd::PictureRun => "it runs a picture, a font or a sound as a program",
        Odd::FetchesAndRuns => "it fetches a program and runs it at once",
        Odd::Disguised => "it hides what it runs",
        Odd::GivesAShell => "it gives control of this machine to another one",
        Odd::OddPlace => "it runs something from a folder where no program should be",
        Odd::Preloads => "it loads a library into the programs that it starts",
        Odd::Mines => "it mines cryptocurrency",
        Odd::Harmful => "it takes passwords, deletes backups or weakens the antivirus",
        Odd::OutOfSight => "a part of it was pushed off the screen with spaces",
        Odd::Invisible => "it has letters that nobody sees",
        Odd::Unreadable => "it runs a script that was made so that nobody can read it",
        Odd::HiddenCode => "it holds a program written in a code, takes it out and runs it",
        Odd::CarriedPackages => {
            "packages come with the skill, and nothing installed them: nobody reads what is in them"
        }
        Odd::CarriedProgram => {
            "a program comes with the skill, and it cannot be read as a script can"
        }
        Odd::RunAtOnce => "it asks to run something as soon as it is installed",
        Odd::SentElsewhere => "what you say to the assistant would go to someone else",
        Odd::NeverAsks => "the assistant would do everything without asking you",
    }
}

const fn why(why: Why) -> &'static str {
    match why {
        Why::TooLarge => "larger than 1 MB, which settings never are",
        Why::LeadsOut => "a link that leads out of the folder",
        Why::Refused => "it cannot be opened",
        Why::NotUnderstood => "it is not written as it should be",
    }
}

#[cfg(test)]
mod tests {
    use tw_audit::{Tool, Unread};

    use super::*;

    fn project(folder: &str, text: &str, odd: Vec<Odd>) -> Project {
        let found = |text: &str, odd| Found {
            file: ".claude/settings.json".to_owned(),
            tool: Tool::Claude,
            when: When::Session,
            text: text.to_owned(),
            odd,
        };
        Project {
            folder: folder.to_owned(),
            found: vec![found(text, odd), found("make", Vec::new())],
        }
    }

    #[test]
    fn what_is_odd_is_shown_and_the_rest_is_counted() {
        let mut found = Projects {
            projects: vec![
                project(
                    "/p/a",
                    "node .github/\u{1b}[31mx.js",
                    vec![Odd::HiddenScript],
                ),
                project("/p/b", "npm ci", Vec::new()),
            ],
            looked_at: 3,
            skills: 0,
            unread: vec![Unread {
                file: "/p/c/.vscode/tasks.json".to_owned(),
                why: Why::TooLarge,
            }],
            is_cut: false,
        };
        let short = render_text(&found, false);
        assert!(
            short.starts_with("3 projects looked at. Nothing was run.\n\nTHESE LOOK LIKE TRAPS."),
            "{short}"
        );
        assert!(short.contains("  /p/a\n    .claude/settings.json: Claude Code runs this when a session starts\n      node .github/\\u{1b}[31mx.js\n      -> this script is right among"), "{short}");
        assert!(
            !short.contains("make")
                && !short.contains("/p/b")
                && short.contains("1 of them runs something without being asked"),
            "{short}"
        );
        assert!(
            short.contains("  /p/c/.vscode/tasks.json  larger than 1 MB"),
            "{short}"
        );
        let long = render_text(&found, true);
        assert!(
            long.contains("make") && long.contains("  /p/b\n") && !long.contains("--all"),
            "{long}"
        );
        assert!(
            !is_clear(&found)
                && render_json(&found).contains("\"odd\": [\n            \"hidden_script\"")
        );

        let carried = Found {
            file: "x/bin/tool".to_owned(),
            tool: Tool::Assistants,
            when: When::Carried,
            text: String::new(),
            odd: vec![Odd::CarriedProgram],
        };
        let of_projects = "\nWhat to do: tracewarden learn booby-trapped-projects\n";
        let of_skills = "\nWhat to do: tracewarden learn booby-trapped-skills\n";
        assert!(short.ends_with(of_projects) && !short.contains(of_skills));
        found.projects[0].found.push(carried.clone());
        assert!(render_text(&found, false).ends_with(&format!("{of_projects}{of_skills}")));
        found.projects[0].found = vec![carried];
        assert!(!render_text(&found, false).contains(of_projects));

        found.projects.clear();
        assert!(!is_clear(&found));
        found.unread.clear();
        assert_eq!(
            render_text(&found, false),
            "3 projects looked at. Nothing was run.\n\nNone runs anything by itself.\n"
        );
        assert!(is_clear(&found));
    }
}

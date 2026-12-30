//! `tracewarden approve` (TW-RSP-006, ADR 0049): to say that what an alert is about is normal, to list what was said to be, and to take it back. A tool that lets
//! someone elsewhere control this machine is approved by its name (ADR 0052).
//!
//! Only an administrator can write the list. The application runs this same command, with the password of one.

use std::fmt::{self, Write as _};
use std::io;
use std::path::Path;
use std::thread;
use std::time::Duration;

use tw_api::{AlertStatus, ApprovalStatus, ApprovalsStatus, AskedStatus};
use tw_engine::approve::{Asked, Refusal};
use tw_os::places::CONFIG;
use tw_os::{approvals, seal};
use tw_schema::approval::{Approval, Approvals, Approved, Right};
use tw_schema::{EventId, FilePath, Timestamp, ToolName};

use crate::status::{escape, plural, to_json};
use crate::words::Words;

/// What comes before a command that needs all rights.
const SUDO: &str = if cfg!(windows) { "" } else { "sudo " };

/// When the approval of a tool ends.
const TOOL: &str = "wherever it is, until you take it back";

/// Said of an alert whose rule follows others.
const FOLLOWS: &str = "follows";

/// What is in the list at `path`, as it was written last: `tw-core` reads it again within a second or two.
#[must_use]
pub fn read(path: &Path) -> ApprovalsStatus {
    match approvals::load(path) {
        Ok(list) => ApprovalsStatus::from(&list),
        Err(error) => ApprovalsStatus {
            trouble: error.to_string(),
            ..ApprovalsStatus::default()
        },
    }
}

/// The approvals as JSON, ending with a newline.
#[must_use]
pub fn render_json(approvals: &ApprovalsStatus) -> String {
    to_json(approvals)
}

/// The approvals for a person to read, ending with a newline.
#[must_use]
pub fn render_text(approvals: &ApprovalsStatus) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, approvals);
    out
}

/// One line for `tracewarden status`.
pub(crate) fn summary(approvals: &ApprovalsStatus) -> String {
    let all = approvals.list.len() as u64 + approvals.more;
    if !approvals.trouble.is_empty() {
        "NOTHING: the list cannot be read; see `tracewarden approve`".to_owned()
    } else if all == 0 {
        "nothing".to_owned()
    } else {
        format!(
            "{}; see `tracewarden approve`",
            plural(all, "program or script", "programs or scripts")
        )
    }
}

fn write_text(out: &mut String, approvals: &ApprovalsStatus) -> fmt::Result {
    if !approvals.trouble.is_empty() {
        writeln!(
            out,
            "NOTHING IS APPROVED: the list cannot be read ({}).\n",
            escape(&approvals.trouble)
        )?;
    }
    if approvals.list.is_empty() {
        return writeln!(
            out,
            "Nothing was said to be normal. For what an alert is about: {SUDO}tracewarden approve NUMBER\n\
             NUMBER is the one that the alert has in `tracewarden watch`."
        );
    }
    writeln!(out, "These raise no alert any more:")?;
    for approval in &approvals.list {
        write_one(out, approval)?;
    }
    if approvals.more > 0 {
        writeln!(out, "\nand {} more", approvals.more)?;
    }
    writeln!(
        out,
        "\nTo take one back: {SUDO}tracewarden approve --remove ID"
    )
}

fn write_one(out: &mut String, approval: &ApprovalStatus) -> fmt::Result {
    let right = Right::from_name(&approval.right).map_or_else(|| escape(&approval.right), may);
    writeln!(
        out,
        "\n  {}\n    may {right}\n    {}; since {}\n    ID {}",
        match &approval.tool {
            Some(tool) => escape(tool),
            None => who(&approval.program, approval.script.as_ref()),
        },
        if approval.tool.is_some() {
            TOOL
        } else {
            until(approval.sealed)
        },
        approval.at,
        escape(&approval.id)
    )
}

/// The program, or the script and what runs it.
fn who(program: &FilePath, script: Option<&FilePath>) -> String {
    let program = escape(program.as_str());
    match script {
        Some(script) => format!("{}, run by {program}", escape(script.as_str())),
        None => program,
    }
}

/// What a right gives, after "may".
fn may(right: Right) -> String {
    match right {
        Right::Secrets => "read your passwords, your private keys, your tokens, your wallets and your open sessions",
        Right::Tokens => "read the tokens of your tools: Git, npm, AWS, coding assistants and the like",
        Right::Wallets => "read your wallets of cryptocurrency",
        Right::Sessions => {
            "read what keeps you logged in to Discord, Telegram, Steam, Signal and Slack"
        }
        Right::Decoys => "open the false secrets that Tracewarden put for thieves",
        Right::Encryption => "encrypt your files",
        Right::Capture => "use the webcam and the microphone, and record the screen",
        Right::Input => "listen to the keyboard, and read all that you copy",
        Right::Programs => "start from where it is, and go to the Internet from there",
        Right::Mining => "mine cryptocurrency, and keep the processor busy for long",
        Right::Control => "let someone elsewhere see and use this machine",
    }
    .to_owned()
}

/// When an approval ends by itself.
fn until(is_sealed: bool) -> &'static str {
    if is_sealed {
        "ends when the file changes"
    } else {
        "its updates too: only an administrator can change it"
    }
}

/// What the alert `seq` is about, among the last `alerts`.
///
/// # Errors
///
/// Why it cannot be approved, for a person to read.
pub fn of_alert(alerts: &[AlertStatus], seq: u64) -> Result<Asked, String> {
    let alert = alerts
        .iter()
        .find(|alert| alert.seq == seq)
        .ok_or_else(|| format!("alert #{seq} is not among the last ones"))?;
    let asked = alert.asked.as_ref().ok_or_else(|| {
        format!(
            "nothing in alert #{seq} can be said to be normal: {}",
            escape(&alert.title)
        )
    })?;
    of_status(asked)
}

/// The same, from what `tw-core` says of an alert.
///
/// # Errors
///
/// Why it cannot be approved, for a person to read.
pub fn of_status(asked: &AskedStatus) -> Result<Asked, String> {
    if asked.refused.as_deref() == Some(FOLLOWS) {
        return Err(
            "this alert follows another one, about what the program read first: approve that one"
                .to_owned(),
        );
    }
    let right = Right::from_name(&asked.right)
        .ok_or_else(|| "this tw-core is newer: update this command".to_owned())?;
    let asked = Asked {
        right,
        program: asked.program.clone(),
        script: asked.script.clone(),
        tool: asked
            .tool
            .as_deref()
            .and_then(|tool| ToolName::new(tool).ok()),
    };
    check(&asked)?;
    Ok(asked)
}

/// Whether it can be approved.
pub(crate) fn check(asked: &Asked) -> Result<(), String> {
    let Some(refusal) = asked.refusal() else {
        return Ok(());
    };
    let program = escape(asked.program.as_str());
    let why = match refusal {
        Refusal::Interpreter => format!(
            "{program} runs scripts, and which one is not known: a thief's would be allowed too"
        ),
        Refusal::Tool => {
            format!("{program} does what it is told, by a thief too")
        }
        Refusal::Script => format!(
            "no script may {}: whoever runs a program as you could borrow it",
            may(asked.right)
        ),
        Refusal::Place => {
            return Err(
                "the path of this program is not known, or cannot be shown as it is".to_owned(),
            );
        }
    };
    // Those that have no list of their own there.
    let list = match asked.right {
        Right::Wallets | Right::Sessions | Right::Decoys => Right::Secrets,
        right => right,
    };
    Err(format!(
        "{why}. If you are sure, write it yourself under [{}] in {CONFIG}",
        list.as_str()
    ))
}

/// Waits until `tw-core` knows that `tool` is allowed, as `ask` says: it reads the list again within a second or two. Not for ever: it may not run.
pub fn wait_for(tool: &ToolName, ask: impl Fn() -> Option<ApprovalsStatus>) {
    const TRIES: u32 = 25;
    const PAUSE: Duration = Duration::from_millis(200);
    for _ in 0..TRIES {
        let Some(approvals) = ask() else {
            return;
        };
        let is_it = |one: &ApprovalStatus| one.tool.as_deref() == Some(tool.as_str());
        if approvals.list.iter().any(is_it) {
            return;
        }
        thread::sleep(PAUSE);
    }
}

/// The arguments of `tracewarden approve` for `asked`: whoever gives their password sees them.
#[must_use]
pub fn arguments(asked: &Asked) -> Vec<String> {
    if let Some(tool) = &asked.tool {
        let program = asked.program.as_str().to_owned();
        return vec![
            "--tool".to_owned(),
            tool.to_string(),
            "--program".to_owned(),
            program,
        ];
    }
    let mut args = vec![
        "--right".to_owned(),
        asked.right.as_str().to_owned(),
        "--program".to_owned(),
        asked.program.as_str().to_owned(),
    ];
    if let Some(script) = &asked.script {
        args.extend(["--script".to_owned(), script.as_str().to_owned()]);
    }
    args
}

/// What is about to be approved, for whoever has to confirm it. Ends with a newline.
///
/// # Errors
///
/// Why it cannot be approved, for a person to read.
pub fn describe(asked: &Asked) -> Result<String, String> {
    let approval = seal_all(asked)?;
    Ok(format!(
        "{}\n  may {}, and raises no alert any more\n  {}\n",
        name(asked),
        may(asked.right),
        ends(&approval),
    ))
}

/// What is approved: the tool, or the program.
fn name(asked: &Asked) -> String {
    match &asked.tool {
        Some(tool) => tool.to_string(),
        None => who(&asked.program, asked.script.as_ref()),
    }
}

fn ends(approval: &Approval) -> &'static str {
    match approval.tool {
        Some(_) => TOOL,
        None => until(approval.is_sealed()),
    }
}

/// The same in `words`, for a window that ends with a question.
///
/// # Errors
///
/// As [`describe`].
pub fn ask_in(words: &Words, asked: &Asked) -> Result<String, String> {
    let approval = seal_all(asked)?;
    let said = &words.approve;
    if let Some(tool) = &asked.tool {
        return Ok(said.control.replace("{tool}", tool.as_str()));
    }
    let program = escape(asked.program.as_str());
    let who = match &asked.script {
        Some(script) => said
            .run_by
            .replace("{program}", &program)
            .replace("{script}", &escape(script.as_str())),
        None => program,
    };
    let right = asked.right.as_str();
    let may = said.rights.get(right).map_or(right, String::as_str);
    let until = if approval.is_sealed() {
        &said.until
    } else {
        &said.updates
    };
    Ok(format!(
        "{who}\n\n{}\n{until}\n\n{}",
        said.then.replace("{right}", may),
        said.question
    ))
}

/// The approval of `asked`, with what is in its files now.
fn seal_all(asked: &Asked) -> Result<Approval, String> {
    check(asked)?;
    let sealed = |path: &FilePath| {
        let file = Path::new(path.as_str());
        let sha256 = if asked.tool.is_some() || seal::is_of_administrators(file) {
            None
        } else {
            let seal = seal::of(file);
            Some(seal.map_err(|error| failed("read", file, &error))?)
        };
        Ok::<_, String>(Approved {
            path: path.clone(),
            sha256,
        })
    };
    Ok(Approval {
        id: EventId::generate(),
        right: asked.right,
        program: sealed(&asked.program)?,
        script: asked.script.as_ref().map(sealed).transpose()?,
        tool: asked.tool.clone(),
        at: Timestamp::now(),
    })
}

/// Approves `asked` in the list at `path`, and says what that does. An approval of the same thing is replaced.
///
/// # Errors
///
/// Why it cannot be approved, or why the list could not be read or written.
pub fn give(path: &Path, asked: &Asked) -> Result<String, String> {
    let approval = seal_all(asked)?;
    let mut list = load(path)?;
    list.0.retain(|known| {
        let script = known.script.as_ref().map(|script| &script.path);
        if asked.tool.is_some() {
            return known.tool != asked.tool;
        }
        !(known.right == asked.right
            && known.program.path == asked.program
            && script == asked.script.as_ref())
    });
    let said = format!(
        "{} may now {}: {}.\nTo take it back: {SUDO}tracewarden approve --remove {}\n",
        name(asked),
        may(asked.right),
        ends(&approval),
        approval.id
    );
    list.0.push(approval);
    save(path, &list)?;
    Ok(said)
}

/// Takes the approval `id` back from the list at `path`, and says so.
///
/// # Errors
///
/// If there is none, or why the list could not be read or written.
pub fn take_back(path: &Path, id: EventId) -> Result<String, String> {
    let mut list = load(path)?;
    let at = list
        .0
        .iter()
        .position(|known| known.id == id)
        .ok_or_else(|| format!("nothing was approved as {id}: see `tracewarden approve`"))?;
    let taken = list.0.remove(at);
    save(path, &list)?;
    let left = plural(list.0.len() as u64, "approval", "approvals");
    if let Some(tool) = &taken.tool {
        return Ok(format!(
            "{tool} raises alerts again, and is stopped when it starts: close it if it runs. {left} left.\n"
        ));
    }
    Ok(format!(
        "{} raises alerts again. {left} left.\n",
        who(
            &taken.program.path,
            taken.script.as_ref().map(|script| &script.path)
        )
    ))
}

fn load(path: &Path) -> Result<Approvals, String> {
    approvals::load(path).map_err(|error| failed("read", path, &error))
}

fn save(path: &Path, list: &Approvals) -> Result<(), String> {
    approvals::save(path, list).map_err(|error| failed("write", path, &error))
}

fn failed(what: &str, path: &Path, error: &io::Error) -> String {
    let shown = escape(&path.to_string_lossy());
    match error.kind() {
        io::ErrorKind::PermissionDenied if cfg!(windows) => {
            format!("cannot {what} {shown}: run it as an administrator")
        }
        io::ErrorKind::PermissionDenied => format!("cannot {what} {shown}: run it with sudo"),
        _ => format!("cannot {what} {shown}: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tw_schema::alert::Severity;

    use super::*;
    use crate::language::Language;

    fn path(text: &str) -> FilePath {
        FilePath::new(text).unwrap()
    }

    fn alert(asked: Option<AskedStatus>) -> AlertStatus {
        AlertStatus {
            seq: 7,
            time: Timestamp::now(),
            feature: "TW-PHY-015".to_owned(),
            severity: Severity::High.as_str().to_owned(),
            title: "A program listens to the keyboard".to_owned(),
            key: Vec::new(),
            count: Some(1),
            repeat: false,
            values: Vec::new(),
            values_more: 0,
            note: String::new(),
            asked,
            process: None,
        }
    }

    fn asked(refused: Option<&str>) -> AskedStatus {
        AskedStatus {
            right: "input".to_owned(),
            program: path("/usr/bin/python3.14"),
            script: Some(path("/home/a/keys.py")),
            tool: None,
            refused: refused.map(str::to_owned),
            changed: false,
        }
    }

    #[test]
    fn an_alert_leads_to_what_it_is_about_or_says_why_not() {
        let found = of_alert(&[alert(Some(asked(None)))], 7).unwrap();
        assert_eq!(found.right, Right::Input);
        assert_eq!(found.script, Some(path("/home/a/keys.py")));
        let why = |alert: AlertStatus, seq| of_alert(&[alert], seq).unwrap_err();
        assert!(why(alert(None), 6).contains("#6 is not among"));
        assert!(why(alert(None), 7).contains("can be said to be normal"));
        assert!(why(alert(Some(asked(Some("follows")))), 7).contains("follows another one"));
        // It judges by itself: an older tw-core may have said yes.
        let mut all = asked(None);
        all.script = None;
        let why = why(alert(Some(all)), 7);
        assert!(
            why.contains("runs scripts") && why.contains("[input]"),
            "{why}"
        );
    }

    #[test]
    fn a_tool_is_approved_by_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("approvals.json");
        let mut asked = Asked {
            right: Right::Control,
            program: path("/home/a/Downloads/gone/anydesk"),
            script: None,
            tool: Some(ToolName::new("AnyDesk").unwrap()),
        };
        assert_eq!(
            arguments(&asked),
            [
                "--tool",
                "AnyDesk",
                "--program",
                "/home/a/Downloads/gone/anydesk"
            ]
        );
        let said = describe(&asked).unwrap();
        assert!(
            said.starts_with("AnyDesk\n  may let someone elsewhere"),
            "{said}"
        );
        // Its file is not looked at: it can be gone.
        give(&list, &asked).unwrap();
        asked.program = path("/usr/bin/anydesk");
        let said = give(&list, &asked).unwrap();
        assert!(said.contains("until you take it back"), "{said}");
        let known = approvals::load(&list).unwrap().0;
        assert_eq!(known.len(), 1, "the same tool");
        let shown = render_text(&read(&list));
        assert!(
            shown.contains("\n  AnyDesk\n") && !shown.contains("/usr/bin"),
            "{shown}"
        );
        for (language, words) in [
            (Language::English, "Someone on the phone"),
            (Language::French, "Quelqu’un au téléphone"),
        ] {
            let text = ask_in(&Words::new(language, "").unwrap(), &asked).unwrap();
            assert!(text.contains(words) && text.contains("AnyDesk"), "{text}");
        }
        let said = take_back(&list, known[0].id).unwrap();
        assert!(
            said.contains("AnyDesk raises alerts again, and is stopped"),
            "{said}"
        );
    }

    #[test]
    fn what_is_approved_is_listed_replaced_and_taken_back() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("approvals.json");
        let program = dir.path().join("tool");
        fs::write(&program, "1").unwrap();
        let asked = Asked {
            right: Right::Capture,
            program: path(program.to_str().unwrap()),
            script: None,
            tool: None,
        };
        let said = describe(&asked).unwrap();
        assert!(said.contains("record the screen") && said.contains("ends when the file changes"));
        assert!(!list.exists());

        let said = give(&list, &asked).unwrap();
        let first = approvals::load(&list).unwrap().0.remove(0);
        assert!(said.contains(&first.id.to_string()), "{said}");
        // The same one again, once its file changed: one approval, with the new seal.
        fs::write(&program, "2").unwrap();
        give(&list, &asked).unwrap();
        let known = approvals::load(&list).unwrap().0;
        assert_eq!(known.len(), 1);
        let shown = read(&list);
        assert!(shown.list[0].sealed && shown.trouble.is_empty());
        assert_ne!(read(dir.path()).trouble, "");
        assert_ne!(known[0].program.sha256, first.program.sha256);

        assert!(
            take_back(&list, first.id)
                .unwrap_err()
                .contains("nothing was approved")
        );
        assert!(
            take_back(&list, known[0].id)
                .unwrap()
                .contains("0 approvals left")
        );
        assert_eq!(approvals::load(&list).unwrap(), Approvals::default());

        fs::remove_file(&program).unwrap();
        assert!(give(&list, &asked).unwrap_err().starts_with("cannot read"));
    }

    #[test]
    fn a_window_says_the_same_in_the_language_of_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let files = ["python3", "keys.py"].map(|name| dir.path().join(name));
        for file in &files {
            fs::write(file, "").unwrap();
        }
        let [program, script] = files.map(|file| path(file.to_str().unwrap()));
        let asked = Asked {
            right: Right::Input,
            program: program.clone(),
            script: Some(script.clone()),
            tool: None,
        };
        let said = |language| ask_in(&Words::new(language, "").unwrap(), &asked).unwrap();
        let french = said(Language::French);
        let who = format!("{}, lancé par {}\n", script.as_str(), program.as_str());
        assert!(french.starts_with(&who), "{french}");
        assert!(french.contains("Il pourra écouter le clavier"), "{french}");
        assert!(french.contains("s’il change, l’alerte revient"), "{french}");
        assert!(french.ends_with("C’est normal\u{a0}?"), "{french}");
        // In a terminal, the same words as in a window.
        let english = Words::new(Language::English, "").unwrap();
        for right in Right::ALL {
            assert_eq!(english.approve.rights[right.as_str()], may(right));
        }
    }

    #[test]
    fn what_is_refused_is_for_a_list_that_exists() {
        for (right, list) in [
            (Right::Tokens, "[tokens]"),
            (Right::Wallets, "[secrets]"),
            (Right::Sessions, "[secrets]"),
            (Right::Decoys, "[secrets]"),
        ] {
            let asked = Asked {
                right,
                program: path("/usr/bin/cat"),
                script: None,
                tool: None,
            };
            let why = check(&asked).unwrap_err();
            assert!(why.contains(list), "{why}");
        }
    }

    #[test]
    fn a_program_of_the_system_keeps_its_approval_when_it_is_updated() {
        let system = if cfg!(windows) {
            r"C:\Program Files\Windows Defender\MpCmdRun.exe"
        } else {
            "/usr/bin/ls"
        };
        // Root's own in the containers of some machines only.
        if !seal::is_of_administrators(Path::new(system)) {
            return;
        }
        let asked = Asked {
            right: Right::Secrets,
            program: path(system),
            script: None,
            tool: None,
        };
        assert!(describe(&asked).unwrap().contains("its updates too"));
    }

    #[test]
    fn the_list_says_what_each_may_do_and_how_to_take_it_back() {
        let none = render_text(&ApprovalsStatus::default());
        assert!(none.starts_with("Nothing was said to be normal"), "{none}");
        let status = ApprovalsStatus {
            list: vec![ApprovalStatus {
                id: "01JF7Q2X9M4K8T3V5B6N0P1R2S".to_owned(),
                right: "input".to_owned(),
                program: path("/usr/bin/python3.14"),
                script: Some(path("/home/a/\u{202e}keys.py")),
                tool: None,
                at: Timestamp::now(),
                sealed: true,
            }],
            more: 3,
            trouble: String::new(),
        };
        let text = render_text(&status);
        assert!(
            text.contains("keys.py, run by /usr/bin/python3.14"),
            "{text}"
        );
        assert!(
            text.contains(r"\u{202e}") && text.contains("and 3 more"),
            "{text}"
        );
        assert!(text.contains("ID 01JF7Q2X9M4K8T3V5B6N0P1R2S"), "{text}");
        let broken = ApprovalsStatus {
            trouble: "it is not in the format".to_owned(),
            ..ApprovalsStatus::default()
        };
        assert!(render_text(&broken).starts_with("NOTHING IS APPROVED"));
    }

    #[test]
    fn a_tool_is_let_go_once_tw_core_knows_that_it_is_allowed() {
        let tool = ToolName::new("AnyDesk").unwrap();
        let allowed = ApprovalStatus {
            id: "x".to_owned(),
            right: "control".to_owned(),
            program: path("/usr/bin/anydesk"),
            script: None,
            tool: Some("AnyDesk".to_owned()),
            at: Timestamp::now(),
            sealed: false,
        };
        let asked = std::cell::Cell::new(0);
        wait_for(&tool, || {
            asked.set(asked.get() + 1);
            let list = if asked.get() < 3 {
                vec![]
            } else {
                vec![allowed.clone()]
            };
            Some(ApprovalsStatus {
                list,
                ..ApprovalsStatus::default()
            })
        });
        assert_eq!(asked.get(), 3);
        // Nothing to wait for.
        wait_for(&tool, || None);
    }
}

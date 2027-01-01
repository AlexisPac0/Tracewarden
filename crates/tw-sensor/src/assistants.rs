//! For which coding assistant a process works, on Linux (TW-AI-003, ADR 0069): the one that it is, or the first that is above it.

use tw_os::{assistants, script};
use tw_program::{Running, readable};
use tw_schema::{FilePath, ToolName};

use crate::exec::Recent;

/// Most processes looked at above one: a command of an assistant has three or four.
const MOST: usize = 24;

/// The assistant for which the process started by `parent` works, when it is itself `exe`, which interprets `script`.
pub(crate) fn of(
    recent: &Recent,
    parent: u32,
    exe: &FilePath,
    script: Option<&FilePath>,
) -> Option<ToolName> {
    let itself = assistants::named(exe.as_str(), script.map(FilePath::as_str));
    let name = itself.or_else(|| above(recent, parent))?;
    ToolName::new(name).ok()
}

fn above(recent: &Recent, parent: u32) -> Option<&'static str> {
    let mut pid = parent;
    for _ in 0..MOST {
        // The first process takes in all those whose parent is over.
        if pid <= 1 {
            return None;
        }
        let (exe, script, parent) = look(pid).or_else(|| remembered(recent, pid))?;
        if let Some(name) = assistants::named(&exe, script.as_deref()) {
            return Some(name);
        }
        pid = parent;
    }
    None
}

/// What the process `pid` runs now, and what started it.
fn look(pid: u32) -> Option<(String, Option<String>, u32)> {
    let running = Running::of(pid)?;
    let exe = readable(running.says().as_os_str());
    // An assistant that was updated runs on.
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_owned();
    let script = script::of_process(pid, &exe);
    let script = script.map(|script| readable(script.as_os_str()));
    Some((exe, script, running.parent))
}

/// What it ran, if it is over and started lately.
fn remembered(recent: &Recent, pid: u32) -> Option<(String, Option<String>, u32)> {
    let (process, script) = recent.running(pid)?;
    let script = script.map(|script| script.as_str().to_owned());
    Some((process.exe.as_str().to_owned(), script, process.ppid?))
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    fn what_a_command_of_an_assistant_starts_works_for_it() {
        // A shell called as one of them, with another below.
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join("claude");
        std::fs::copy("/bin/sh", &claude).unwrap();
        let mut child = Command::new(&claude)
            .args(["-c", "sh -c 'echo $$; read x'; true"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        std::io::BufRead::read_line(&mut out, &mut line).unwrap();
        let shell: u32 = line.trim().parse().unwrap();
        let recent = Recent::default();
        let cat = FilePath::new("/usr/bin/cat").unwrap();
        let found = |parent: u32| of(&recent, parent, &cat, None).map(|name| name.to_string());
        assert_eq!(found(shell).as_deref(), Some("Claude Code"));
        assert_eq!(found(child.id()).as_deref(), Some("Claude Code"));
        // This test runs for nobody, unless an assistant runs it.
        let itself = of(&recent, 1, &FilePath::new("/usr/bin/codex").unwrap(), None);
        assert_eq!(
            itself.map(|name| name.to_string()).as_deref(),
            Some("Codex")
        );
        assert_eq!(found(1), None);
        drop(child.stdin.take());
        child.wait().unwrap();
        assert_eq!(found(shell), None, "it is over, and nobody remembers it");
    }
}

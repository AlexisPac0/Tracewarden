//! What `tracewarden pauses` prints.

#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_api::{PauseStatus, PausesStatus};
use tw_cli::pauses::{render_json, render_text};
use tw_schema::{FilePath, Timestamp};

fn pause(pid: u32, exe: Option<&str>, role: &str, paused: bool, outcome: &str) -> PauseStatus {
    PauseStatus {
        time: Timestamp::from_unix_nanos(1_797_000_000_000_000_000).unwrap(),
        pid,
        uid: 1000,
        exe: exe.map(|exe| FilePath::new(exe).unwrap()),
        role: role.to_owned(),
        rule: "TW-FIL-007".to_owned(),
        paused,
        outcome: outcome.to_owned(),
        closed: 0,
        shut_out: false,
        tool: None,
    }
}

fn pauses(mode: &str, latest: Vec<PauseStatus>) -> PausesStatus {
    PausesStatus {
        mode: mode.to_owned(),
        theft: "off".to_owned(),
        control: "off".to_owned(),
        connected: true,
        total: 1,
        latest,
    }
}

/// What is done here: Windows cannot pause.
const STOPPED: &str = if cfg!(windows) { "ended" } else { "paused" };

#[test]
fn what_was_paused_is_shown_with_what_to_do() {
    let shown = pauses(
        "pause",
        vec![
            pause(42, Some("/tmp/update"), "writer", true, "paused"),
            pause(43, Some("/usr/bin/bash"), "parent", true, "paused"),
            pause(44, None, "writer", false, "already gone"),
        ],
    );
    let expected = "\
Programs that encrypt your files: STOPPED.
Programs that read your passwords and take them away: off.

2026-12-11T14:40:00Z  /tmp/update (process 42 of user 1000)
    encrypted files: paused
    STILL PAUSED. If it was you: tracewarden resume 42
    If it was not:           kill -KILL 42
2026-12-11T14:40:00Z  /usr/bin/bash (process 43 of user 1000)
    started what encrypted the files: paused
    not paused any more
2026-12-11T14:40:00Z  unknown program (process 44 of user 1000)
    encrypted files: already gone
";
    let expected = expected.replace("STOPPED", STOPPED);
    assert_eq!(render_text(&shown, |pid| pid == 42, &[]), expected);
    let json: serde_json::Value = serde_json::from_str(&render_json(&shown)).unwrap();
    assert_eq!(json["latest"][0]["exe"], "/tmp/update");
}

#[test]
fn a_simulation_says_that_it_is_one() {
    let would = pause(42, Some("/x"), "writer", false, "would have been paused");
    let text = render_text(&pauses("simulate", vec![would]), |_| true, &[]);
    let said = format!("Programs that encrypt your files: SIMULATION, nothing is {STOPPED}.\n");
    assert!(text.starts_with(&said), "{text}");
    assert!(text.contains("For real: `mode = "), "{text}");
    assert!(text.contains("would have been paused"), "{text}");
    assert!(!text.contains("kill"), "nothing to undo: {text}");
}

#[test]
fn it_says_when_nothing_can_be_paused_or_nothing_happened() {
    let mut nobody = pauses("pause", Vec::new());
    nobody.connected = false;
    let text = render_text(&nobody, |_| false, &[]);
    assert!(text.contains("TW-ACT IS NOT THERE"), "{text}");
    assert!(text.contains("Nothing of the kind"), "{text}");
    let off = render_text(&pauses("off", Vec::new()), |_| false, &[]);
    assert_eq!(off.matches(": off.\n").count(), 2, "{off}");
    assert_eq!(off.lines().count(), 2, "{off}");
    let old = render_text(&PausesStatus::default(), |_| false, &[]);
    assert_eq!(old.matches("not in this version of tw-core").count(), 2);
}

#[test]
fn a_thief_is_shown_with_its_connections() {
    let mut sender = pause(50, Some("/usr/bin/curl"), "sender", true, "paused");
    sender.rule = "TW-NET-024".to_owned();
    sender.closed = 2;
    let mut reader = pause(
        42,
        Some("/tmp/x"),
        "reader",
        false,
        "would have been paused",
    );
    reader.closed = 1;
    let mut shown = pauses("off", vec![sender, reader]);
    shown.theft = "pause".to_owned();
    let text = render_text(&shown, |_| false, &[]);
    assert!(
        text.contains(
            "went to the Internet after passwords were read: paused, and 2 connections closed\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("read passwords: would have been paused, and 1 connection closed\n"),
        "{text}"
    );
}

#[test]
fn hostile_names_do_not_reach_the_terminal() {
    let hostile = pause(42, Some("/tmp/\u{1b}[2J"), "\u{1b}", true, "\u{1b}[2J");
    let mut shown = pauses("pause", vec![hostile]);
    assert!(!render_text(&shown, |_| true, &[]).contains('\u{1b}'));
    shown.mode = "\u{1b}[2J".to_owned();
    assert!(!render_text(&shown, |_| true, &[]).contains('\u{1b}'));
}

#[cfg(unix)]
#[test]
fn the_kernel_says_what_is_paused() {
    use std::process::Command;
    use tw_cli::pauses::{end, is_paused, resume};

    let mut child = Command::new("sleep").arg("60").spawn().unwrap();
    let signal = |name: &str| {
        let status = Command::new("kill")
            .args([name, &child.id().to_string()])
            .status();
        assert!(status.unwrap().success());
        std::thread::sleep(std::time::Duration::from_millis(100));
        is_paused(child.id())
    };
    assert!(signal("-STOP"));
    let number = child.id().to_string();
    assert!(resume(&number).unwrap().contains("goes on"));
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!is_paused(child.id()));
    assert!(resume(&number).is_err(), "it is not paused any more");
    assert!(signal("-STOP"));
    end(&number).unwrap();
    child.wait().unwrap();
    for other in ["1", "0", "-1", "x", ""] {
        assert!(resume(other).is_err(), "{other}");
    }
    assert!(!is_paused(u32::MAX));
}

#[test]
fn who_is_kept_out_of_the_network_is_shown() {
    let program = FilePath::new("/x/thief.exe").unwrap();
    let text = render_text(&pauses("off", Vec::new()), |_| false, &[program]);
    assert!(text.contains("tracewarden resume PROGRAM"), "{text}");
    assert!(text.ends_with("    /x/thief.exe\n"), "{text}");
}

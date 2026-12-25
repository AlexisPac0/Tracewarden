//! What `tracewarden hunt` prints.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

#[cfg(unix)]
use std::fs;
use std::process::{Command, Output};

use tw_audit::{Hunted, Key, Maker, Sign, Start};
use tw_cli::hunt::{SHEET, STARTS, render_json, render_text};
use tw_schema::alert::Severity;

fn tracewarden(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tracewarden"))
        .args(args)
        .output()
        .unwrap()
}

fn sign(found: Vec<String>) -> Sign {
    Sign {
        feature: "TW-EXE-009",
        check: "odd_place",
        title: "Something odd",
        severity: Severity::High,
        found,
        why: "Because",
        honest: "sometimes",
        next: "look",
    }
}

#[test]
fn a_sign_says_what_was_found_and_when_it_is_honest() {
    let found = Hunted {
        signs: vec![sign(vec![
            "/etc/a: \u{1b}[31mred".to_owned(),
            "/etc/b".to_owned(),
        ])],
        unknown: vec!["what only root can read".to_owned()],
        starts: vec![
            Start {
                place: "/etc/c".to_owned(),
                runs: "/opt/c".to_owned(),
                made_by: Some(Maker::Nobody),
            },
            Start {
                place: "/etc/d".to_owned(),
                runs: "/opt/d".to_owned(),
                made_by: Some(Maker::Known("Al".to_owned())),
            },
        ],
        unwatched: vec!["folder D:".to_owned()],
        keys: vec![Key {
            place: "/root/.ssh/authorized_keys".to_owned(),
            key: "ssh-ed25519 …x al".to_owned(),
        }],
        start_files: 1,
        programs: 2,
        ..Hunted::default()
    };
    let expected = format!(
        "1 sign to look at, in 1 file that starts something, 2 programs of the system

high      Something odd (TW-EXE-009)
          found  /etc/a: \\u{{1b}}[31mred
                 /etc/b
          why    Because
          honest sometimes
          do     look

{STARTS}
  /etc/c
      /opt/c (nobody signed it)
  /etc/d
      /opt/d (made by Al)

KEYS THAT OPEN THIS MACHINE. Do you know each one?
  /root/.ssh/authorized_keys
      ssh-ed25519 …x al

THE ANTIVIRUS DOES NOT LOOK AT THIS. Did you ask for it?
  folder D:

NOT LOOKED AT
  what only root can read

A sign is not a proof: each says when it is honest. `tracewarden learn {SHEET}` says what to do if it is not.
"
    );
    assert_eq!(render_text(&found, false), expected);
    let json: serde_json::Value = serde_json::from_str(&render_json(&found)).unwrap();
    assert_eq!(json["signs"][0]["check"], "odd_place");
}

#[test]
fn long_lists_are_cut_unless_all_is_asked_for() {
    let many = |count: usize| (0..count).map(|n| format!("/x{n}")).collect::<Vec<_>>();
    let start = |runs: String| Start {
        place: "/etc/c".to_owned(),
        runs,
        made_by: None,
    };
    let found = Hunted {
        signs: vec![sign(many(9))],
        starts: many(20).into_iter().map(start).collect(),
        ..Hunted::default()
    };
    let short = render_text(&found, false);
    assert!(
        short.contains("and 3 more: --all lists them")
            && short.contains("  and 8 more: --all lists them"),
        "{short}"
    );
    let all = render_text(&found, true);
    assert!(
        all.contains("/x8") && all.contains("/x19") && !all.contains("more:"),
        "{all}"
    );
}

#[cfg(windows)]
#[test]
fn only_this_machine_is_hunted_on() {
    let refused = tracewarden(&["hunt", "--root", r"D:\"]);
    assert_eq!(refused.status.code(), Some(1));
    let found = tracewarden(&["hunt", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&found.stdout).unwrap();
    assert!(json["processes"].as_u64() > Some(10), "{json}");
}

#[cfg(unix)]
#[test]
fn a_disk_is_hunted_on_and_a_folder_that_is_not_one_is_refused() {
    let disk = tempfile::tempdir().unwrap();
    let root = disk.path().to_str().unwrap();
    let refused = tracewarden(&["hunt", "--root", root]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("not the disk of a machine"));

    fs::create_dir_all(disk.path().join("etc/cron.d")).unwrap();
    fs::write(
        disk.path().join("etc/passwd"),
        "root:x:0:0::/root:/bin/bash\n",
    )
    .unwrap();
    let clean = tracewarden(&["hunt", "--root", root]);
    let text = String::from_utf8_lossy(&clean.stdout).into_owned();
    assert!(
        clean.status.success() && text.starts_with("no sign of an intruder"),
        "{text}"
    );
    // Another machine: nothing of what runs on this one.
    assert!(!text.contains("process"), "{text}");

    fs::write(
        disk.path().join("etc/cron.d/a"),
        "@reboot root /dev/shm/a\n",
    )
    .unwrap();
    let found = tracewarden(&["hunt", "--json", "--root", root]);
    let json: serde_json::Value = serde_json::from_slice(&found.stdout).unwrap();
    assert_eq!(json["signs"][0]["found"][0], "/etc/cron.d/a: /dev/shm/a");
}

//! `tracewarden verify`: what it prints, and the command on a small machine.

#![cfg(unix)] // There are no packages to compare with on Windows.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::process::Command;

use tw_audit::{Change, Comparison, Difference};
use tw_cli::verify::{render_json, render_text};
use tw_schema::RawText;

fn file(path: &[u8], changes: &[Change]) -> Difference {
    Difference {
        path: RawText::new(path).unwrap(),
        package: "openssh-9.9-1.x86_64".to_owned(),
        changes: changes.to_vec(),
    }
}

fn clean() -> Comparison {
    let mut found = Comparison::default();
    (found.packages, found.files) = (2, 40);
    found
}

#[test]
fn what_changed_comes_first_and_the_rest_is_counted() {
    let mut found = clean();
    found.changed = vec![
        file(b"/usr/bin/ssh", &[Change::Content]),
        file(b"/usr/bin/x", &[Change::Setuid, Change::Owner]),
    ];
    found.settings = vec![file(b"/etc/ssh/sshd_config", &[Change::Content])];
    found.missing = vec![file(b"/usr/bin/scp", &[])];
    (
        found.missing_documentation,
        found.silent_packages,
        found.unreadable,
    ) = (7, 1, 3);
    let expected = "\
40 files of 2 packages compared with what was installed

CHANGED: 2
  /usr/bin/ssh  (openssh-9.9-1.x86_64)
      not what the package installed
  /usr/bin/x  (openssh-9.9-1.x86_64)
      RUNS AS ITS OWNER OR GROUP, whoever starts it (setuid); root does not own it any more
See `tracewarden learn changed-programs`: each has a reason, or it is serious.

missing: 1
  /usr/bin/scp  (openssh-9.9-1.x86_64)

1 setting changed, which is what they are for: --all lists them
7 files of documentation missing, as in a container
1 package not compared: they do not say what their files were
3 files NOT COMPARED: run it as root
";
    assert_eq!(render_text(&found, false), expected);
    let all = render_text(&found, true);
    assert!(
        all.contains("settings changed: 1\n  /etc/ssh/sshd_config"),
        "{all}"
    );
    assert!(!all.contains("--all"), "{all}");
    let json: serde_json::Value = serde_json::from_str(&render_json(&found)).unwrap();
    assert_eq!(json["changed"][1]["changes"][0], "setuid");
}

#[test]
fn a_clean_machine_takes_three_lines() {
    assert_eq!(
        render_text(&clean(), false),
        "40 files of 2 packages compared with what was installed\n\nNone changed, settings aside.\n"
    );
}

#[test]
fn a_long_list_is_cut_unless_all_is_asked_and_names_are_escaped() {
    let mut found = clean();
    found.changed = vec![file(b"/usr/\x1b[2J\n", &[Change::Content]); 50];
    let text = render_text(&found, false);
    assert!(
        text.contains("CHANGED: 50\n") && text.contains("and 10 more"),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'));
    assert!(!render_text(&found, true).contains("more"));
}

#[test]
fn the_command_compares_another_disk_and_says_when_there_is_nothing_to_compare() {
    let disk = tempfile::tempdir().unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_tracewarden"))
            .arg("verify")
            .arg("--root")
            .arg(disk.path())
            .output()
            .unwrap()
    };
    let nothing = run();
    assert_eq!(nothing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&nothing.stderr).contains("no package database"));
    let info = disk.path().join("var/lib/dpkg/info");
    fs::create_dir_all(&info).unwrap();
    fs::create_dir_all(disk.path().join("usr/bin")).unwrap();
    fs::write(info.join("a.list"), "/usr/bin/a\n").unwrap();
    // The sum of nothing.
    fs::write(
        info.join("a.md5sums"),
        "d41d8cd98f00b204e9800998ecf8427e  usr/bin/a\n",
    )
    .unwrap();
    fs::write(disk.path().join("usr/bin/a"), "changed").unwrap();
    let found = run();
    assert!(found.status.success());
    let text = String::from_utf8_lossy(&found.stdout);
    assert!(text.contains("CHANGED: 1\n  /usr/bin/a  (a)"), "{text}");
    assert_eq!(
        String::from_utf8_lossy(&found.stderr),
        "",
        "nobody is looking"
    );
}

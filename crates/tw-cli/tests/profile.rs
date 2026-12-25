//! `tracewarden profile` (ADR 0043).

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::process::{Command, Output};

use tw_api::{ProfileStatus, SeverityStatus};
use tw_cli::profile::{render_now, render_one};
use tw_engine::profile::ProfileName;

fn tracewarden(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tracewarden"))
        .args(args)
        .output()
        .unwrap()
}

fn change(rule: &str, from: &str, to: &str, own: bool) -> SeverityStatus {
    SeverityStatus {
        rule: rule.to_owned(),
        title: "t".to_owned(),
        from: from.to_owned(),
        to: to.to_owned(),
        own,
    }
}

#[test]
fn what_is_not_as_serious_is_said_with_the_reason() {
    let status = ProfileStatus {
        name: "server".to_owned(),
        changes: vec![
            change("TW-IDN-001", "medium", "low", false),
            change("TW-NET-019", "low", "info", true),
            change("TW-NET-700", "low", "high", false),
        ],
        changes_more: 1,
        unknown: vec!["TW-NET-800".to_owned()],
    };
    let text = render_now(&status, true).unwrap();
    for line in [
        "server: A server",
        "  TW-IDN-001  medium   -> low       The whole Internet tries passwords on each SSH server, all day",
        "  TW-NET-019  low      -> info      you chose it",
        "  TW-NET-700  low      -> high",
        "  and 1 more",
        "[severity] names TW-NET-800, and no such rule is loaded.",
        "`tracewarden profile pc` and `tracewarden profile lab` say what they would change.",
    ] {
        assert!(text.lines().any(|found| found == line), "{line}\n{text}");
    }
    assert!(!text.contains("looks like a server"), "{text}");
}

#[test]
fn a_server_that_is_said_to_be_a_pc_is_told() {
    let pc = ProfileStatus {
        name: "pc".to_owned(),
        ..ProfileStatus::default()
    };
    let hint = "looks like a server";
    assert!(render_now(&pc, true).unwrap().contains(hint));
    assert!(!render_now(&pc, false).unwrap().contains(hint));
    // From a tw-core that does not say it.
    assert!(render_now(&ProfileStatus::default(), false).is_err());
}

#[test]
fn each_profile_says_that_it_turns_nothing_off() {
    for name in ProfileName::ALL {
        let text = render_one(name).unwrap();
        assert!(text.contains("No rule is turned off."), "{text}");
        assert!(
            text.contains(&format!("tracewarden profile {name} --set")),
            "{text}"
        );
    }
}

#[test]
fn a_profile_is_chosen_in_the_configuration_and_nothing_else_moves() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("config.toml");
    let config = path.to_str().unwrap();
    let set = |name: &str| tracewarden(&["profile", name, "--set", "--config", config]);

    let first = set("server");
    assert!(first.status.success(), "{first:?}");
    assert_eq!(fs::read_to_string(&path).unwrap(), "profile = \"server\"\n");
    assert!(String::from_utf8_lossy(&first.stdout).contains("tw-core has started again"));
    // `tw-core` is not root.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o644);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    }

    fs::write(
        &path,
        "profile = \"server\"\n\n# mine\n[bans]\nmode = \"off\"\n",
    )
    .unwrap();
    assert!(set("lab").status.success());
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "profile = \"lab\"\n\n# mine\n[bans]\nmode = \"off\"\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o640);
    }
    // Nothing is left beside it.
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);

    fs::write(&path, "[bans\n").unwrap();
    let broken = set("pc");
    assert_eq!(broken.status.code(), Some(1));
    assert_eq!(fs::read_to_string(&path).unwrap(), "[bans\n");
}

#[test]
fn what_makes_no_sense_is_refused() {
    for args in [
        &["profile", "phone"][..],
        &["profile", "--set"],
        &["profile", "pc", "--json"],
    ] {
        assert_eq!(tracewarden(args).status.code(), Some(2), "{args:?}");
    }
}

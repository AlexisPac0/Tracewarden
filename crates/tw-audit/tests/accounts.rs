//! The checks of accounts (TW-IDN-003, TW-IDN-005) and of files (TW-FIL-003).

#![cfg(unix)] // A made up Linux. The one of Windows is in `src/windows/checks/tests.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

mod common;

use common::Files;
use tw_audit::Outcome;

const ACCOUNTS: &str = "TW-IDN-005";
const FILES: &str = "TW-FIL-003";

const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/:/bin/sh
alice:x:1000:1000:Alice:/home/alice:/bin/bash
";

/// Not a real hash, only the shape of one.
const SHADOW: &str = "\
root:!*:19000:0:99999:7:::
daemon:*:19000:0:99999:7:::
alice:$y$j9T$salt$hash:19000:0:99999:7:::
";

/// A machine with nothing wrong.
fn machine() -> Files {
    let files = Files::new();
    files
        .write("/etc/passwd", PASSWD)
        .mode("/etc/passwd", 0o644)
        .write("/etc/shadow", SHADOW)
        .mode("/etc/shadow", 0o640)
        .write("/etc/sudoers.d/wheel", "")
        .mode("/etc/sudoers.d/wheel", 0o440)
        .write("/etc/ssh/ssh_host_ed25519_key", "")
        .mode("/etc/ssh/ssh_host_ed25519_key", 0o600)
        .write("/etc/ssh/ssh_host_ed25519_key.pub", "")
        .mode("/etc/ssh/ssh_host_ed25519_key.pub", 0o644)
        .write("/tmp/x", "")
        .mode("/tmp", 0o1777)
        .write("/usr/bin/true", "")
        .write("/home/alice/.ssh/id_ed25519", "")
        .mode("/home/alice/.ssh/id_ed25519", 0o600)
        .write("/home/alice/.ssh/id_ed25519.pub", "")
        .mode("/home/alice/.ssh/id_ed25519.pub", 0o644)
        .write("/home/alice/.ssh/authorized_keys", "")
        .mode("/home/alice/.ssh/authorized_keys", 0o644);
    for folder in [
        "/",
        "/etc",
        "/etc/ssh",
        "/etc/sudoers.d",
        "/usr",
        "/usr/bin",
    ] {
        files.mode(folder, 0o755);
    }
    files.mode("/home/alice/.ssh", 0o700);
    files
}

fn failing(files: &Files) -> Vec<&'static str> {
    let findings = files.audit().findings;
    let ours = ["TW-IDN-003", ACCOUNTS, FILES];
    let ours = findings.into_iter().filter(|f| ours.contains(&f.feature));
    ours.filter(tw_audit::Finding::failed)
        .map(|finding| finding.check)
        .collect()
}

#[test]
fn a_clean_machine_passes_every_check() {
    let files = machine();
    assert_eq!(failing(&files), [""; 0]);
    let findings = files.audit().findings;
    let passed = findings.iter().filter(|f| f.outcome == Outcome::Passed);
    assert_eq!(passed.count(), 9);
}

#[test]
fn a_second_root_is_critical_and_caps_the_score() {
    let files = machine();
    files.write(
        "/etc/passwd",
        &format!("{PASSWD}toor:x:0:0::/root:/bin/sh\nsync:x:00:0::/:/bin/sync\n"),
    );
    assert_eq!(files.found("TW-IDN-003", "uid_zero"), "toor, sync");
    assert_eq!(files.audit().score.unwrap().value, 30);
}

#[test]
fn an_account_without_a_password_is_found_in_either_file() {
    let files = machine();
    files.write("/etc/shadow", &format!("{SHADOW}bob::19000:0:99999:7:::\n"));
    assert_eq!(files.found(ACCOUNTS, "empty_passwords"), "bob");
    files.write("/etc/shadow", SHADOW);
    files.write(
        "/etc/passwd",
        &format!("{PASSWD}carol::1002:1002::/home/carol:/bin/sh\n"),
    );
    assert_eq!(files.found(ACCOUNTS, "empty_passwords"), "carol");
}

#[test]
fn only_old_hashes_are_weak() {
    let files = machine();
    let line = |name: &str, field: &str| format!("{name}:{field}:19000:0:99999:7:::\n");
    let shadow = [
        line("md5", "$1$salt$hash"),
        line("des", "abJnggxhB/yWI"),
        line("locked-md5", "!$1$salt$hash"),
        line("sha512", "$6$salt$hash"),
        line("bcrypt", "$2b$05$hash"),
        line("locked", "!!"),
        line("never", "*"),
        line("systemd", "!*"),
    ];
    files.write("/etc/shadow", &shadow.concat());
    assert_eq!(files.found(ACCOUNTS, "weak_hashes"), "md5, des, locked-md5");
}

#[test]
fn a_service_with_a_shell_is_found_but_not_a_person_nor_nobody() {
    let files = machine();
    let service =
        |name: &str, uid: u32, shell: &str| format!("{name}:x:{uid}:{uid}::/srv:{shell}\n");
    let services = [
        service("postgres", 26, "/bin/bash"),
        service("old", 999, ""),
        service("git", 998, "/usr/bin/git-shell"),
        service("off", 997, "/bin/false"),
    ];
    files.write("/etc/passwd", &format!("{PASSWD}{}", services.concat()));
    assert_eq!(files.found(ACCOUNTS, "service_shells"), "postgres, old");
}

#[test]
fn many_names_are_cut_short() {
    let files = machine();
    let more: String = (1..=8)
        .map(|n| format!("r{n}:x:0:0::/:/bin/sh\n"))
        .collect();
    files.write("/etc/passwd", &format!("{PASSWD}{more}"));
    let found = files.found("TW-IDN-003", "uid_zero");
    assert_eq!(found, "r1, r2, r3, r4, r5 and 3 more");
}

#[test]
fn files_that_make_root_must_be_changed_by_root_only() {
    let files = machine();
    for (path, bad, good) in [
        ("/etc/passwd", 0o646, 0o644),
        ("/etc/passwd", 0o664, 0o644),
        ("/etc/sudoers.d/wheel", 0o442, 0o440),
        ("/etc/sudoers.d", 0o777, 0o755),
    ] {
        files.mode(path, bad);
        assert_eq!(
            files.found(FILES, "trusted_files"),
            format!("{path} can be changed by others")
        );
        files.mode(path, good);
    }
    // The mode of a link means nothing, and it is not followed.
    std::os::unix::fs::symlink("/dev/null", files.path("/etc/sudoers.d/link")).unwrap();
    assert_eq!(failing(&files), [""; 0]);
}

#[test]
fn folders_of_programs_and_shared_folders() {
    let files = machine();
    files.mode("/usr/bin", 0o757).mode("/tmp", 0o777);
    assert_eq!(
        files.found(FILES, "program_folders"),
        "/usr/bin can be changed by anyone"
    );
    assert_eq!(
        files.found(FILES, "temporary_folders"),
        "/tmp lets anyone remove any file"
    );
    // Closed to others, it needs nothing more.
    files.mode("/usr/bin", 0o775).mode("/tmp", 0o700);
    assert_eq!(failing(&files), [""; 0]);
}

#[test]
fn secrets_of_the_machine_are_not_for_everyone() {
    let files = machine();
    files
        .mode("/etc/shadow", 0o644)
        .mode("/etc/ssh/ssh_host_ed25519_key", 0o604);
    assert_eq!(
        files.found(FILES, "secret_files"),
        "/etc/shadow can be read by anyone, /etc/ssh/ssh_host_ed25519_key can be read by anyone"
    );
}

#[test]
fn keys_of_users_are_theirs_alone() {
    let files = machine();
    let found = || files.found(FILES, "user_keys");
    files.mode("/home/alice/.ssh/id_ed25519", 0o640);
    assert_eq!(
        found(),
        "/home/alice/.ssh/id_ed25519 is a private key open to others"
    );
    files.mode("/home/alice/.ssh/id_ed25519", 0o600);
    files.mode("/home/alice/.ssh/authorized_keys", 0o664);
    assert_eq!(
        found(),
        "/home/alice/.ssh/authorized_keys can be changed by others"
    );
    files.mode("/home/alice/.ssh/authorized_keys", 0o600);
    files.mode("/home/alice/.ssh", 0o720);
    assert_eq!(found(), "/home/alice/.ssh can be changed by others");
}

#[test]
fn without_the_list_of_accounts_nothing_is_guessed() {
    let files = Files::new();
    for (feature, check) in [
        ("TW-IDN-003", "uid_zero"),
        (ACCOUNTS, "empty_passwords"),
        (FILES, "user_keys"),
    ] {
        let outcome = files.outcome(feature, check);
        assert!(matches!(outcome, Outcome::Unknown { .. }), "{outcome:?}");
    }
    // The accounts are there, the passwords cannot be read.
    files
        .write("/etc/passwd", PASSWD)
        .write("/etc/shadow/x", "");
    assert_eq!(files.outcome("TW-IDN-003", "uid_zero"), Outcome::Passed);
    assert!(matches!(
        files.outcome(ACCOUNTS, "empty_passwords"),
        Outcome::Unknown { .. }
    ));
}

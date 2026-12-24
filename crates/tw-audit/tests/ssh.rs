//! The checks of the SSH server (TW-SVC-003).

#![cfg(unix)] // A made up Linux. The one of Windows is in `src/windows/checks/tests.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

mod common;

use common::Files;
use tw_audit::Outcome;

const SSH: &str = "TW-SVC-003";
const MAIN: &str = "/etc/ssh/sshd_config";

/// A machine whose SSH server starts, with this configuration.
fn server(config: &str) -> Files {
    let files = Files::new();
    files
        .write(
            "/etc/systemd/system/multi-user.target.wants/sshd.service",
            "",
        )
        .write(MAIN, config);
    files
}

/// The names of the checks that fail with this configuration.
fn failing(files: &Files) -> Vec<&'static str> {
    let findings = files.audit().findings;
    let ssh = findings.into_iter().filter(|f| f.feature == SSH);
    ssh.filter(tw_audit::Finding::failed)
        .map(|f| f.check)
        .collect()
}

const KEYS_ONLY: &str = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\n";

#[test]
fn keys_only_passes_everything() {
    assert_eq!(failing(&server(KEYS_ONLY)), [""; 0]);
    // `yes` for root allows nothing more than the default when only keys are accepted.
    assert_eq!(
        failing(&server(&format!("PermitRootLogin yes\n{KEYS_ONLY}"))),
        [""; 0]
    );
}

#[test]
fn the_defaults_accept_passwords() {
    let files = server("");
    assert_eq!(failing(&files), ["passwords"]);
    assert!(files.found(SSH, "passwords").contains("the default"));
}

#[test]
fn each_dangerous_setting_is_found() {
    let files = server(
        "PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\n\
         X11Forwarding yes\nCiphers aes256-ctr,3des-cbc,arcfour\nMACs +hmac-md5\n",
    );
    assert_eq!(
        failing(&files),
        [
            "empty_passwords",
            "root_password",
            "passwords",
            "algorithms",
            "x11_forwarding"
        ],
        "the most serious first"
    );
    assert_eq!(
        files.found(SSH, "root_password"),
        "PermitRootLogin yes, and PasswordAuthentication yes"
    );
    assert_eq!(
        files.found(SSH, "algorithms"),
        "3des-cbc, arcfour, hmac-md5"
    );
    // Taking away from the defaults is good.
    let files = server(&format!("Ciphers -3des-cbc,arcfour\n{KEYS_ONLY}"));
    assert_eq!(failing(&files), [""; 0]);
}

#[test]
fn pam_can_still_ask_for_a_password() {
    let files = server("PasswordAuthentication no\nUsePAM yes\n");
    assert!(files.found(SSH, "passwords").starts_with("KbdInteractive"));
    assert_eq!(
        failing(&server("PasswordAuthentication no\nUsePAM no\n")),
        [""; 0]
    );
    let old = "PasswordAuthentication no\nUsePAM yes\nChallengeResponseAuthentication no\n";
    assert_eq!(failing(&server(old)), [""; 0]);
    // Two names, one setting: the first wins.
    let both = format!("{old}KbdInteractiveAuthentication yes\n");
    assert_eq!(failing(&server(&both)), [""; 0]);
}

#[test]
fn a_password_that_comes_with_a_key_is_not_enough_to_get_in() {
    let with = |methods| server(&format!("AuthenticationMethods {methods}\n"));
    assert_eq!(failing(&with("publickey,password publickey")), [""; 0]);
    assert_eq!(failing(&with("publickey password")), ["passwords"]);
    assert_eq!(failing(&with("any")), ["passwords"]);
}

#[test]
fn the_first_value_wins_across_files() {
    // Written below the `Include`, in good faith, and without effect.
    let files = server("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n");
    files
        .write(
            "/etc/ssh/sshd_config.d/50-cloud-init.conf",
            "PasswordAuthentication yes\n",
        )
        .write("/etc/ssh/sshd_config.d/60-mine.conf", KEYS_ONLY);
    assert_eq!(failing(&files), ["passwords"]);
    files.write("/etc/ssh/sshd_config.d/10-mine.conf", KEYS_ONLY);
    assert_eq!(failing(&files), [""; 0]);
    // Not a name the pattern fits.
    files.write(
        "/etc/ssh/sshd_config.d/05-old.conf.bak",
        "PermitEmptyPasswords yes\n",
    );
    files.write(
        "/etc/ssh/sshd_config.d/.hidden.conf",
        "PermitEmptyPasswords yes\n",
    );
    assert_eq!(failing(&files), [""; 0]);
}

#[test]
fn what_follows_a_match_is_not_for_everyone() {
    // Added at the end of the file, after a block: the default still applies.
    let files = server("Match User backup\n  X11Forwarding yes\nPasswordAuthentication no\n");
    assert_eq!(failing(&files), ["passwords"]);
    // `Match all` ends the block.
    let ended = "UsePAM no\nMatch User backup\nX11Forwarding yes\nMatch all\n\
                 PasswordAuthentication no\n";
    assert_eq!(failing(&server(ended)), [""; 0]);
    // What follows it replaces what came before.
    let replaced = format!("X11Forwarding yes\n{KEYS_ONLY}Match all\nX11Forwarding no\n");
    assert_eq!(failing(&server(&replaced)), [""; 0]);
    // An included file does not leave its block open, and is not read inside one.
    let files = server(&format!(
        "Include a.conf\n{KEYS_ONLY}Match User x\nInclude b.conf\n"
    ));
    files
        .write("/etc/ssh/a.conf", "Match User backup\nX11Forwarding yes\n")
        .write("/etc/ssh/b.conf", "X11Forwarding yes\n");
    assert_eq!(failing(&files), [""; 0]);
}

#[test]
fn without_a_server_that_starts_nothing_applies() {
    let files = Files::new();
    files.write(MAIN, "PermitEmptyPasswords yes\n");
    assert!(matches!(
        files.outcome(SSH, "empty_passwords"),
        Outcome::NotApplicable { .. }
    ));
    // Started on demand, as on Ubuntu.
    files.write("/etc/systemd/system/sockets.target.wants/ssh.socket", "");
    files.found(SSH, "empty_passwords");
}

#[test]
fn a_configuration_that_cannot_be_read_whole_is_unknown() {
    let unknown = |files: &Files, expected: &str| {
        for check in ["empty_passwords", "algorithms"] {
            let Outcome::Unknown { reason } = files.outcome(SSH, check) else {
                panic!("a guess about {check}");
            };
            assert!(reason.contains(expected), "{reason}");
        }
    };
    unknown(&server("Include sshd_config\n"), "include each other");
    unknown(&server("Include *.d/*.conf\n"), "cannot follow Include");
    let files = Files::new();
    files.write("/run/sshd.pid", "812\n");
    unknown(&files, "there is no /etc/ssh/sshd_config");
}

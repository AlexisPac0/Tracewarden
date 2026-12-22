//! Which programs are believed when they report an authentication attempt (ADR 0014).
//!
//! `_EXE` alone is not enough:
//!
//! - **Transport.** Anyone can run `sudo` or `su` with its output sent to journald
//!   (`systemd-cat sudo -p "pam_unix(sudo:auth): …"`): the record then holds text they chose,
//!   under the real program's `_EXE`. These programs report attempts through syslog(3) only.
//! - **User.** Anyone can run their own `sshd` on a high port and log in to it at will. The one
//!   that guards the machine runs as root. So does `login`. `sudo` and `su` are setuid and log
//!   under the uid of the user who runs them.

use tw_schema::AUTH_PROGRAMS;

use super::record::Record;

/// A program believed about authentication, and how it reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Program {
    /// OpenSSH's server, which reports each attempt itself.
    Sshd,
    /// A program whose attempts `pam_unix` reports, under one of these PAM services.
    Pam(&'static [&'static str]),
}

/// Who may run a program for its reports to be believed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RunBy {
    Root,
    Anyone,
}

const SU: &[&str] = &["su", "su-l"];
const SUDO: &[&str] = &["sudo", "sudo-i"];
const LOGIN: &[&str] = &["login"];

/// How the program at `path`, one of [`AUTH_PROGRAMS`], reports attempts, and who may run it.
fn reports(path: &str) -> (Program, RunBy) {
    match path.rsplit('/').next() {
        Some("sudo") => (Program::Pam(SUDO), RunBy::Anyone),
        Some("su") => (Program::Pam(SU), RunBy::Anyone),
        Some("login") => (Program::Pam(LOGIN), RunBy::Root),
        // `sshd`, and the parts split from it.
        _ => (Program::Sshd, RunBy::Root),
    }
}

/// The program that wrote `record`, if it is believed.
pub(super) fn program(record: &Record) -> Option<Program> {
    let exe = record.exe.as_str();
    if record.transport != b"syslog" || !AUTH_PROGRAMS.contains(&exe) {
        return None;
    }
    let (program, run_by) = reports(exe);
    (run_by == RunBy::Anyone || record.uid == 0).then_some(program)
}

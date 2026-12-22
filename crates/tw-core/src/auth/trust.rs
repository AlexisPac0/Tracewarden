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

/// Every program believed. Distributions put `sshd-session` and `sshd-auth`, which OpenSSH 9.8
/// and 10 split from `sshd`, in different folders. A path missing here means attempts not seen,
/// a path anyone can write would mean attempts made up.
const PROGRAMS: &[(&str, Program, RunBy)] = &[
    ("/usr/sbin/sshd", Program::Sshd, RunBy::Root),
    // Where /usr/sbin is merged into /usr/bin: Arch Linux, Fedora 42 and later.
    ("/usr/bin/sshd", Program::Sshd, RunBy::Root),
    // Fedora, RHEL.
    (
        "/usr/libexec/openssh/sshd-session",
        Program::Sshd,
        RunBy::Root,
    ),
    ("/usr/libexec/openssh/sshd-auth", Program::Sshd, RunBy::Root),
    // Debian, Ubuntu.
    ("/usr/lib/openssh/sshd-session", Program::Sshd, RunBy::Root),
    ("/usr/lib/openssh/sshd-auth", Program::Sshd, RunBy::Root),
    // Arch Linux.
    ("/usr/lib/ssh/sshd-session", Program::Sshd, RunBy::Root),
    ("/usr/lib/ssh/sshd-auth", Program::Sshd, RunBy::Root),
    // OpenSSH's own default.
    ("/usr/libexec/sshd-session", Program::Sshd, RunBy::Root),
    ("/usr/libexec/sshd-auth", Program::Sshd, RunBy::Root),
    ("/usr/bin/sudo", Program::Pam(SUDO), RunBy::Anyone),
    ("/usr/bin/su", Program::Pam(SU), RunBy::Anyone),
    ("/usr/bin/login", Program::Pam(&["login"]), RunBy::Root),
];

/// The paths of every program believed: what the sensor asks journald for.
pub fn trusted_programs() -> impl Iterator<Item = &'static str> {
    PROGRAMS.iter().map(|(path, _, _)| *path)
}

/// The program that wrote `record`, if it is believed.
pub(super) fn program(record: &Record) -> Option<Program> {
    if record.transport != b"syslog" {
        return None;
    }
    PROGRAMS
        .iter()
        .find(|(path, _, run_by)| {
            *path == record.exe.as_str() && (*run_by == RunBy::Anyone || record.uid == 0)
        })
        .map(|(_, program, _)| *program)
}

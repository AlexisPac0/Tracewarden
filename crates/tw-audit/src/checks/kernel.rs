//! TW-KRN-001: the kernel's own protections, as `/proc/sys` shows them now.

use tw_schema::alert::Severity;

use crate::{Finding, Machine, Outcome};

/// A setting of `/proc/sys`.
struct Setting {
    /// Its name, as `sysctl` writes it.
    name: &'static str,
    /// The values that are fine, the one to advise first.
    good: &'static [&'static str],
    severity: Severity,
    goal: &'static str,
    why: &'static str,
}

const SETTINGS: &[Setting] = &[
    Setting {
        name: "kernel.randomize_va_space",
        good: &["2"],
        severity: Severity::High,
        goal: "Programs are loaded at random addresses",
        why: "At fixed addresses, one memory bug is enough to take over a program",
    },
    Setting {
        name: "kernel.unprivileged_bpf_disabled",
        // 1 cannot be undone until the next boot; 2 can be, by root.
        good: &["2", "1"],
        severity: Severity::Medium,
        goal: "Only root can load eBPF programs",
        why: "Several ways to become root went through eBPF programs loaded by a simple user",
    },
    Setting {
        name: "kernel.yama.ptrace_scope",
        good: &["1", "2", "3"],
        severity: Severity::Medium,
        goal: "A program cannot read the memory of the user's other programs",
        why: "Any program you run can take passwords and keys out of your browser or SSH agent",
    },
    Setting {
        name: "fs.protected_symlinks",
        good: &["1"],
        severity: Severity::Medium,
        goal: "A link planted in /tmp cannot trick a program of another user",
        why: "A program of root that writes to /tmp can be made to overwrite any file",
    },
    Setting {
        name: "fs.protected_hardlinks",
        good: &["1"],
        severity: Severity::Medium,
        goal: "Users cannot make hard links to files that are not theirs",
        why: "A user can keep an old, vulnerable copy of a program that runs as root",
    },
    Setting {
        name: "fs.protected_regular",
        good: &["2", "1"],
        severity: Severity::Low,
        goal: "A file planted in /tmp cannot be used by a program of another user",
        why: "An attacker who guesses the name of a temporary file can choose what it holds",
    },
    Setting {
        name: "fs.protected_fifos",
        good: &["2", "1"],
        severity: Severity::Low,
        goal: "A pipe planted in /tmp cannot be used by a program of another user",
        why: "An attacker who guesses the name of a temporary file can read what is written to it",
    },
    Setting {
        name: "kernel.kptr_restrict",
        good: &["1", "2"],
        severity: Severity::Low,
        goal: "Users cannot read the addresses of the kernel",
        why: "An attack on the kernel starts by finding where it is in memory",
    },
    Setting {
        name: "kernel.dmesg_restrict",
        good: &["1"],
        severity: Severity::Low,
        goal: "Users cannot read the messages of the kernel",
        why: "They tell an attacker about the hardware, the addresses and the failed attempts",
    },
    Setting {
        name: "net.ipv4.tcp_syncookies",
        good: &["1", "2"],
        severity: Severity::Low,
        goal: "A flood of half-open connections does not block new ones",
        why: "One machine can make your services unreachable",
    },
];

pub(super) fn check(machine: &Machine) -> Vec<Finding> {
    let one = |setting: &Setting| Finding {
        feature: "TW-KRN-001",
        check: setting.name,
        goal: setting.goal,
        severity: setting.severity,
        outcome: outcome(machine, setting),
        why: setting.why,
        fix: format!(
            "write `{} = {}` in /etc/sysctl.d/90-hardening.conf, then run `sudo sysctl --system`",
            setting.name, setting.good[0]
        ),
    };
    SETTINGS.iter().map(one).collect()
}

fn outcome(machine: &Machine, setting: &Setting) -> Outcome {
    let path = format!("/proc/sys/{}", setting.name.replace('.', "/"));
    let text = match machine.read(&path) {
        Ok(Some(text)) => text,
        Ok(None) => {
            return Outcome::NotApplicable {
                reason: "this kernel does not have the setting".to_owned(),
            };
        }
        Err(error) => return error.into(),
    };
    let value = text.trim();
    if setting.good.contains(&value) {
        Outcome::Passed
    } else {
        Outcome::Failed {
            found: format!("{} is {value}", setting.name),
        }
    }
}

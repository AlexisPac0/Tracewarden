//! The audit as a whole, and the checks of the kernel (TW-KRN-001).

#![cfg(unix)] // A made up Linux. The one of Windows is in `src/windows/checks/tests.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

mod common;

use std::collections::BTreeSet;

use common::Files;
use tw_audit::{Machine, Outcome};
use tw_schema::alert::Severity;

const KERNEL: &str = "TW-KRN-001";

#[test]
fn a_kernel_setting_passes_with_any_of_its_good_values_only() {
    let files = Files::new();
    for (value, good) in [
        ("0\n", false),
        ("1\n", true),
        ("2", true),
        ("3\n", true),
        ("", false),
    ] {
        files.write("/proc/sys/kernel/yama/ptrace_scope", value);
        let outcome = files.outcome(KERNEL, "kernel.yama.ptrace_scope");
        assert_eq!(outcome == Outcome::Passed, good, "{value:?}: {outcome:?}");
    }
    files.write("/proc/sys/kernel/randomize_va_space", "1\n");
    let finding = files.finding(KERNEL, "kernel.randomize_va_space");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(
        finding.outcome,
        Outcome::Failed {
            found: "kernel.randomize_va_space is 1".to_owned()
        }
    );
    assert!(finding.fix.contains("`kernel.randomize_va_space = 2`"));
    // The value to advise is the first one.
    let finding = files.finding(KERNEL, "kernel.unprivileged_bpf_disabled");
    assert!(finding.fix.contains("_disabled = 2`"), "{}", finding.fix);
}

#[test]
fn a_setting_this_kernel_does_not_have_does_not_count() {
    let files = Files::new();
    assert!(matches!(
        files.outcome(KERNEL, "kernel.kptr_restrict"),
        Outcome::NotApplicable { .. }
    ));
}

#[test]
fn what_cannot_be_read_is_unknown_not_missing() {
    let files = Files::new();
    // A folder in place of the file: reading fails, for root too.
    files.write("/proc/sys/kernel/kptr_restrict/x", "");
    let Outcome::Unknown { reason } = files.outcome(KERNEL, "kernel.kptr_restrict") else {
        panic!("a guess");
    };
    assert!(
        reason.contains("cannot read /proc/sys/kernel/kptr_restrict"),
        "{reason}"
    );
    // A link to itself: it is there, and cannot be opened.
    std::fs::create_dir(files.path("/proc/sys/kernel/yama")).unwrap();
    std::os::unix::fs::symlink(
        "ptrace_scope",
        files.path("/proc/sys/kernel/yama/ptrace_scope"),
    )
    .unwrap();
    assert!(matches!(
        files.outcome(KERNEL, "kernel.yama.ptrace_scope"),
        Outcome::Unknown { .. }
    ));
    files.write("/proc/sys/kernel/dmesg_restrict", "1");
    let report = files.audit();
    let score = report.score.unwrap();
    assert_eq!((score.value, score.partial), (100, true));
    // Told before what passed and what does not apply.
    let first = report.findings.iter().take(2);
    assert!(
        first
            .into_iter()
            .all(|f| matches!(f.outcome, Outcome::Unknown { .. }))
    );
}

#[test]
fn a_file_far_too_large_is_not_read_whole() {
    let files = Files::new();
    files.write("/proc/sys/kernel/kptr_restrict", &"1".repeat(5 << 20));
    assert!(matches!(
        files.outcome(KERNEL, "kernel.kptr_restrict"),
        Outcome::Unknown { .. }
    ));
}

#[test]
fn what_is_to_fix_comes_first_and_the_most_serious_first() {
    let files = Files::new();
    files
        .write("/proc/sys/kernel/dmesg_restrict", "0")
        .write("/proc/sys/kernel/randomize_va_space", "0")
        .write("/proc/sys/kernel/yama/ptrace_scope", "0")
        .write("/proc/sys/fs/protected_symlinks", "1");
    let report = files.audit();
    let kernel = report.findings.iter().filter(|f| f.feature == KERNEL);
    let checks: Vec<&str> = kernel.map(|f| f.check).collect();
    assert_eq!(
        checks[..4],
        [
            "kernel.randomize_va_space",
            "kernel.yama.ptrace_scope",
            "kernel.dmesg_restrict",
            "fs.protected_symlinks"
        ]
    );
    let severities = report.findings.iter().take_while(|f| f.failed());
    let severities: Vec<Severity> = severities.map(|f| f.severity).collect();
    assert_eq!(
        severities,
        [Severity::High, Severity::Medium, Severity::Low]
    );
}

#[test]
fn what_is_missing_never_passes() {
    let report = Files::new().audit();
    let passed = report
        .findings
        .iter()
        .filter(|f| f.outcome == Outcome::Passed);
    // The folder of the machine itself.
    assert_eq!(
        passed.map(|f| f.check).collect::<Vec<_>>(),
        ["program_folders"]
    );
}

#[test]
fn every_check_has_a_name_of_its_own_and_says_why_and_how() {
    let report = tw_audit::audit(&Machine::this());
    let mut names = BTreeSet::new();
    for finding in &report.findings {
        let name = (finding.feature, finding.check);
        assert!(names.insert(name), "twice: {name:?}");
        assert!(finding.feature.starts_with("TW-"));
        for text in [finding.goal, finding.why, &finding.fix] {
            assert!(text.len() > 10 && !text.ends_with('.'), "{name:?}: {text}");
        }
    }
}

#[test]
fn the_report_reads_as_flat_json() {
    let files = Files::new();
    files.write("/proc/sys/kernel/randomize_va_space", "0");
    let json = serde_json::to_value(files.audit()).unwrap();
    assert_eq!(json["score"]["value"], 60);
    assert_eq!(json["score"]["partial"], true);
    let first = &json["findings"][0];
    assert_eq!(first["feature"], KERNEL);
    assert_eq!(first["severity"], "high");
    assert_eq!(first["result"], "failed");
    assert_eq!(first["found"], "kernel.randomize_va_space is 0");
}

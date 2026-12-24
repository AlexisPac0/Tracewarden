//! The checks of the protections around everything else (TW-AUD-002 to 004, TW-BOOT-001).

#![cfg(unix)] // A made up Linux. The one of Windows is in `src/windows/checks/tests.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

mod common;

use common::Files;
use tw_audit::Outcome;

fn passes(files: &Files, feature: &str, check: &str) -> bool {
    files.outcome(feature, check) == Outcome::Passed
}

fn does_not_apply(files: &Files, feature: &str, check: &str) -> bool {
    matches!(files.outcome(feature, check), Outcome::NotApplicable { .. })
}

#[test]
fn services_are_confined_by_selinux_or_apparmor() {
    let (feature, check) = ("TW-AUD-002", "confinement");
    let files = Files::new();
    assert!(matches!(
        files.outcome(feature, check),
        Outcome::Unknown { .. }
    ));
    files.write("/sys/module/kernel/parameters/x", "");
    assert_eq!(files.found(feature, check), "neither runs");
    files.write("/sys/module/apparmor/parameters/enabled", "Y\n");
    assert!(passes(&files, feature, check));
    files.write("/sys/module/apparmor/parameters/enabled", "N\n");
    files.write("/etc/selinux/config", "SELINUX=disabled\n");
    assert_eq!(files.found(feature, check), "SELinux is disabled");
    files.write("/sys/fs/selinux/enforce", "0");
    assert!(files.found(feature, check).contains("permissive"));
    files.write("/sys/fs/selinux/enforce", "1");
    assert!(passes(&files, feature, check));
}

#[test]
fn an_update_of_the_kernel_waits_for_a_restart() {
    let (feature, check) = ("TW-AUD-003", "running_kernel");
    let runs = |running: &str, installed: &[&str]| {
        let files = Files::new();
        files.write("/proc/sys/kernel/osrelease", &format!("{running}\n"));
        for name in installed {
            files.write(&format!("/usr/lib/modules/{name}/modules.dep"), "");
        }
        files
    };
    let files = runs(
        "6.9.12-200.fc40.x86_64",
        &["6.9.12-200.fc40.x86_64", "6.11.4-301.fc41.x86_64"],
    );
    assert_eq!(
        files.found(feature, check),
        "6.9.12-200.fc40.x86_64 runs, 6.11.4-301.fc41.x86_64 is installed"
    );
    // The older one is kept in case the new one does not start.
    let older = ["6.8.0-9-generic", "6.8.0-45-generic"];
    assert!(passes(&runs("6.8.0-45-generic", &older), feature, check));
    // Another kind of kernel is not an update.
    let arch = ["6.6.63-1-lts", "6.12.1-arch1-1"];
    assert!(passes(&runs("6.6.63-1-lts", &arch), feature, check));
    // Left behind by a kernel that was removed.
    let files = runs("6.8.0-45-generic", &["6.8.0-45-generic"]);
    files.write("/usr/lib/modules/6.9.0-1-generic/extra/old.ko", "");
    assert!(passes(&files, feature, check));
    assert!(does_not_apply(&runs("6.8.0", &[]), feature, check));
}

const ENCRYPTION: (&str, &str) = ("TW-AUD-004", "disk_encryption");

/// A machine whose `/` is `source`, a file system of `kind`.
fn mounted(kind: &str, source: &str) -> Files {
    let files = Files::new();
    files.write(
        "/proc/self/mountinfo",
        &format!(
            "21 1 0:20 / /proc rw,nosuid shared:5 - proc proc rw\n\
             35 1 0:31 /root / rw,relatime shared:1 - {kind} {source} rw,seclabel\n\
             40 35 0:31 /home /home rw,relatime shared:2 - {kind} {source} rw,seclabel\n"
        ),
    );
    files
}

/// Adds a device of the kernel, with its name under /dev/mapper and what it is made of.
fn device(files: &Files, name: &str, mapped: Option<(&str, &str)>, below: &[&str]) {
    let folder = format!("/sys/class/block/{name}");
    files.write(&format!("{folder}/size"), "1");
    if let Some((mapped, uuid)) = mapped {
        files.write(&format!("{folder}/dm/name"), &format!("{mapped}\n"));
        files.write(&format!("{folder}/dm/uuid"), &format!("{uuid}\n"));
    }
    for name in below {
        files.write(&format!("{folder}/slaves/{name}/size"), "1");
    }
}

#[test]
fn an_encrypted_disk_is_found_through_its_layers() {
    let (feature, check) = ENCRYPTION;
    // Fedora: btrfs in LUKS.
    let files = mounted("btrfs", "/dev/mapper/luks-1234");
    device(&files, "nvme0n1p3", None, &[]);
    device(
        &files,
        "dm-0",
        Some(("luks-1234", "CRYPT-LUKS2-1234-luks-1234")),
        &["nvme0n1p3"],
    );
    assert!(passes(&files, feature, check));

    // Debian: a volume in LUKS.
    let files = mounted("ext4", "/dev/mapper/vg-root");
    device(&files, "sda5", None, &[]);
    device(
        &files,
        "dm-0",
        Some(("sda5_crypt", "CRYPT-LUKS2-1-sda5_crypt")),
        &["sda5"],
    );
    device(&files, "dm-1", Some(("vg-root", "LVM-abc")), &["dm-0"]);
    assert!(passes(&files, feature, check));

    // A volume over two disks, only one of them encrypted.
    device(&files, "sdb1", None, &[]);
    device(&files, "dm-1", None, &["sdb1"]);
    assert_eq!(
        files.found(feature, check),
        "the system is on dm-1, which is not encrypted"
    );
}

#[test]
fn a_disk_that_is_not_encrypted_is_named() {
    let (feature, check) = ENCRYPTION;
    let files = mounted("ext4", "/dev/sda2");
    device(&files, "sda2", None, &[]);
    assert_eq!(
        files.found(feature, check),
        "the system is on sda2, which is not encrypted"
    );
}

#[test]
fn a_system_without_a_disk_of_its_own_or_with_an_unknown_one() {
    let (feature, check) = ENCRYPTION;
    assert!(does_not_apply(
        &mounted("overlay", "overlay"),
        feature,
        check
    ));
    for (kind, source) in [
        ("zfs", "rpool/ROOT"),
        ("ext4", "/dev/root"),
        ("btrfs", "/dev/mapper/x"),
    ] {
        let outcome = mounted(kind, source).outcome(feature, check);
        assert!(
            matches!(outcome, Outcome::Unknown { .. }),
            "{kind}: {outcome:?}"
        );
    }
    // What is mounted last on `/` is what is used.
    let files = mounted("ext4", "/dev/sda2");
    let text = std::fs::read_to_string(files.path("/proc/self/mountinfo")).unwrap();
    let last = "50 35 0:40 / / rw - overlay overlay rw\n";
    files.write("/proc/self/mountinfo", &(text + last));
    assert!(does_not_apply(&files, feature, check));
}

#[test]
fn secure_boot_is_read_from_the_firmware() {
    let (feature, check) = ("TW-BOOT-001", "secure_boot");
    let variable = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    let files = Files::new();
    assert!(does_not_apply(&files, feature, check), "no UEFI");
    files.write("/sys/firmware/efi/runtime", "");
    assert!(does_not_apply(&files, feature, check), "no such variable");
    files.write(variable, "\u{6}\0\0\0\u{1}");
    assert!(passes(&files, feature, check));
    files.write(variable, "\u{6}\0\0\0\0");
    assert_eq!(files.found(feature, check), "Secure Boot is off");
    files.write(variable, "\u{6}\0\0\0");
    assert!(matches!(
        files.outcome(feature, check),
        Outcome::Unknown { .. }
    ));
}

#[test]
fn a_system_without_updates_any_more_is_found() {
    let (feature, check) = ("TW-AUD-003", "supported_system");
    let files = Files::new();
    assert!(does_not_apply(&files, feature, check));
    files.write("/usr/lib/os-release", "SUPPORT_END=2020-01-01\n");
    assert!(files.found(feature, check).contains("2020-01-01"));
    let release = |end: &str| {
        let text = format!(
            "NAME=\"Fedora Linux\"\nPRETTY_NAME=\"Fedora Linux 40 (Workstation Edition)\"\n{end}\n"
        );
        files.write("/etc/os-release", &text);
    };
    release("SUPPORT_END=2025-05-13");
    assert_eq!(
        files.found(feature, check),
        "Fedora Linux 40 (Workstation Edition) has had no updates since 2025-05-13"
    );
    release("SUPPORT_END=\"9999-12-31\"");
    assert!(passes(&files, feature, check));
    // Debian and Ubuntu say nothing, and what is not a date is no answer.
    for nothing in [
        "",
        "SUPPORT_END=",
        "SUPPORT_END=soon",
        "SUPPORT_END=2020/01/01",
    ] {
        release(nothing);
        assert!(does_not_apply(&files, feature, check), "{nothing}");
    }
}

//! TW-AUD-002, TW-AUD-003, TW-AUD-004 and TW-BOOT-001: the protections around everything else.

use tw_schema::Timestamp;
use tw_schema::alert::Severity;

use super::Check;
use crate::machine::Unreadable;
use crate::{Finding, Machine, Outcome};

const CONFINEMENT: Check = Check {
    feature: "TW-AUD-002",
    name: "confinement",
    goal: "SELinux or AppArmor confines the services",
    severity: Severity::Medium,
    why: "Without it, a flaw in one service opens all that its user can reach",
    fix: "on Fedora, set `SELINUX=enforcing` in /etc/selinux/config, run `sudo fixfiles -F onboot` so that each \
          file gets its label again, and restart; on Debian and Ubuntu, install and enable `apparmor`",
};

const KERNEL: Check = Check {
    feature: "TW-AUD-003",
    name: "running_kernel",
    goal: "The newest kernel installed is the one that runs",
    severity: Severity::Medium,
    why: "The flaws fixed by the update are still open until the machine restarts",
    fix: "restart the machine",
};

const SUPPORT: Check = Check {
    feature: "TW-AUD-003",
    name: "supported_system",
    goal: "The system still gets security updates",
    severity: Severity::High,
    why: "Each flaw found since then is public, and stays open here",
    fix: "back up, then upgrade to a version that is supported, or install it anew",
};

const ENCRYPTION: Check = Check {
    feature: "TW-AUD-004",
    name: "disk_encryption",
    goal: "The disk is encrypted",
    severity: Severity::Medium,
    why: "Whoever takes the machine or its disk reads everything, passwords or not",
    fix: "encryption is chosen when the system is installed: back up, reinstall with LUKS, restore",
};

const SECURE_BOOT: Check = Check {
    feature: "TW-BOOT-001",
    name: "secure_boot",
    goal: "Secure Boot is on",
    severity: Severity::Medium,
    why: "An intruder can put a program before the system, where nothing sees it",
    fix: "turn on Secure Boot in the firmware's settings, usually reached with F2 or Del at start",
};

/// Looks at one thing.
type Look = fn(&Machine) -> Result<Outcome, Unreadable>;

pub(super) fn check(machine: &Machine) -> Vec<Finding> {
    let looks: [(&Check, Look); 5] = [
        (&CONFINEMENT, confinement),
        (&KERNEL, running_kernel),
        (&SUPPORT, supported_system),
        (&ENCRYPTION, encryption),
        (&SECURE_BOOT, secure_boot),
    ];
    let one =
        |(check, look): &(&Check, Look)| check.finding(look(machine).unwrap_or_else(Outcome::from));
    looks.iter().map(one).collect()
}

fn failed(found: impl Into<String>) -> Result<Outcome, Unreadable> {
    let found = found.into();
    Ok(Outcome::Failed { found })
}

fn not_applicable(reason: impl Into<String>) -> Result<Outcome, Unreadable> {
    let reason = reason.into();
    Ok(Outcome::NotApplicable { reason })
}

fn confinement(machine: &Machine) -> Result<Outcome, Unreadable> {
    if machine.inspect("/sys/module")?.is_none() {
        return Err(Unreadable::because(
            "the kernel does not show /sys".to_owned(),
        ));
    }
    match machine
        .read("/sys/fs/selinux/enforce")?
        .as_deref()
        .map(str::trim)
    {
        Some("1") => return Ok(Outcome::Passed),
        Some(_) => return failed("SELinux only watches: it is permissive"),
        None => {}
    }
    let apparmor = machine.read("/sys/module/apparmor/parameters/enabled")?;
    if apparmor.is_some_and(|enabled| enabled.trim() == "Y") {
        return Ok(Outcome::Passed);
    }
    if machine.inspect("/etc/selinux/config")?.is_some() {
        return failed("SELinux is disabled");
    }
    failed("neither runs")
}

fn running_kernel(machine: &Machine) -> Result<Outcome, Unreadable> {
    let Some(running) = machine.read("/proc/sys/kernel/osrelease")? else {
        return Err(Unreadable::because(
            "the kernel does not say its version".to_owned(),
        ));
    };
    let running = running.trim();
    // Distributions put the modules of each kernel in a folder with its version.
    let mut installed = Vec::new();
    for folder in ["/usr/lib/modules", "/lib/modules"] {
        for name in machine.list(folder)?.unwrap_or_default() {
            let name = name.to_string_lossy().into_owned();
            // What an update leaves of a removed kernel has no list of modules.
            let list = format!("{folder}/{name}/modules.dep");
            if machine.inspect(&list)?.is_some() {
                installed.push(name);
            }
        }
    }
    if installed.is_empty() {
        return not_applicable("no kernel is installed here: a container, or a kernel of the host");
    }
    // A long-term kernel beside the usual one is not an update of it.
    let same_kind = installed.iter().filter(|name| kind(name) == kind(running));
    match same_kind.max_by_key(|name| version(name)) {
        Some(newest) if version(newest) > version(running) => {
            failed(format!("{running} runs, {newest} is installed"))
        }
        _ => Ok(Outcome::Passed),
    }
}

/// Fedora and others write in `os-release` until when they send updates.
fn supported_system(machine: &Machine) -> Result<Outcome, Unreadable> {
    let release = match machine.read("/etc/os-release")? {
        Some(release) => release,
        None => machine.read("/usr/lib/os-release")?.unwrap_or_default(),
    };
    let field = |name: &str| {
        let value = release.lines().find_map(|line| line.strip_prefix(name))?;
        Some(value.trim().trim_matches(['"', '\'']))
    };
    let is_date = |text: &&str| {
        text.len() == 10
            && text.bytes().enumerate().all(|(at, byte)| match at {
                4 | 7 => byte == b'-',
                _ => byte.is_ascii_digit(),
            })
    };
    let Some(end) = field("SUPPORT_END=").filter(is_date) else {
        return not_applicable("this system does not say until when it gets updates");
    };
    // Year, month, day: the order of the text is the one of time.
    if Timestamp::now().to_string().as_str() < end {
        return Ok(Outcome::Passed);
    }
    let name = field("PRETTY_NAME=").unwrap_or("this version");
    failed(format!("{name} has had no updates since {end}"))
}

/// The numbers of a version, in order: `6.11.4-301.fc41.x86_64` gives 6, 11, 4, 301, 41, 86, 64.
fn version(name: &str) -> Vec<u64> {
    let numbers = name.split(|c: char| !c.is_ascii_digit());
    // A number too long to be one counts as the greatest.
    let number = |text: &str| text.parse().unwrap_or(u64::MAX);
    numbers
        .filter(|text| !text.is_empty())
        .map(number)
        .collect()
}

/// What is not a number in a version: what sets `6.12.1-arch1-1` apart from `6.6.63-1-lts`.
fn kind(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphabetic()).collect()
}

/// How many layers a disk may have (encryption, volumes, RAID...); real ones have three or four.
const MAX_LAYERS: u32 = 16;

fn encryption(machine: &Machine) -> Result<Outcome, Unreadable> {
    let Some(mounts) = machine.read("/proc/self/mountinfo")? else {
        return Err(Unreadable::because(
            "the kernel does not tell what is mounted".to_owned(),
        ));
    };
    // The last one mounted on `/` is the one in use.
    let Some(root) = mounts
        .lines()
        .filter_map(mount)
        .rfind(|mount| mount.on == "/")
    else {
        return Err(Unreadable::because("nothing is mounted on /".to_owned()));
    };
    if ["overlay", "tmpfs", "nfs", "nfs4", "9p", "virtiofs"].contains(&root.kind) {
        return not_applicable("the system is not on a disk of this machine");
    }
    let Some(device) = root.device(machine)? else {
        return Err(Unreadable::because(format!(
            "the disk behind / was not found ({} on {})",
            root.kind, root.source
        )));
    };
    if is_encrypted(machine, &device, 0)? {
        Ok(Outcome::Passed)
    } else {
        failed(format!("the system is on {device}, which is not encrypted"))
    }
}

/// A line of `/proc/self/mountinfo`.
struct Mount<'a> {
    /// The folder it is mounted on.
    on: &'a str,
    /// The kind of file system.
    kind: &'a str,
    /// What is mounted, such as `/dev/mapper/luks-…`.
    source: &'a str,
}

fn mount(line: &str) -> Option<Mount<'_>> {
    // `36 35 98:0 /sub /on options optional… - kind source options`: the optional fields end with a
    // dash.
    let (before, after) = line.split_once(" - ")?;
    let mut after = after.split(' ');
    Some(Mount {
        on: before.split(' ').nth(4)?,
        kind: after.next()?,
        source: after.next()?,
    })
}

impl Mount<'_> {
    /// The kernel's name of the device, such as `dm-0`; `None` if it is not found.
    fn device(&self, machine: &Machine) -> Result<Option<String>, Unreadable> {
        let Some(name) = self.source.strip_prefix("/dev/") else {
            return Ok(None);
        };
        let Some(mapped) = name.strip_prefix("mapper/") else {
            let known = machine
                .inspect(&format!("/sys/class/block/{name}"))?
                .is_some();
            return Ok(known.then(|| name.to_owned()));
        };
        // The kernel calls it `dm-N`, and writes there the name it has under /dev/mapper.
        for device in machine.list("/sys/class/block")?.unwrap_or_default() {
            let device = device.to_string_lossy().into_owned();
            let name = machine.read(&format!("/sys/class/block/{device}/dm/name"))?;
            if name.is_some_and(|name| name.trim() == mapped) {
                return Ok(Some(device));
            }
        }
        Ok(None)
    }
}

/// Whether `device`, or every device it is made of, is encrypted by the kernel.
fn is_encrypted(machine: &Machine, device: &str, layer: u32) -> Result<bool, Unreadable> {
    let folder = format!("/sys/class/block/{device}");
    let uuid = machine.read(&format!("{folder}/dm/uuid"))?;
    if uuid.is_some_and(|uuid| uuid.starts_with("CRYPT-")) {
        return Ok(true);
    }
    // A volume in an encrypted disk: look below.
    let below = machine
        .list(&format!("{folder}/slaves"))?
        .unwrap_or_default();
    if below.is_empty() || layer >= MAX_LAYERS {
        return Ok(false);
    }
    for device in below {
        if !is_encrypted(machine, &device.to_string_lossy(), layer + 1)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn secure_boot(machine: &Machine) -> Result<Outcome, Unreadable> {
    /// The variable's name holds the identifier of UEFI's own variables.
    const VARIABLE: &str =
        "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    if machine.inspect("/sys/firmware/efi")?.is_none() {
        return not_applicable("this machine does not start through UEFI");
    }
    let Some(variable) = machine.read(VARIABLE)? else {
        return not_applicable("the firmware does not know Secure Boot");
    };
    // Four bytes of attributes, then the value.
    match variable.as_bytes() {
        [_, _, _, _, 1] => Ok(Outcome::Passed),
        [_, _, _, _, 0] => failed("Secure Boot is off"),
        _ => Err(Unreadable::because(
            "the firmware gives no clear answer".to_owned(),
        )),
    }
}

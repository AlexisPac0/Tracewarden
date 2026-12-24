//! Every check of Windows.
//!
//! A setting that is not there has the value that Windows gives it, which each check knows.

use tw_schema::alert::Severity;
use tw_schema::{Protocol, Timestamp};

use super::{Answer, Look, Unreadable, ports};
use crate::check::{Check, failed_if, some_of};
use crate::services::{CLEAR_TEXT_PORTS, DATABASE_PORTS};
use crate::{Finding, Outcome};

const ANTIVIRUS: Check = Check {
    feature: "TW-WIN-001",
    name: "antivirus",
    goal: "An antivirus watches the files",
    severity: Severity::High,
    why: "Most of what is known is stopped by it, and nothing else on Windows does it",
    fix: "in Windows Security, Virus & threat protection, turn on Real-time protection",
};

const TAMPER: Check = Check {
    feature: "TW-WIN-001",
    name: "tamper_protection",
    goal: "Programs cannot turn Defender off",
    severity: Severity::Medium,
    why: "Turning the antivirus off is the first thing that a ransomware does",
    fix: "in Windows Security, Virus & threat protection, Manage settings, turn on Tamper Protection",
};

const FIREWALL: Check = Check {
    feature: "TW-NET-003",
    name: "firewall",
    goal: "The firewall is on for every kind of network",
    severity: Severity::High,
    why: "Windows shares files and more by itself: without a firewall, anyone on the network reaches it",
    fix: "in Windows Security, Firewall & network protection, turn it on for the three kinds of network",
};

const UAC: Check = Check {
    feature: "TW-WIN-001",
    name: "account_control",
    goal: "Windows asks before a program gets the rights of the administrator",
    severity: Severity::High,
    why: "Otherwise any program you open can change the whole machine, without a word",
    fix: "search for `UAC` in the Start menu, and put the slider on one of its two highest positions",
};

const LSA: Check = Check {
    feature: "TW-WIN-011",
    name: "lsa_protection",
    goal: "The process that keeps the passwords is protected",
    severity: Severity::Medium,
    why: "A tool such as Mimikatz reads the passwords of the session in its memory",
    fix: "in Windows Security, Device security, Core isolation, turn on Local Security Authority protection, then restart",
};

const WDIGEST: Check = Check {
    feature: "TW-WIN-011",
    name: "clear_text_in_memory",
    goal: "Windows does not keep passwords in clear text",
    severity: Severity::High,
    why: "Only an intruder turns this on, to read the next password that is typed",
    fix: "find who did it, then `reg delete HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest /v UseLogonCredential`, \
          restart, and change your password",
};

const AUTOLOGON: Check = Check {
    feature: "TW-WIN-011",
    name: "autologon_password",
    goal: "No password is written in the registry",
    severity: Severity::High,
    why: "Any program can read it there: Windows logs in by itself with it",
    fix: "`reg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v DefaultPassword`; Autologon, of Sysinternals, \
          hides it if you need it",
};

const MEMORY_INTEGRITY: Check = Check {
    feature: "TW-KRN-001",
    name: "memory_integrity",
    goal: "Memory integrity protects the kernel",
    severity: Severity::Medium,
    why: "Without it, a flawed driver is enough to run code in the kernel, where nothing sees it",
    fix: "in Windows Security, Device security, Core isolation, turn on Memory integrity. It says which driver is in the way, if any",
};

const SECURE_BOOT: Check = Check {
    feature: "TW-BOOT-001",
    name: "secure_boot",
    goal: "Secure Boot is on",
    severity: Severity::Medium,
    why: "An intruder can put a program before the system, where nothing sees it",
    fix: "turn on Secure Boot in the firmware's settings, usually reached with F2 or Del at start",
};

const ENCRYPTION: Check = Check {
    feature: "TW-AUD-004",
    name: "disk_encryption",
    goal: "The disk is encrypted",
    severity: Severity::Medium,
    why: "Whoever takes the machine or its disk reads everything, passwords or not",
    fix: "in Settings, Privacy & security, turn on Device encryption, or BitLocker on Windows Pro. Keep the recovery key somewhere else",
};

const SUPPORT: Check = Check {
    feature: "TW-AUD-003",
    name: "supported_system",
    goal: "The system still gets security updates",
    severity: Severity::High,
    why: "Each flaw found since then is public, and stays open here",
    fix: "back up, then install the newest version of Windows from Settings, Windows Update",
};

const RESTART: Check = Check {
    feature: "TW-AUD-003",
    name: "waiting_update",
    goal: "No update waits for a restart",
    severity: Severity::Medium,
    why: "The flaws fixed by the update are still open until the machine restarts",
    fix: "restart the machine",
};

const SMARTSCREEN: Check = Check {
    feature: "TW-WIN-001",
    name: "smartscreen",
    goal: "Windows checks the programs that come from the Internet",
    severity: Severity::Medium,
    why: "It is what warns before the first start of a program that nobody knows",
    fix: "in Windows Security, App & browser control, Reputation-based protection, turn on Check apps and files",
};

const RANSOMWARE: Check = Check {
    feature: "TW-FIL-007",
    name: "controlled_folders",
    goal: "Unknown programs cannot change your documents",
    severity: Severity::Low,
    why: "It is what stops a ransomware on Windows, and it is off until you turn it on",
    fix: "in Windows Security, Virus & threat protection, Manage ransomware protection, turn on Controlled folder access. If it stops a \
          program of yours, allow it there",
};

const SMB1: Check = Check {
    feature: "TW-NET-001",
    name: "smb1",
    goal: "The first version of file sharing is gone",
    severity: Severity::High,
    why: "WannaCry spread through it, from one machine to the next, without anyone opening anything",
    fix: "as an administrator: `dism /online /disable-feature /featurename:SMB1Protocol`, then restart",
};

const REMOTE_DESKTOP: Check = Check {
    feature: "TW-WIN-005",
    name: "remote_desktop",
    goal: "Remote Desktop is off",
    severity: Severity::Medium,
    why: "Its password is guessed all day long, and it is the usual door of ransomware",
    fix: "in Settings, System, Remote Desktop, turn it off; if you need it, only through a VPN",
};

const NETWORK_LOGIN: Check = Check {
    feature: "TW-WIN-005",
    name: "remote_desktop_login_first",
    goal: "Remote Desktop asks who it is before it opens a session",
    severity: Severity::High,
    why: "Without it, whoever reaches the port talks to Windows before any password: BlueKeep needed no more",
    fix: "in Settings, System, Remote Desktop, turn on Network Level Authentication",
};

const DATABASES: Check = Check {
    feature: "TW-SVC-004",
    name: "databases",
    goal: "Databases only answer to this machine",
    severity: Severity::High,
    why: "Scanners look for them all day, and several let anyone in as they are installed",
    fix: "make it listen on 127.0.0.1 only (`bind-address` or `listen_addresses` in its configuration)",
};

const CLEAR_TEXT: Check = Check {
    feature: "TW-NET-001",
    name: "clear_text",
    goal: "No service asks for passwords in clear text",
    severity: Severity::High,
    why: "Anyone on the same network can read the password as it goes by",
    fix: "stop the service and use SSH or SFTP instead",
};

/// Looks at one thing.
type One = fn(&dyn Look) -> Answer<Outcome>;

/// Makes every check on what `look` shows, in a fixed order.
pub(crate) fn all_from(look: &dyn Look) -> Vec<Finding> {
    let checks: [(&Check, One); 19] = [
        (&ANTIVIRUS, antivirus),
        (&TAMPER, tamper),
        (&FIREWALL, firewall),
        (&UAC, account_control),
        (&LSA, lsa_protection),
        (&WDIGEST, clear_text_in_memory),
        (&AUTOLOGON, autologon),
        (&MEMORY_INTEGRITY, memory_integrity),
        (&SECURE_BOOT, secure_boot),
        (&ENCRYPTION, encryption),
        (&SUPPORT, supported),
        (&RESTART, waiting_update),
        (&SMARTSCREEN, smartscreen),
        (&RANSOMWARE, controlled_folders),
        (&SMB1, smb1),
        (&REMOTE_DESKTOP, remote_desktop),
        (&NETWORK_LOGIN, network_login),
        (&DATABASES, |look| by_port(look, DATABASE_PORTS)),
        (&CLEAR_TEXT, |look| by_port(look, CLEAR_TEXT_PORTS)),
    ];
    checks
        .iter()
        .map(|(check, one)| check.finding(one(look).unwrap_or_else(Outcome::from)))
        .collect()
}

fn failed(found: impl Into<String>) -> Answer<Outcome> {
    let found = found.into();
    Ok(Outcome::Failed { found })
}

fn not_applicable(reason: impl Into<String>) -> Answer<Outcome> {
    let reason = reason.into();
    Ok(Outcome::NotApplicable { reason })
}

/// Failed with `found` unless `is_fine`.
fn unless(is_fine: bool, found: &str) -> Answer<Outcome> {
    Ok(failed_if((!is_fine).then(|| found.to_owned())))
}

const DEFENDER: &str = r"SOFTWARE\Microsoft\Windows Defender";
const DEFENDER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";

/// Antivirus programs say to Windows that they are there. Defender steps back when another one is.
const ANTIVIRUSES: &str = r"SOFTWARE\Microsoft\Security Center\Provider\Av";

/// The name of another antivirus than Defender that says it is on.
fn other_antivirus(look: &dyn Look) -> Answer<Option<String>> {
    for one in look.keys(ANTIVIRUSES)?.unwrap_or_default() {
        let key = format!(r"{ANTIVIRUSES}\{one}");
        let name = look.text(&key, "DISPLAYNAME")?.unwrap_or_default();
        let state = look.number(&key, "STATE")?.unwrap_or_default();
        // The fourth figure of the state, in hexadecimal: 1 when it is on.
        let is_on = state >> 12 & 0xf == 1;
        if is_on && !name.contains("Defender") {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

fn antivirus(look: &dyn Look) -> Answer<Outcome> {
    if other_antivirus(look)?.is_some() {
        return Ok(Outcome::Passed);
    }
    let real_time = format!(r"{DEFENDER}\Real-Time Protection");
    let real_time_policy = format!(r"{DEFENDER_POLICY}\Real-Time Protection");
    for (key, name) in [
        (DEFENDER_POLICY, "DisableAntiSpyware"),
        (DEFENDER_POLICY, "DisableAntiVirus"),
        (&real_time_policy, "DisableRealtimeMonitoring"),
        (DEFENDER, "DisableAntiSpyware"),
        (DEFENDER, "DisableAntiVirus"),
        (&real_time, "DisableRealtimeMonitoring"),
    ] {
        if look.number(key, name)? == Some(1) {
            return failed(format!(
                "Defender is turned off by `{name}`, and there is no other"
            ));
        }
    }
    let service = look.number(r"SYSTEM\CurrentControlSet\Services\WinDefend", "Start")?;
    match service {
        None => failed("Defender is not installed, and there is no other"),
        Some(DISABLED) => failed("the service of Defender is disabled, and there is no other"),
        Some(_) => Ok(Outcome::Passed),
    }
}

/// The start of a service that never starts.
const DISABLED: u64 = 4;

fn tamper(look: &dyn Look) -> Answer<Outcome> {
    if let Some(other) = other_antivirus(look)? {
        return not_applicable(format!("{other} is the antivirus here"));
    }
    match look.number(&format!(r"{DEFENDER}\Features"), "TamperProtection")? {
        // Odd numbers are the ones where it is on: 5, and 1 on older versions.
        Some(state) => unless(state % 2 == 1, "it is off"),
        None => not_applicable("this Defender does not have it"),
    }
}

fn firewall(look: &dyn Look) -> Answer<Outcome> {
    let mut off = Vec::new();
    for (profile, name) in [
        ("DomainProfile", "of a company"),
        ("StandardProfile", "private"),
        ("PublicProfile", "public"),
    ] {
        let policy = format!(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\{profile}");
        let own = format!(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profile}"
        );
        let state = match look.number(&policy, "EnableFirewall")? {
            Some(state) => Some(state),
            None => look.number(&own, "EnableFirewall")?,
        };
        if state == Some(0) {
            off.push(name.to_owned());
        }
    }
    let service = look.number(r"SYSTEM\CurrentControlSet\Services\MpsSvc", "Start")?;
    if service == Some(DISABLED) {
        return failed("its service is disabled");
    }
    Ok(failed_if(some_of(off).map(|names| {
        format!("it is off for these networks: {names}")
    })))
}

const POLICIES: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

fn account_control(look: &dyn Look) -> Answer<Outcome> {
    if look.number(POLICIES, "EnableLUA")? == Some(0) {
        return failed("it is off: every program of an administrator has all the rights");
    }
    let asks = look.number(POLICIES, "ConsentPromptBehaviorAdmin")?;
    unless(asks != Some(0), "it says yes by itself, without asking")
}

const LSA_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";

fn lsa_protection(look: &dyn Look) -> Answer<Outcome> {
    let policy = look.number(r"SOFTWARE\Policies\Microsoft\Windows\System", "RunAsPPL")?;
    let own = look.number(LSA_KEY, "RunAsPPL")?;
    let boot = look.number(LSA_KEY, "RunAsPPLBoot")?;
    let is_on = policy.or(own).or(boot).is_some_and(|value| value != 0);
    unless(is_on, "it is not turned on")
}

fn clear_text_in_memory(look: &dyn Look) -> Answer<Outcome> {
    let key = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
    let keeps = look.number(key, "UseLogonCredential")?;
    unless(
        keeps != Some(1),
        "`UseLogonCredential` tells it to keep them",
    )
}

fn autologon(look: &dyn Look) -> Answer<Outcome> {
    let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let password = look.text(key, "DefaultPassword")?;
    let user = look.text(key, "DefaultUserName")?.unwrap_or_default();
    Ok(failed_if(
        password
            .filter(|password| !password.is_empty())
            .map(|_| format!("the one of `{user}` can be read by every program")),
    ))
}

fn memory_integrity(look: &dyn Look) -> Answer<Outcome> {
    let guard =
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
    let policy = look.number(
        r"SOFTWARE\Policies\Microsoft\Windows\DeviceGuard",
        "HypervisorEnforcedCodeIntegrity",
    )?;
    let is_on = look.number(guard, "Enabled")? == Some(1) || matches!(policy, Some(1 | 2));
    unless(is_on, "it is off")
}

fn secure_boot(look: &dyn Look) -> Answer<Outcome> {
    let key = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
    match look.number(key, "UEFISecureBootEnabled")? {
        Some(state) => unless(state == 1, "it is off"),
        None => failed("this machine starts the old way (BIOS), without it"),
    }
}

fn encryption(look: &dyn Look) -> Answer<Outcome> {
    let key = r"SYSTEM\CurrentControlSet\Control\BitLockerStatus";
    match look.number(key, "BootStatus")? {
        Some(state) => unless(state == 1, "the disk of Windows is not encrypted"),
        // Seen on machines that never had BitLocker, and nothing says that others do not do the same.
        None => Err(Unreadable(
            "Windows does not say it here: `manage-bde -status C:`, as an administrator, does"
                .to_owned(),
        )),
    }
}

const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// Windows 10 22H2.
const LAST_OF_WINDOWS_10: u32 = 19045;

/// The last day of updates of each version for Home and Pro, by build (learn.microsoft.com/lifecycle, December 2026).
const ENDS: &[(u32, &str, &str)] = &[
    (22000, "Windows 11 21H2", "2023-10-10"),
    (22621, "Windows 11 22H2", "2024-10-08"),
    (22631, "Windows 11 23H2", "2025-11-11"),
    (26100, "Windows 11 24H2", "2026-10-13"),
    (26200, "Windows 11 25H2", "2027-10-12"),
    (28000, "Windows 11 26H1", "2028-03-14"),
];

fn supported(look: &dyn Look) -> Answer<Outcome> {
    supported_on(look, &Timestamp::now().to_string())
}

fn supported_on(look: &dyn Look, today: &str) -> Answer<Outcome> {
    if look.text(VERSION, "InstallationType")?.as_deref() != Some("Client") {
        return not_applicable("servers have other dates");
    }
    // Those of a company or a school have a year more, and LTSC several.
    let edition = look.text(VERSION, "EditionID")?.unwrap_or_default();
    if !(edition.starts_with("Core") || edition.starts_with("Professional")) {
        return not_applicable(format!(
            "the dates of the edition {edition} are not known here"
        ));
    }
    let build = look.text(VERSION, "CurrentBuildNumber")?;
    let Some(build) = build.and_then(|build| build.parse::<u32>().ok()) else {
        return Err(Unreadable("Windows does not say its version".to_owned()));
    };
    if build < LAST_OF_WINDOWS_10 {
        return failed("this version of Windows 10 has had no updates for years");
    }
    if build == LAST_OF_WINDOWS_10 {
        return Err(Unreadable(
            "Windows 10 only gets updates through the extended programme (ESU), until October 2027: Settings, Windows Update, \
             says if this machine is in it"
                .to_owned(),
        ));
    }
    match ENDS.iter().find(|(known, ..)| *known == build) {
        // Year, month, day: the order of the text is the one of time.
        Some((_, name, end)) if today.get(..10).is_some_and(|today| today > *end) => {
            failed(format!("{name} has had no updates since {end}"))
        }
        Some(_) => Ok(Outcome::Passed),
        None => not_applicable(format!("the dates of the build {build} are not known here")),
    }
}

fn waiting_update(look: &dyn Look) -> Answer<Outcome> {
    let key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
    unless(
        look.keys(key)?.is_none(),
        "an update is installed, and not in use yet",
    )
}

/// 1 stops them; the others only tell, or look at the start of the disk.
fn controlled_folders(look: &dyn Look) -> Answer<Outcome> {
    if let Some(other) = other_antivirus(look)? {
        return not_applicable(format!("{other} is the antivirus here"));
    }
    const PLACE: &str = r"Windows Defender Exploit Guard\Controlled Folder Access";
    let name = "EnableControlledFolderAccess";
    let policy = look.number(&format!(r"{DEFENDER_POLICY}\{PLACE}"), name)?;
    let state = match policy {
        Some(state) => Some(state),
        None => look.number(&format!(r"{DEFENDER}\{PLACE}"), name)?,
    };
    unless(state == Some(1), "it is off")
}

fn smartscreen(look: &dyn Look) -> Answer<Outcome> {
    let policy = r"SOFTWARE\Policies\Microsoft\Windows\System";
    if let Some(state) = look.number(policy, "EnableSmartScreen")? {
        return unless(state != 0, "it is turned off by a policy");
    }
    let key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer";
    let state = look.text(key, "SmartScreenEnabled")?;
    // On unless said otherwise.
    unless(state.as_deref() != Some("Off"), "it is off")
}

fn smb1(look: &dyn Look) -> Answer<Outcome> {
    let services = r"SYSTEM\CurrentControlSet\Services";
    // The driver of the client, and the one of the server, are there only if the feature is installed.
    let client = look.number(&format!(r"{services}\mrxsmb10"), "Start")?;
    let server = look.number(&format!(r"{services}\LanmanServer\Parameters"), "SMB1")?;
    let is_installed = look.number(&format!(r"{services}\srv"), "Start")?.is_some();
    let mut on = Vec::new();
    if client.is_some_and(|start| start != DISABLED) {
        on.push("to reach others".to_owned());
    }
    if is_installed && server != Some(0) {
        on.push("to be reached".to_owned());
    }
    Ok(failed_if(
        some_of(on).map(|how| format!("it can be used {how}")),
    ))
}

const TERMINAL: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";

fn has_remote_desktop(look: &dyn Look) -> Answer<bool> {
    let policy = look.number(
        r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
        "fDenyTSConnections",
    )?;
    let own = look.number(TERMINAL, "fDenyTSConnections")?;
    Ok(policy.or(own) == Some(0))
}

fn remote_desktop(look: &dyn Look) -> Answer<Outcome> {
    unless(!has_remote_desktop(look)?, "it is on")
}

fn network_login(look: &dyn Look) -> Answer<Outcome> {
    if !has_remote_desktop(look)? {
        return not_applicable("Remote Desktop is off");
    }
    let key = format!(r"{TERMINAL}\WinStations\RDP-Tcp");
    let asks = look.number(&key, "UserAuthentication")?;
    unless(asks != Some(0), "the session opens before the password")
}

/// The `known` services that others can reach: `MySQL on 0.0.0.0:3306`.
fn by_port(look: &dyn Look, known: &[(u16, &str)]) -> Answer<Outcome> {
    let netstat = look.netstat()?;
    let mut found: Vec<_> = ports::waiting(&netstat)
        .filter(|port| port.protocol == Protocol::Tcp && !ports::is_local(port.on.ip()))
        .filter_map(|port| {
            let (_, name) = known.iter().find(|(number, _)| *number == port.on.port())?;
            Some((port.on, format!("{name} on {}", port.on)))
        })
        .collect();
    found.sort();
    found.dedup();
    Ok(failed_if(some_of(found.into_iter().map(|(_, name)| name))))
}

#[cfg(test)]
mod tests;

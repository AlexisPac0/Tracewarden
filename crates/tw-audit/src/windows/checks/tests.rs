//! Each check on a machine that is made up: a good one, with one thing changed.

use std::collections::BTreeMap;

use super::*;

#[derive(Clone, Default)]
struct Fake {
    numbers: BTreeMap<(String, String), u64>,
    texts: BTreeMap<(String, String), String>,
    keys: BTreeMap<String, Vec<String>>,
    netstat: String,
    /// A key that only an administrator reads.
    closed: Option<&'static str>,
}

impl Fake {
    fn open(&self, key: &str) -> Answer<()> {
        match self.closed {
            Some(closed) if key.starts_with(closed) => Err(Unreadable("closed".to_owned())),
            _ => Ok(()),
        }
    }

    fn number(mut self, key: &str, name: &str, value: u64) -> Self {
        self.numbers
            .insert((key.to_owned(), name.to_owned()), value);
        self
    }

    fn text(mut self, key: &str, name: &str, value: &str) -> Self {
        self.texts
            .insert((key.to_owned(), name.to_owned()), value.to_owned());
        self
    }

    fn key(mut self, key: &str, inside: &[&str]) -> Self {
        let inside = inside.iter().map(|&name| name.to_owned()).collect();
        self.keys.insert(key.to_owned(), inside);
        self
    }

    /// What `check` finds.
    fn outcome(&self, check: &str) -> Outcome {
        all_from(self)
            .into_iter()
            .find(|finding| finding.check == check)
            .unwrap()
            .outcome
    }

    /// What is wrong, by name.
    fn failures(&self) -> Vec<&'static str> {
        all_from(self)
            .into_iter()
            .filter(Finding::failed)
            .map(|finding| finding.check)
            .collect()
    }
}

impl Look for Fake {
    fn number(&self, key: &str, name: &str) -> Answer<Option<u64>> {
        self.open(key)?;
        Ok(self
            .numbers
            .get(&(key.to_owned(), name.to_owned()))
            .copied())
    }

    fn text(&self, key: &str, name: &str) -> Answer<Option<String>> {
        self.open(key)?;
        Ok(self.texts.get(&(key.to_owned(), name.to_owned())).cloned())
    }

    fn keys(&self, key: &str) -> Answer<Option<Vec<String>>> {
        self.open(key)?;
        Ok(self.keys.get(key).cloned())
    }

    fn netstat(&self) -> Answer<String> {
        Ok(self.netstat.clone())
    }
}

const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

/// A PC where everything is as it should be, with a version whose updates last.
fn good() -> Fake {
    let mut fake = Fake::default()
        .number(&format!(r"{SERVICES}\WinDefend"), "Start", 2)
        .number(&format!(r"{DEFENDER}\Features"), "TamperProtection", 5)
        .number(
            &format!(r"{DEFENDER}\Windows Defender Exploit Guard\Controlled Folder Access"),
            "EnableControlledFolderAccess",
            1,
        )
        .number(POLICIES, "EnableLUA", 1)
        .number(POLICIES, "ConsentPromptBehaviorAdmin", 5)
        .number(LSA_KEY, "RunAsPPL", 2)
        .number(
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
            1,
        )
        .number(
            r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            "UEFISecureBootEnabled",
            1,
        )
        .number(
            r"SYSTEM\CurrentControlSet\Control\BitLockerStatus",
            "BootStatus",
            1,
        )
        .number(TERMINAL, "fDenyTSConnections", 1)
        .text(VERSION, "InstallationType", "Client")
        .text(VERSION, "EditionID", "Core")
        .text(VERSION, "CurrentBuildNumber", "26200");
    fake.netstat = "  TCP    0.0.0.0:445    0.0.0.0:0    LISTENING    4\n  TCP    127.0.0.1:3306    0.0.0.0:0    LISTENING    7\n".to_owned();
    fake
}

#[test]
fn a_good_pc_has_nothing_to_fix() {
    assert_eq!(good().failures(), [""; 0]);
    let unknown = all_from(&good())
        .into_iter()
        .filter(|finding| matches!(finding.outcome, Outcome::Unknown { .. }));
    assert_eq!(unknown.count(), 0);
}

#[test]
fn each_thing_that_is_wrong_is_found_alone() {
    let profile =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";
    let winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let cases = [
        (
            "antivirus",
            good().number(
                &format!(r"{DEFENDER}\Real-Time Protection"),
                "DisableRealtimeMonitoring",
                1,
            ),
        ),
        (
            "antivirus",
            good().number(DEFENDER_POLICY, "DisableAntiSpyware", 1),
        ),
        (
            "antivirus",
            good().number(&format!(r"{SERVICES}\WinDefend"), "Start", 4),
        ),
        (
            "tamper_protection",
            good().number(&format!(r"{DEFENDER}\Features"), "TamperProtection", 4),
        ),
        ("firewall", good().number(profile, "EnableFirewall", 0)),
        (
            "firewall",
            good().number(&format!(r"{SERVICES}\MpsSvc"), "Start", 4),
        ),
        ("account_control", good().number(POLICIES, "EnableLUA", 0)),
        (
            "account_control",
            good().number(POLICIES, "ConsentPromptBehaviorAdmin", 0),
        ),
        ("lsa_protection", good().number(LSA_KEY, "RunAsPPL", 0)),
        (
            "clear_text_in_memory",
            good().number(
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                "UseLogonCredential",
                1,
            ),
        ),
        (
            "autologon_password",
            good()
                .text(winlogon, "DefaultPassword", "secret")
                .text(winlogon, "DefaultUserName", "al"),
        ),
        (
            "disk_encryption",
            good().number(
                r"SYSTEM\CurrentControlSet\Control\BitLockerStatus",
                "BootStatus",
                0,
            ),
        ),
        (
            "waiting_update",
            good().key(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
                &[],
            ),
        ),
        (
            "smartscreen",
            good().text(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
                "SmartScreenEnabled",
                "Off",
            ),
        ),
        (
            "controlled_folders",
            good().number(
                &format!(r"{DEFENDER}\Windows Defender Exploit Guard\Controlled Folder Access"),
                "EnableControlledFolderAccess",
                2,
            ),
        ),
        (
            "smb1",
            good().number(&format!(r"{SERVICES}\mrxsmb10"), "Start", 2),
        ),
        ("smb1", good().number(&format!(r"{SERVICES}\srv"), "Start", 3)),
        (
            "remote_desktop",
            good().number(TERMINAL, "fDenyTSConnections", 0),
        ),
    ];
    for (check, machine) in cases {
        assert_eq!(machine.failures(), [check], "{check}");
    }
}

#[test]
fn the_password_that_was_found_is_never_shown() {
    let winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let machine = good().text(winlogon, "DefaultPassword", "hunter2");
    let shown = format!("{:?}", all_from(&machine));
    assert!(!shown.contains("hunter2"));
}

#[test]
fn another_antivirus_does_the_work_of_defender() {
    let one = format!(r"{ANTIVIRUSES}\{{1}}");
    let with = |state| {
        good()
            .number(
                &format!(r"{DEFENDER}\Real-Time Protection"),
                "DisableRealtimeMonitoring",
                1,
            )
            .key(ANTIVIRUSES, &["{1}"])
            .text(&one, "DISPLAYNAME", "Some Antivirus")
            .number(&one, "STATE", state)
    };
    assert_eq!(with(0x41000).failures(), [""; 0]);
    assert!(matches!(
        with(0x41000).outcome("tamper_protection"),
        Outcome::NotApplicable { .. }
    ));
    // Installed, and off.
    assert_eq!(with(0x40000).failures(), ["antivirus"]);
}

#[test]
fn a_policy_wins_over_the_setting() {
    let profile = r"SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile";
    let own =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";
    let machine = good()
        .number(own, "EnableFirewall", 0)
        .number(profile, "EnableFirewall", 1);
    assert_eq!(machine.failures(), [""; 0]);
}

#[test]
fn remote_desktop_without_a_login_first_is_worse() {
    let session = format!(r"{TERMINAL}\WinStations\RDP-Tcp");
    let machine =
        good()
            .number(TERMINAL, "fDenyTSConnections", 0)
            .number(&session, "UserAuthentication", 0);
    assert_eq!(
        machine.failures(),
        ["remote_desktop", "remote_desktop_login_first"]
    );
}

#[test]
fn a_database_that_others_reach_is_named_with_its_address() {
    let mut machine = good();
    machine.netstat += "  TCP    0.0.0.0:3306    0.0.0.0:0    LISTENING    7\n  TCP    [::]:3306    [::]:0    LISTENING    7\n";
    assert_eq!(machine.failures(), ["databases"]);
    assert_eq!(
        machine.outcome("databases"),
        Outcome::Failed {
            found: "MySQL on 0.0.0.0:3306, MySQL on [::]:3306".to_owned()
        }
    );
}

#[test]
fn a_version_is_supported_until_its_last_day() {
    let at = |build: &str, today: &str| {
        let machine = good().text(VERSION, "CurrentBuildNumber", build);
        supported_on(&machine, today).unwrap()
    };
    assert_eq!(at("26200", "2027-10-12T10:00:00Z"), Outcome::Passed);
    assert_eq!(
        at("26200", "2027-10-13T10:00:00Z"),
        Outcome::Failed {
            found: "Windows 11 25H2 has had no updates since 2027-10-12".to_owned()
        }
    );
    assert!(matches!(
        at("26100", "2026-12-24T10:00:00Z"),
        Outcome::Failed { .. }
    ));
    assert!(matches!(
        at("19044", "2026-12-24T10:00:00Z"),
        Outcome::Failed { .. }
    ));
    // Whether it is in the extended programme cannot be read.
    let machine = good().text(VERSION, "CurrentBuildNumber", "19045");
    assert!(supported_on(&machine, "2026-12-24").is_err());
    // Newer than what we know: never a guess.
    assert!(matches!(
        at("30000", "2026-12-24T10:00:00Z"),
        Outcome::NotApplicable { .. }
    ));
    let company = good().text(VERSION, "EditionID", "Enterprise");
    assert!(matches!(
        supported_on(&company, "2030-01-01").unwrap(),
        Outcome::NotApplicable { .. }
    ));
}

#[test]
fn what_cannot_be_read_is_unknown() {
    let mut machine = good();
    machine.closed = Some(DEFENDER);
    assert!(matches!(
        machine.outcome("antivirus"),
        Outcome::Unknown { .. }
    ));
    assert_eq!(machine.failures(), [""; 0]);
}

//! From the registry of Windows.

use std::path::Path;

use tw_schema::Trace;

use super::{Found, proxy, servers as servers_of};
use crate::registry::Hive;

/// The file that says where sites are.
pub(super) const SITES: &str = r"Windows\System32\drivers\etc\hosts";

/// Where the certificates that can vouch for any site are, for the machine. Windows fetches the usual ones by itself, and puts them elsewhere: in `AuthRoot`.
const OF_THE_MACHINE: &[&str] = &[
    r"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates",
    r"SOFTWARE\Policies\Microsoft\SystemCertificates\ROOT\Certificates",
    r"SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates",
];

/// Those that Windows comes with, by their number.
const OF_WINDOWS: &[&str] = &[
    "06F1AA330B927B753A40E68CDF22E34BCBEF3352",
    "18F7C1FCC3090203FD5BAA2F861A754976C8DD25",
    "245C97DF7514E7CF2DF8BE72AE957B9E04741E85",
    "31F9FC8BA3805986B721EA7295C65B3A44534274",
    "3B1EFD3A66EA28B16697394703A72CA340A05BD5",
    "7F88CD7223F3C813818C994614A89C99FA3B5247",
    "8F43288AD272F3103B6FB1428485EA3014C0BCFE",
    "92B46C76E13054E104F230517E6E504D43AB10B5",
    "A43489159A520F0D93D032CCAF37E7FE20A8B419",
    "BE36A4562FB2EE05DBB3D32323ADF445084ED656",
    "CDD4EEAE6000AC7F40C3802C171E30148030C072",
];

/// The same for someone, after their number.
const OF_SOMEONE: &[&str] = &[
    r"SOFTWARE\Microsoft\SystemCertificates\Root\Certificates",
    r"SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates",
];

/// Where the proxies are, for someone and, by a rule, for the machine.
const PROXIES: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings";
const PROXIES_BY_RULE: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";

/// Where the servers of names of each connection are.
const CONNECTIONS: [&str; 2] = [
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
    r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces",
];

/// Most certificates, people and connections looked at.
const MOST: usize = 512;

/// The people whose session is open: their number, and the name of their folder.
pub(super) fn people() -> Vec<(String, String)> {
    let keys = Hive::Users.keys("").ok().flatten().unwrap_or_default();
    let people = keys.into_iter().filter(|sid| {
        (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) && !sid.ends_with("_Classes")
    });
    people
        .take(MOST)
        .map(|sid| {
            let key = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
            let folder = Hive::Machine.text(&key, "ProfileImagePath").ok().flatten();
            let name = folder.and_then(|path| path.rsplit('\\').next().map(str::to_owned));
            let name = name.unwrap_or_else(|| sid.clone());
            (sid, name)
        })
        .collect()
}

pub(super) fn certificates(_root: &Path, people: &[(String, String)]) -> Vec<Found> {
    let mut found = Vec::new();
    let mut all_of = |hive: Hive, key: &str, user: Option<&str>| {
        let names = hive.keys(key).ok().flatten().unwrap_or_default();
        for number in names.into_iter().take(MOST) {
            found.push(Found {
                what: Trace::CertificateTrusted,
                // The same one, for the machine and for someone, is one.
                id: format!("certificate {} {number}", user.unwrap_or("-")),
                detail: Some(format!(r"{key}\{number}")),
                name: number,
                user: user.map(str::to_owned),
                is_suspicious: false,
            });
        }
    };
    for key in OF_THE_MACHINE {
        all_of(Hive::Machine, key, None);
    }
    for (sid, name) in people {
        for key in OF_SOMEONE {
            all_of(Hive::Users, &format!(r"{sid}\{key}"), Some(name));
        }
    }
    found
}

pub(super) fn certificate(found: &Found, most: usize) -> Option<Vec<u8>> {
    let hive = if found.user.is_some() {
        Hive::Users
    } else {
        Hive::Machine
    };
    let mut bytes = hive.bytes(found.detail.as_deref()?, "Blob").ok()??;
    bytes.truncate(most);
    Some(bytes)
}

/// Whether it is one of those that Windows comes with, or in the list that Microsoft signs and that Windows keeps up to date. Its number is among the bytes of that list.
pub(super) fn is_usual(found: &Found) -> bool {
    const LIST: &str = r"SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate";
    if OF_WINDOWS.contains(&found.name.as_str()) {
        return true;
    }
    let digits: Vec<u8> = found
        .name
        .chars()
        .filter_map(|digit| digit.to_digit(16)?.try_into().ok())
        .collect();
    let number: Vec<u8> = digits
        .chunks_exact(2)
        .map(|two| two[0] << 4 | two[1])
        .collect();
    let list = Hive::Machine.bytes(LIST, "EncodedCtl").ok().flatten();
    number.len() == 20
        && list.is_some_and(|list| list.windows(20).any(|part| part == number.as_slice()))
}

pub(super) fn proxies(_root: &Path, people: &[(String, String)]) -> Vec<Found> {
    let mut found = Vec::new();
    let mut all_of = |hive: Hive, key: &str, user: Option<&str>| {
        let text = |name: &str| hive.text(key, name).ok().flatten().unwrap_or_default();
        if hive.number(key, "ProxyEnable").ok().flatten() == Some(1) {
            found.extend(proxy(&text("ProxyServer"), user));
        }
        found.extend(proxy(&text("AutoConfigURL"), user));
    };
    all_of(Hive::Machine, PROXIES, None);
    all_of(Hive::Machine, PROXIES_BY_RULE, None);
    for (sid, name) in people {
        for key in [PROXIES, PROXIES_BY_RULE] {
            all_of(Hive::Users, &format!(r"{sid}\{key}"), Some(name));
        }
    }
    found
}

/// The servers of names written by hand. Those that a network gives are in `DhcpNameServer`.
pub(super) fn servers(_root: &Path) -> Vec<Found> {
    let mut found = Vec::new();
    for key in CONNECTIONS {
        for id in Hive::Machine
            .keys(key)
            .ok()
            .flatten()
            .unwrap_or_default()
            .into_iter()
            .take(MOST)
        {
            let written = Hive::Machine.text(&format!(r"{key}\{id}"), "NameServer");
            if let Ok(Some(written)) = written {
                found.extend(servers_of(&written, &id));
            }
        }
    }
    found
}

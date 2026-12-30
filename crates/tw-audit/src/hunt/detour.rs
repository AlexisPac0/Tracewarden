//! What stands between this machine and the web (TW-NET-032 to TW-NET-035, ADR 0060): what `tw-core` tells when it is new, and what was there before.

use std::path::Path;

use tw_os::certificate;
use tw_os::detour::{self, Found, Looker};
use tw_schema::Trace;
use tw_schema::alert::Severity;

use super::{Kind, Notes, shortened};

/// Most bytes read of a certificate.
const MOST: usize = 64 * 1024;

const TRUSTED: Kind = Kind {
    feature: "TW-NET-032",
    check: "certificate_trusted",
    title: "A certificate that can vouch for any site was added to this machine",
    severity: Severity::Medium,
    why: "Whoever has its key can pass for your bank, and read what goes to it. The browser shows its lock as usual.",
    honest: "An antivirus, a filter of advertising, a company or a school, or a tool for developers put it there. Its name says which, but anyone can take a name.",
    next: "If nobody here knows it, remove it: `tracewarden learn diverted-web` says how.",
};

const PROXY: Kind = Kind {
    feature: "TW-NET-033",
    check: "proxy_set",
    title: "The web goes through another machine",
    severity: Severity::Medium,
    why: "That machine sees where you go, and more if one of its certificates is trusted here.",
    honest: "A company, a school or a tool for privacy asked for it.",
    next: "If nobody here knows it, turn it off in the network settings of the system.",
};

const DNS: Kind = Kind {
    feature: "TW-NET-034",
    check: "dns_set",
    title: "A server that is not well known says where the sites are",
    severity: Severity::Low,
    why: "It can lead you to a false site, under the right name.",
    honest: "You or your provider chose it.",
    next: "If nobody here knows it, put this setting back to automatic.",
};

const SITE: Kind = Kind {
    feature: "TW-NET-035",
    check: "site_diverted",
    title: "A file of this machine sends a site elsewhere, or keeps it away",
    severity: Severity::Medium,
    why: "This is how a thief has you open a false bank, or keeps an antivirus from its updates.",
    honest: "You make a site, and wrote its future address there.",
    next: "Remove the line from the file `hosts`, if nobody here wrote it.",
};

/// Notes what stands there on this machine.
pub(super) fn look(root: &Path, notes: &mut Notes) {
    for found in Looker::default().look(root).found {
        match found.what {
            Trace::CertificateTrusted if !detour::is_usual(&found) => {
                let read =
                    detour::certificate(&found, MOST).and_then(|bytes| certificate::read(&bytes));
                // One that only speaks for itself changes nothing.
                if read.as_ref().is_none_or(|read| read.vouches) {
                    let name = read.map_or_else(|| "unreadable".to_owned(), |read| read.name);
                    notes.sign(&TRUSTED, shown(&name, &found));
                }
            }
            Trace::ProxySet if found.is_suspicious => {
                notes.sign(&PROXY, shown(&found.name, &found))
            }
            Trace::DnsSet if found.is_suspicious => notes.sign(&DNS, shown(&found.name, &found)),
            Trace::SiteDiverted => notes.sign(&SITE, shown(&found.name, &found)),
            _ => {}
        }
    }
}

/// `Lab Root (/etc/pki/ca-trust/source/anchors/lab.pem), for al`
fn shown(name: &str, found: &Found) -> String {
    let mut text = name.to_owned();
    if let Some(detail) = &found.detail {
        text.push_str(&format!(" ({detail})"));
    }
    if let Some(user) = &found.user {
        text.push_str(&format!(", for {user}"));
    }
    shortened(&text)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn what_was_there_before_is_shown() {
        let root = tempfile::tempdir().unwrap();
        let write = |path: &str, text: &str| {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write(
            "etc/pki/ca-trust/source/anchors/lab.pem",
            include_str!("../../../tw-os/src/certificate/root.crt"),
        );
        write(
            "usr/local/share/ca-certificates/local.crt",
            include_str!("../../../tw-os/src/certificate/localhost.crt"),
        );
        write("etc/environment", "https_proxy=http://127.0.0.1:3128\n");
        write("etc/hosts", "203.0.113.7 bank.example.org\n");
        let mut notes = Notes::default();
        look(root.path(), &mut notes);
        let signs: Vec<(&str, usize)> = notes
            .finish()
            .signs
            .iter()
            .map(|sign| (sign.check, sign.found.len()))
            .collect();
        assert_eq!(signs, [("certificate_trusted", 1), ("site_diverted", 1)]);
    }
}

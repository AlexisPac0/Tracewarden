//! What stands between this machine and the sites that it goes to (TW-NET-032 to TW-NET-035, ADR 0060): who can vouch for a site, through whom the web goes, who
//! says where a site is, and the sites whose place was written by hand.
//!
//! Each is a setting that an honest program or a company can change. Whoever steals changes them too: with a certificate of theirs and a proxy, a thief reads all that is
//! encrypted.

#[cfg(unix)]
mod linux;
#[cfg(windows)]
mod windows;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::time::SystemTime;

use tw_schema::Trace;

use crate::pasted::{is_near, place};
#[cfg(unix)]
use linux as system;
#[cfg(windows)]
use windows as system;

/// Something that stands there now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Which kind it is.
    pub what: Trace,
    /// What tells it from any other, as long as it stays the same.
    pub id: String,
    /// The certificate by its file or its number, the proxy, the server of names, or the site.
    pub name: String,
    /// Whose setting it is, when it is not that of the whole machine.
    pub user: Option<String>,
    /// Where it is written, or where it leads.
    pub detail: Option<String>,
    /// Whether it leads elsewhere than people usually choose. Not said of a certificate: see [`is_usual`] and [`crate::certificate`].
    pub is_suspicious: bool,
}

/// What was seen in one look.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// What stands there.
    pub found: Vec<Found>,
    /// The people whose settings could be read: on Windows, those whose session is open.
    pub people: BTreeSet<String>,
}

/// Looks at what stands there, and remembers what takes long to read.
#[derive(Debug, Default)]
pub struct Looker {
    /// The file that says where sites are, as it was, and what was in it. Those that block advertisements have a hundred thousand lines.
    sites: Option<(Stamp, Vec<Found>)>,
}

/// How a file was: its size, and when it was written.
type Stamp = (u64, Option<SystemTime>);

/// Most bytes read of that file.
const MOST_OF_SITES: u64 = 16 * 1024 * 1024;

impl Looker {
    /// What stands there now, on the machine at `root`: `/`, or `C:\`. What cannot be read is not in it.
    #[must_use]
    pub fn look(&mut self, root: &Path) -> Seen {
        let people = system::people();
        let mut found = system::certificates(root, &people);
        found.extend(system::proxies(root, &people));
        found.extend(system::servers(root));
        let file = root.join(system::SITES);
        let stamp = std::fs::metadata(&file)
            .ok()
            .filter(|meta| meta.is_file() && meta.len() <= MOST_OF_SITES)
            .map(|meta| (meta.len(), meta.modified().ok()));
        match (&self.sites, stamp) {
            (Some((before, _)), Some(now)) if *before == now => {}
            (_, Some(now)) => {
                let text = std::fs::read(&file).unwrap_or_default();
                self.sites = Some((now, sites(&String::from_utf8_lossy(&text))));
            }
            (_, None) => self.sites = None,
        }
        found.extend(
            self.sites
                .iter()
                .flat_map(|(_, sites)| sites.iter().cloned()),
        );
        Seen {
            found,
            people: people.into_iter().map(|(_, name)| name).collect(),
        }
    }
}

/// The first bytes of a certificate that was found, as it is kept; `None` if it is gone. At most `most`.
#[must_use]
pub fn certificate(found: &Found, most: usize) -> Option<Vec<u8>> {
    system::certificate(found, most)
}

/// Whether a certificate that was found is one of those that the maker of the system trusts everywhere: a program that adds one of them changes nothing.
#[must_use]
pub fn is_usual(found: &Found) -> bool {
    system::is_usual(found)
}

/// Where makers of protections and of systems are: whoever keeps a machine from them has a reason to.
const PROTECTORS: &[&str] = &[
    "avast.com",
    "avg.com",
    "avira.com",
    "bitdefender.com",
    "clamav.net",
    "definitionupdates.microsoft.com",
    "drweb.com",
    "eset.com",
    "f-secure.com",
    "fedoraproject.org",
    "gdatasoftware.com",
    "kaspersky.com",
    "malwarebytes.com",
    "mcafee.com",
    "norton.com",
    "safebrowsing.googleapis.com",
    "security.debian.org",
    "security.ubuntu.com",
    "sophos.com",
    "symantec.com",
    "trendmicro.com",
    "update.microsoft.com",
    "virustotal.com",
    "windowsupdate.com",
    "windowsupdate.microsoft.com",
];

/// Most sites of one file that are looked at: past that, the rest is more of the same.
const MOST_SITES: usize = 256;

/// The sites that `text`, a file such as `/etc/hosts`, sends to another machine of the Internet, or keeps this one from when they protect it.
fn sites(text: &str) -> Vec<Found> {
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut words = line.split_whitespace();
        let Some(ip) = words.next().and_then(|word| word.parse::<IpAddr>().ok()) else {
            continue;
        };
        for name in words {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            let protects = PROTECTORS.iter().any(|site| {
                let before = name.strip_suffix(site);
                before.is_some_and(|before| before.is_empty() || before.ends_with('.'))
            });
            if !(protects || !is_near(ip) && is_public(&name)) {
                continue;
            }
            found.push(Found {
                what: Trace::SiteDiverted,
                id: format!("site {name} {ip}"),
                detail: Some(format!("{ip} {name}")),
                name,
                user: None,
                is_suspicious: true,
            });
            if found.len() >= MOST_SITES {
                return found;
            }
        }
    }
    found
}

/// Whether `name` is one that anyone can look for on the Internet.
fn is_public(name: &str) -> bool {
    const HOUSE: &[&str] = &[
        ".arpa",
        ".example",
        ".home",
        ".internal",
        ".invalid",
        ".lan",
        ".local",
        ".localdomain",
        ".localhost",
        ".test",
    ];
    name.contains('.') && !HOUSE.iter().any(|end| name.ends_with(end))
}

/// A proxy of `user`, asked for as `asked`: `203.0.113.7:8080`, `http=a:80;https=b:80`, or the address of a file that says which.
fn proxy(asked: &str, user: Option<&str>) -> Option<Found> {
    let asked = asked.trim();
    if asked.is_empty() {
        return None;
    }
    let leads_far = asked
        .split([';', ',', ' '])
        .filter(|one| !one.is_empty())
        .any(|one| {
            let one = one.split_once('=').map_or(one, |(_, address)| address);
            let address = match one.split_once("://") {
                // A file of this machine says where: what is in it is not looked at.
                Some((scheme, _)) if scheme.eq_ignore_ascii_case("file") => return false,
                Some((_, rest)) => rest,
                None => one,
            };
            place([format!("https://{address}").as_str()]).is_some_and(|place| !place.is_near)
        });
    Some(Found {
        what: Trace::ProxySet,
        id: format!("proxy {} {asked}", user.unwrap_or("-")),
        name: asked.to_owned(),
        user: user.map(str::to_owned),
        detail: None,
        is_suspicious: leads_far,
    })
}

/// The servers of names of `on`, written by hand as `asked`: `1.1.1.1, 9.9.9.9`.
fn servers(asked: &str, on: &str) -> Vec<Found> {
    let words = asked.split([' ', ',', ';', '\t']);
    let ips = words.filter_map(|word| {
        // `1.1.1.1#cloudflare-dns.com`, `[2001:db8::7]:53`, `fe80::1%eth0`.
        let word = word.split(['#', '%']).next()?;
        let word = word.trim_start_matches('[').split(']').next()?;
        word.parse::<IpAddr>().ok()
    });
    ips.map(|ip| Found {
        what: Trace::DnsSet,
        id: format!("dns {on} {ip}"),
        name: ip.to_string(),
        user: None,
        detail: None,
        is_suspicious: !is_near(ip) && !is_well_known(ip),
    })
    .collect()
}

/// The servers of names that people choose: those that say who they are, of the providers of France, and of the best known VPNs. By how they begin.
const WELL_KNOWN: &[&str] = &[
    // Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS, Control D, CleanBrowsing, dns0.eu, DNS4EU, Mullvad, DNS.SB, DNS.WATCH.
    "1.1.1.",
    "1.0.0.",
    "2606:4700:4700:",
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860:",
    "9.9.9.",
    "149.112.112.",
    "2620:fe:",
    "208.67.222.",
    "208.67.220.",
    "2620:119:",
    "94.140.14.",
    "94.140.15.",
    "2a10:50c0:",
    "45.90.28.",
    "45.90.30.",
    "2a07:a8c*",
    "76.76.2.",
    "76.76.10.",
    "2606:1a40:",
    "185.228.168.",
    "185.228.169.",
    "2a0d:2a00:",
    "193.110.81.",
    "185.253.5.",
    "2a0f:fc8*",
    "86.54.11.",
    "2a13:1001:",
    "194.242.2.",
    "2a07:e340:",
    "185.222.222.222",
    "45.11.45.11",
    "84.200.69.80",
    "84.200.70.40",
    // French Data Network, Orange, Free, SFR, Bouygues, OVH.
    "80.67.169.",
    "2001:910:800:",
    "80.10.246.",
    "81.253.149.",
    "212.27.40.",
    "2a01:e0c:1:1599:",
    "109.0.66.",
    "194.158.122.",
    "213.186.33.99",
    // Verisign, Comodo, Yandex, 114DNS, AliDNS, DNSPod.
    "64.6.64.6",
    "64.6.65.6",
    "8.26.56.26",
    "8.20.247.20",
    "77.88.8.",
    "114.114.114.114",
    "114.114.115.115",
    "223.5.5.5",
    "223.6.6.6",
    "119.29.29.29",
    // NordVPN, Surfshark.
    "103.86.96.100",
    "103.86.99.100",
    "162.252.172.57",
    "149.154.159.92",
];

fn is_well_known(ip: IpAddr) -> bool {
    let ip = ip.to_canonical().to_string();
    WELL_KNOWN.iter().any(|known| {
        // A whole one, or the start of many.
        let start = known
            .strip_suffix('*')
            .or(known.ends_with(['.', ':']).then_some(known));
        start.map_or(ip == *known, |start| ip.starts_with(start))
    })
}

/// A command that changes one of these settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// What it changes.
    pub what: Trace,
    /// All that there is to know, for a setting that is not looked at: nothing else will say it.
    pub whole: Option<Found>,
}

/// What a program is asked to change there, if it is. `user` is who asks.
#[must_use]
pub fn asked(argv: &[&str], user: Option<&str>) -> Option<Asked> {
    let (exe, words) = argv.split_first()?;
    let name = exe
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(exe)
        .to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    let text = words.join(" ").replace(['"', '\''], "");
    let lower = text.to_ascii_lowercase();
    let has = |all: &[&str]| all.iter().all(|part| lower.contains(part));
    let only = |what: Trace| Some(Asked { what, whole: None });
    let whole = |found: Found| Asked {
        what: found.what,
        whole: Some(found),
    };
    match name {
        // The one of browsers on Linux: `certutil -A -d sql:… -t C,, -n x -i x.pem`. The one of Windows has other options.
        "certutil" if words.contains(&"-A") => {
            let after = |option: &str| {
                words
                    .windows(2)
                    .find(|pair| pair[0] == option)
                    .map(|pair| pair[1])
            };
            let vouches = after("-t")
                .is_some_and(|trust| trust.split(',').next().is_some_and(|web| web.contains('C')));
            let name = after("-n")
                .unwrap_or("without a name")
                .trim_matches(['"', '\'']);
            return vouches.then(|| {
                whole(Found {
                    what: Trace::CertificateTrusted,
                    id: String::new(),
                    name: name.to_owned(),
                    user: user.map(str::to_owned),
                    detail: None,
                    is_suspicious: true,
                })
            });
        }
        "certutil" if has(&["addstore"]) => return only(Trace::CertificateTrusted),
        "certmgr" if has(&["-add"]) => return only(Trace::CertificateTrusted),
        "update-ca-trust" | "update-ca-certificates" | "mkcert" => {
            return only(Trace::CertificateTrusted);
        }
        "trust" if words.first() == Some(&"anchor") && !lower.contains("--remove") => {
            return only(Trace::CertificateTrusted);
        }
        "gsettings" | "dconf" | "kwriteconfig5" | "kwriteconfig6" => {
            return desktop_proxy(name, words, user).map(whole);
        }
        "netsh" if has(&["proxy"]) => return only(Trace::ProxySet),
        "netsh" if has(&["dns"]) => return only(Trace::DnsSet),
        "nmcli" if has(&["dns"]) => return only(Trace::DnsSet),
        // It lasts until the next start, and is in no file.
        "resolvectl" | "systemd-resolve" if words.first() == Some(&"dns") => {
            let on = words.get(1)?;
            let found = servers(&words.get(2..)?.join(" "), on);
            let found = found
                .iter()
                .find(|found| found.is_suspicious)
                .or(found.first())?;
            return Some(whole(found.clone()));
        }
        "wmic" if has(&["setdnsserversearchorder"]) => return only(Trace::DnsSet),
        _ => {}
    }
    if has(&["internet settings"])
        && ["proxyserver", "proxyenable", "autoconfigurl"]
            .iter()
            .any(|value| lower.contains(value))
    {
        return only(Trace::ProxySet);
    }
    if has(&["set-dnsclientserveraddress"]) {
        return only(Trace::DnsSet);
    }
    if has(&["import-certificate"]) && lower.contains("root")
        || has(&["x509store", "root"])
        || has(&["addstore", "root"])
        || has(&["dev-certs", "--trust"])
    {
        return only(Trace::CertificateTrusted);
    }
    // Whoever writes in one of these files, and not who reads it.
    let writes = match name {
        "sed" => words
            .iter()
            .any(|word| word.starts_with("-i") || *word == "--in-place"),
        "sh" | "bash" | "dash" | "zsh" => {
            text.contains('>')
                || [" cp ", " mv ", " tee ", "install "]
                    .iter()
                    .any(|word| lower.contains(word))
        }
        name => WRITERS.contains(&name),
    };
    let place = |folders: &[&str]| folders.iter().any(|folder| lower.contains(folder));
    if !writes {
        return None;
    }
    if place(&[
        "/ca-trust/source/anchors",
        "/ca-certificates",
        "/pki/trust/anchors",
        "/trust-source/anchors",
    ]) {
        return only(Trace::CertificateTrusted);
    }
    if place(&["/etc/hosts", r"\drivers\etc\hosts"]) {
        return only(Trace::SiteDiverted);
    }
    if place(&[
        "/systemd/resolved.conf",
        "/networkmanager/system-connections",
    ]) {
        return only(Trace::DnsSet);
    }
    None
}

/// What writes files for others.
const WRITERS: &[&str] = &[
    "cmd",
    "cp",
    "curl",
    "dd",
    "install",
    "ln",
    "mv",
    "perl",
    "powershell",
    "pwsh",
    "python",
    "python3",
    "tee",
    "wget",
];

/// The proxy that a desktop is told to use: `gsettings set org.gnome.system.proxy autoconfig-url http://…`.
fn desktop_proxy(name: &str, words: &[&str], user: Option<&str>) -> Option<Found> {
    let lower = words.join(" ").to_ascii_lowercase();
    let is_it = match name {
        "gsettings" => words.first() == Some(&"set") && lower.contains("org.gnome.system.proxy"),
        "dconf" => words.first() == Some(&"write") && lower.contains("/system/proxy/"),
        _ => lower.contains("kioslaverc") && lower.contains("proxy settings"),
    };
    let sets = [
        "autoconfig-url",
        "/host",
        " host ",
        "httpproxy",
        "httpsproxy",
        "socksproxy",
        "proxy config script",
    ]
    .iter()
    .any(|key| lower.contains(key));
    if !(is_it && sets) {
        return None;
    }
    // The last one is what it is set to. KDE writes `http://203.0.113.7 8080`.
    let value = words.last()?.trim_matches(['"', '\'', ' ']);
    proxy(value.split(' ').next()?, user)
}

#[cfg(test)]
mod tests;

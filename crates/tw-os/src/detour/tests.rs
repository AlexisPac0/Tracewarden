#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use super::*;

#[test]
fn a_site_that_is_sent_elsewhere_or_kept_away_is_found() {
    let text = "\
127.0.0.1 localhost localhost.localdomain
::1 localhost ip6-localhost # 203.0.113.9 example.net
192.168.1.10 nas nas.example.org
# 203.0.113.7 commented.example.org
203.0.113.7 www.Bank.example.org bank.example.org.
203.0.113.8 server
0.0.0.0 ads.example.net telemetry.microsoft.com notwindowsupdate.com
0.0.0.0 definitionupdates.microsoft.com
127.0.0.1 www.virustotal.com
not a line
";
    let found = sites(text);
    let names: Vec<&str> = found.iter().map(|one| one.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "www.bank.example.org",
            "bank.example.org",
            "definitionupdates.microsoft.com",
            "www.virustotal.com"
        ]
    );
    assert_eq!(
        found[0].detail.as_deref(),
        Some("203.0.113.7 www.bank.example.org")
    );
    assert!(
        found
            .iter()
            .all(|one| one.is_suspicious && one.what == Trace::SiteDiverted)
    );
    let many: String = (0..5000)
        .map(|n| format!("203.0.113.7 a{n}.example.org\n"))
        .collect();
    assert_eq!(sites(&many).len(), MOST_SITES);
}

#[test]
fn a_proxy_is_suspicious_when_it_is_on_the_internet() {
    let is_far = |asked: &str| proxy(asked, None).unwrap().is_suspicious;
    for far in [
        "203.0.113.7:8080",
        "http=203.0.113.7:80;https=203.0.113.7:80",
        "socks=proxy.example.org:1080",
        "http://proxy.example.org/a.pac",
        "127.0.0.1:80;203.0.113.7:80",
    ] {
        assert!(is_far(far), "{far}");
    }
    for near in [
        "127.0.0.1:8888",
        "http://localhost:8118",
        "http=10.0.0.4:3128",
        "proxy:3128",
        "file:///home/al/a.pac",
        "http://wpad.lan/wpad.dat",
    ] {
        assert!(!is_far(near), "{near}");
    }
    assert_eq!(proxy("  ", None), None);
}

#[test]
fn a_server_of_names_that_people_choose_is_not_suspicious() {
    let of = |asked: &str| -> Vec<(String, bool)> {
        let found = servers(asked, "x");
        found
            .into_iter()
            .map(|one| (one.name, one.is_suspicious))
            .collect()
    };
    let expected = [
        ("1.1.1.1", false),
        ("9.9.9.9", false),
        ("203.0.113.7", true),
        ("192.168.1.1", false),
    ];
    let expected: Vec<(String, bool)> = expected.map(|(ip, is)| (ip.to_owned(), is)).to_vec();
    assert_eq!(
        of("1.1.1.1#cloudflare-dns.com 9.9.9.9;203.0.113.7,192.168.1.1"),
        expected
    );
    assert_eq!(
        of("[2606:4700:4700::1111]:53"),
        [("2606:4700:4700::1111".to_owned(), false)]
    );
    assert_eq!(
        of("2001:db8::7 fe80::1%eth0"),
        [
            ("2001:db8::7".to_owned(), true),
            ("fe80::1".to_owned(), false)
        ]
    );
    // The start of another one is not enough.
    assert_eq!(
        of("8.8.8.88 2a07:a8c1::1"),
        [
            ("8.8.8.88".to_owned(), true),
            ("2a07:a8c1::1".to_owned(), false)
        ]
    );
    assert_eq!(of("auto"), []);
}

fn change(line: &str) -> Option<Trace> {
    let words: Vec<&str> = line.split(' ').collect();
    asked(&words, None).map(|asked| asked.what)
}

#[test]
fn a_command_that_changes_one_of_them_is_known() {
    use Trace::{CertificateTrusted, DnsSet, ProxySet, SiteDiverted};
    for (line, what) in [
        (
            "certutil.exe -addstore -f Root C:\\x\\a.cer",
            CertificateTrusted,
        ),
        (
            r"C:\Windows\System32\certutil.exe -user -addstore root a.cer",
            CertificateTrusted,
        ),
        (
            "powershell Import-Certificate -FilePath a.cer -CertStoreLocation Cert:\\CurrentUser\\Root",
            CertificateTrusted,
        ),
        (
            "cp a.crt /etc/pki/ca-trust/source/anchors/",
            CertificateTrusted,
        ),
        ("update-ca-trust", CertificateTrusted),
        ("trust anchor --store a.crt", CertificateTrusted),
        (
            "bash -c curl https://example.com/a > /usr/local/share/ca-certificates/a.crt",
            CertificateTrusted,
        ),
        (
            r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings /v ProxyServer /d 203.0.113.7:80 /f",
            ProxySet,
        ),
        ("netsh winhttp set proxy 203.0.113.7:80", ProxySet),
        (
            "netsh interface ip set dns name=Ethernet static 203.0.113.7",
            DnsSet,
        ),
        (
            "powershell Set-DnsClientServerAddress -InterfaceIndex 3 -ServerAddresses 203.0.113.7",
            DnsSet,
        ),
        ("nmcli connection modify Wi-Fi ipv4.dns 203.0.113.7", DnsSet),
        ("tee -a /etc/hosts", SiteDiverted),
        ("sed -i s/a/b/ /etc/hosts", SiteDiverted),
        (
            "cmd.exe /c echo 203.0.113.7 a.example.org >> C:\\Windows\\System32\\drivers\\etc\\hosts",
            SiteDiverted,
        ),
    ] {
        assert_eq!(change(line), Some(what), "{line}");
    }
    for line in [
        "certutil.exe -hashfile a.iso",
        "certutil -L -d sql:/home/al/.pki/nssdb",
        "cat /etc/hosts",
        "grep x /etc/hosts",
        "sed s/a/b/ /etc/hosts",
        "bash -c cat /etc/hosts",
        "trust list",
        "trust extract --filter=ca-anchors --overwrite /etc/pki/ca-trust/extracted",
        "gsettings get org.gnome.system.proxy mode",
        "resolvectl status",
        "netsh wlan show profiles",
        "",
    ] {
        assert_eq!(change(line), None, "{line}");
    }
}

#[test]
fn a_command_whose_effect_is_not_looked_at_says_it_all() {
    let whole = |words: &[&str]| asked(words, Some("al")).unwrap().whole.unwrap();
    let set = "org.gnome.system.proxy";
    let found = whole(&[
        "/usr/bin/gsettings",
        "set",
        set,
        "autoconfig-url",
        "'http://203.0.113.7/a.pac'",
    ]);
    assert_eq!(
        (found.what, found.name.as_str(), found.is_suspicious),
        (Trace::ProxySet, "http://203.0.113.7/a.pac", true)
    );
    assert_eq!(found.user.as_deref(), Some("al"));
    let found = whole(&[
        "gsettings",
        "set",
        "org.gnome.system.proxy.http",
        "host",
        "127.0.0.1",
    ]);
    assert!(!found.is_suspicious);
    let found = whole(&[
        "dconf",
        "write",
        "/system/proxy/https/host",
        "'proxy.example.org'",
    ]);
    assert!(found.is_suspicious);
    let kde = [
        "kwriteconfig6",
        "--file",
        "kioslaverc",
        "--group",
        "Proxy Settings",
        "--key",
        "httpProxy",
        "http://203.0.113.7 8080",
    ];
    assert_eq!(whole(&kde).name, "http://203.0.113.7");
    assert_eq!(
        asked(&["gsettings", "set", set, "mode", "none"], None),
        None
    );

    let nss = [
        "certutil",
        "-A",
        "-d",
        "sql:/home/al/.pki/nssdb",
        "-t",
        "C,,",
        "-n",
        "Lab Root",
        "-i",
        "a.pem",
    ];
    let found = whole(&nss);
    assert_eq!(
        (found.what, found.name.as_str()),
        (Trace::CertificateTrusted, "Lab Root")
    );
    let mail = [
        "certutil", "-A", "-d", "sql:x", "-t", ",P,", "-n", "someone", "-i", "a.pem",
    ];
    assert_eq!(asked(&mail, None), None);

    let found = whole(&["resolvectl", "dns", "eth0", "192.168.1.1", "203.0.113.7"]);
    assert_eq!(
        (found.name.as_str(), found.is_suspicious),
        ("203.0.113.7", true)
    );
}

#[cfg(unix)]
#[test]
fn what_is_on_a_machine_is_found() {
    use std::fs;

    let root = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &str| {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let mut looker = Looker::default();
    assert_eq!(looker.look(root.path()), Seen::default());
    let pem = include_str!("../certificate/root.crt");
    write("etc/pki/ca-trust/source/anchors/lab.pem", pem);
    write(
        "etc/pki/ca-trust/source/README",
        "Put -- certificates here.",
    );
    write("usr/local/share/ca-certificates/house/same.crt", pem);
    write(
        "etc/environment",
        "LANG=fr_FR.UTF-8\nhttps_proxy=\"http://203.0.113.7:3128\"\nHTTPS_PROXY=http://203.0.113.7:3128\n",
    );
    write(
        "etc/systemd/resolved.conf",
        "[Resolve]\n#DNS=9.9.9.9\nDNS=203.0.113.7\n",
    );
    write(
        "etc/NetworkManager/system-connections/Wi-Fi.nmconnection",
        "[ipv4]\ndns=1.1.1.1;\nmethod=auto\n",
    );
    write("etc/hosts", "203.0.113.7 bank.example.org\n");
    let found = looker.look(root.path()).found;
    let said: Vec<(Trace, bool)> = found
        .iter()
        .map(|one| (one.what, one.is_suspicious))
        .collect();
    use Trace::{CertificateTrusted, DnsSet, ProxySet, SiteDiverted};
    assert_eq!(
        said,
        [
            (CertificateTrusted, false),
            (CertificateTrusted, false),
            (ProxySet, true),
            (DnsSet, true),
            (DnsSet, false),
            (SiteDiverted, true)
        ]
    );
    // The same one in two places is one.
    assert_eq!(found[0].id, found[1].id);
    let bytes = certificate(&found[0], 3072).unwrap();
    assert_eq!(crate::certificate::read(&bytes).unwrap().name, "Lab Root");
    assert_eq!(certificate(&found[0], 100).unwrap().len(), 100);
    // Nothing changed: what is remembered is given again.
    assert_eq!(looker.look(root.path()).found, found);
    write("etc/hosts", "127.0.0.1 localhost\n");
    assert_eq!(looker.look(root.path()).found.len(), found.len() - 1);
}

#[cfg(windows)]
#[test]
fn what_is_on_this_machine_is_found() {
    let found = Looker::default().look(Path::new(r"C:\")).found;
    let mut certificates = found
        .iter()
        .filter(|one| one.what == Trace::CertificateTrusted);
    let microsoft = certificates.any(|one| {
        certificate(one, 3072)
            .and_then(|bytes| crate::certificate::read(&bytes))
            .is_some_and(|read| read.name.starts_with("Microsoft Root") && read.vouches)
    });
    assert!(microsoft, "every Windows has those of Microsoft: {found:?}");
    let usual = found
        .iter()
        .filter(|one| one.what == Trace::CertificateTrusted && is_usual(one));
    assert!(usual.count() > 3);
    let mut other = found[0].clone();
    other.name = "0123456789ABCDEF0123456789ABCDEF01234567".to_owned();
    assert!(!is_usual(&other));
    other.name = String::new();
    assert!(!is_usual(&other));
}

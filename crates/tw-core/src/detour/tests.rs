#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_schema::{Argv, Hostname, Process, ProcessTarget, Start, Timestamp};

use super::*;

const ROOT: &str = include_str!("../../../tw-os/src/certificate/root.crt");
const LOCAL: &str = include_str!("../../../tw-os/src/certificate/localhost.crt");

fn event(source: &str, body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new(source).unwrap(),
        action: Action::new("x").unwrap(),
        body,
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn started(source: &str, line: &str) -> Event {
    let argv: Vec<&str> = line.split(' ').collect();
    let body = Body::Act {
        actor: Process {
            pid: 7,
            ppid: Some(6),
            uid: 1000,
            exe: FilePath::new("/usr/bin/bash").unwrap(),
        },
        target: Target::Process(ProcessTarget {
            exe: FilePath::new("/usr/bin/x").unwrap(),
            argv: Argv::truncating(argv),
            start: Start::default(),
        }),
    };
    event(source, body)
}

fn seen(what: Trace, name: &str, command: Option<&str>) -> Event {
    let change = SystemChange {
        what,
        name: Some(SystemName::truncating(name)),
        exe: None,
        pid: None,
        command: command.map(CommandLine::truncating),
        user: None,
        is_suspicious: true,
    };
    event(SEEN, Body::System(change))
}

fn change(event: &Event) -> &SystemChange {
    match &event.body {
        Body::System(change) => change,
        other => panic!("{other:?}"),
    }
}

fn text<const MAX: usize>(text: Option<&tw_schema::CutText<MAX>>) -> &str {
    text.map_or("", |text| text.text().as_str().unwrap())
}

#[test]
fn a_certificate_gets_its_name_and_who_added_it() {
    let parser = Parser::default();
    let now = Instant::now();
    let command = started("tw-core.windows", "certutil.exe -addstore Root a.cer");
    assert_eq!(parser.hear(&command, now), None);
    let bytes = base64::encode(ROOT.as_bytes());
    let mut event = seen(Trace::CertificateTrusted, "/x/lab.pem", Some(&bytes));
    parser.complete(&mut event, now + Duration::from_secs(9));
    let told = change(&event);
    assert_eq!(text(told.name.as_ref()), "Lab Root");
    assert_eq!(
        text(told.command.as_ref()),
        "certutil.exe -addstore Root a.cer"
    );
    assert_eq!(told.exe.as_ref().unwrap().as_str(), "/usr/bin/bash");
    assert!(told.is_suspicious);
    assert_eq!(event.caused_by, Some(command.id));

    // On Linux, whoever put the file there comes before whoever has it taken into account.
    let copy = "cp lab.pem /etc/pki/ca-trust/source/anchors/";
    let _ = parser.hear(&started("ebpf.exec", copy), now);
    let _ = parser.hear(&started("ebpf.exec", "update-ca-trust"), now);
    let place = "/etc/pki/ca-trust/source/anchors/lab.pem";
    let mut event = seen(Trace::CertificateTrusted, place, Some(&bytes));
    parser.complete(&mut event, now);
    assert_eq!(text(change(&event).command.as_ref()), copy);

    // Much later, nobody is known. One that only speaks for itself is nothing.
    let bytes = base64::encode(LOCAL.as_bytes());
    let mut event = seen(Trace::CertificateTrusted, "/x/local.pem", Some(&bytes));
    parser.complete(&mut event, now + SAME);
    let told = change(&event);
    assert_eq!(text(told.name.as_ref()), "localhost");
    assert_eq!(text(told.command.as_ref()), "/x/local.pem");
    assert!(!told.is_suspicious && told.exe.is_none() && event.caused_by.is_none());

    // Whatever it is, it is told.
    for odd in [None, Some("!"), Some("AAAA")] {
        let mut event = seen(Trace::CertificateTrusted, "/x/odd", odd);
        parser.complete(&mut event, now + SAME);
        let told = change(&event);
        assert_eq!(
            (text(told.name.as_ref()), told.is_suspicious),
            ("/x/odd", true)
        );
    }
    // One of those that the maker of the system trusts.
    let bytes = base64::encode(ROOT.as_bytes());
    let mut event = seen(Trace::CertificateTrusted, "/x/usual", Some(&bytes));
    if let Body::System(change) = &mut event.body {
        change.is_suspicious = false;
    }
    parser.complete(&mut event, now + SAME);
    assert!(!change(&event).is_suspicious);
}

#[test]
fn the_other_settings_get_who_changed_them() {
    let parser = Parser::default();
    let now = Instant::now();
    let _ = parser.hear(&started("ebpf.exec", "tee -a /etc/hosts"), now);
    let _ = parser.hear(
        &started("ebpf.exec", "nmcli c modify x ipv4.dns 203.0.113.7"),
        now,
    );
    let mut site = seen(
        Trace::SiteDiverted,
        "a.example.org",
        Some("203.0.113.7 a.example.org"),
    );
    parser.complete(&mut site, now);
    assert_eq!(
        text(change(&site).command.as_ref()),
        "203.0.113.7 a.example.org"
    );
    assert!(change(&site).exe.is_some() && site.caused_by.is_some());
    let mut dns = seen(Trace::DnsSet, "203.0.113.7", None);
    parser.complete(&mut dns, now);
    assert_eq!(
        text(change(&dns).command.as_ref()),
        "nmcli c modify x ipv4.dns 203.0.113.7"
    );
    let settings =
        r"reg add HKCU\x\Internet_Settings\Internet Settings /v ProxyServer /d 203.0.113.7:80";
    let _ = parser.hear(&started("tw-core.windows", settings), now);
    let mut proxy = seen(Trace::ProxySet, "203.0.113.7:80", None);
    parser.complete(&mut proxy, now);
    assert_eq!(text(change(&proxy).command.as_ref()), settings);
    // Another one, that something else set.
    let mut other = seen(Trace::ProxySet, "http://203.0.113.7/a.pac", None);
    parser.complete(&mut other, now);
    assert!(change(&other).command.is_none() && other.caused_by.is_none());
}

#[test]
fn a_command_that_nobody_else_sees_is_told() {
    let parser = Parser::default();
    let now = Instant::now();
    let line = "gsettings set org.gnome.system.proxy autoconfig-url http://203.0.113.7/a.pac";
    let command = started("ebpf.exec", line);
    let told = parser.hear(&command, now).unwrap();
    assert_eq!(told.caused_by, Some(command.id));
    let change = change(&told);
    assert_eq!((change.what, change.is_suspicious), (Trace::ProxySet, true));
    assert_eq!(text(change.name.as_ref()), "http://203.0.113.7/a.pac");
    assert_eq!(text(change.command.as_ref()), line);
    assert_eq!(parser.hear(&started("other", line), now), None);
    assert_eq!(parser.hear(&started("ebpf.exec", "ls"), now), None);
}

#[test]
fn what_is_remembered_does_not_grow() {
    let parser = Parser::default();
    for _ in 0..100 {
        let _ = parser.hear(&started("ebpf.exec", "tee -a /etc/hosts"), Instant::now());
    }
    assert_eq!(parser.0.lock().unwrap().len(), MOST);
}

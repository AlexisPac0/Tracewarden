//! Matching events against rules: exact bytes, absent fields that never match and never
//! exclude, CIDR blocks, path prefixes that cannot be bypassed, and heartbeats ignored.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use tw_engine::Rule;
use tw_schema::{
    Action, Argv, AuthenticationTarget, Body, ConnectionTarget, Container, ContainerId, Event,
    EventId, FilePath, FileTarget, Hostname, Keyword, Outcome, Process, ProcessTarget, Protocol,
    Remote, Source, Start, Target, Timestamp, UserName,
};

fn fixture() -> Rule {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/rules/identity/TW-IDN-901.toml");
    Rule::from_toml(&path, &std::fs::read(&path).unwrap()).unwrap()
}

/// A rule of `category` made of `blocks` (`[[match]]` and `[[except]]` tables).
fn rule(category: &str, blocks: &str) -> Rule {
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"TW-IDN-902\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\ncategory = \"{category}\"\n{blocks}\n"
    );
    Rule::from_toml(Path::new("TW-IDN-902.toml"), text.as_bytes()).unwrap()
}

fn one(category: &str, field: &str, operator: &str) -> Rule {
    rule(
        category,
        &format!("[[match]]\nfield = \"{field}\"\n{operator}"),
    )
}

fn sshd() -> Process {
    Process {
        pid: 812,
        ppid: None,
        uid: 0,
        exe: FilePath::new("/usr/sbin/sshd").unwrap(),
    }
}

fn event(source: &str, body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::from_unix_nanos(1_796_485_862_481_123_456).unwrap(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new(source).unwrap(),
        action: Action::new("login").unwrap(),
        body,
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

/// An authentication attempt with every optional field left out.
fn attempt(outcome: Outcome, user: &[u8], ip: Option<&str>) -> AuthenticationTarget {
    AuthenticationTarget {
        service: Keyword::new("sshd").unwrap(),
        outcome,
        user: UserName::new(user).unwrap(),
        method: None,
        source: ip.map(|ip| Remote::new(ip.parse().unwrap(), Some(51234))),
    }
}

fn login(target: AuthenticationTarget) -> Event {
    event(
        "tw-core.auth",
        Body::Act {
            actor: sshd(),
            target: Target::Authentication(target),
        },
    )
}

fn failure(user: &[u8], ip: Option<&str>) -> Event {
    login(attempt(Outcome::Failure, user, ip))
}

fn exec(source: &str, actor_exe: &str) -> Event {
    let actor = Process {
        exe: FilePath::new(actor_exe).unwrap(),
        ..sshd()
    };
    let target = ProcessTarget {
        exe: FilePath::new("/bin/sh").unwrap(),
        argv: Argv::truncating(["sh"]),
        start: Start::default(),
    };
    event(
        source,
        Body::Act {
            actor,
            target: Target::Process(target),
        },
    )
}

#[test]
fn the_fixture_fires_on_a_remote_root_failure_only() {
    let rule = fixture();
    assert!(rule.matches(&failure(b"root", Some("203.0.113.7"))));
    assert!(rule.matches(&failure(b"root", Some("2001:db8::1"))));
    let success = login(attempt(Outcome::Success, b"root", Some("203.0.113.7")));
    assert!(!rule.matches(&success));
    assert!(!rule.matches(&failure(b"rooty", Some("203.0.113.7"))));
    assert!(!rule.matches(&failure(b"Root", Some("203.0.113.7"))));
    assert!(!rule.matches(&failure(b"root", None)), "local: no source");
    assert!(
        !rule.matches(&failure(b"root", Some("10.1.2.3"))),
        "excepted"
    );
    assert!(
        !rule.matches(&failure(b"root", Some("fd00::1"))),
        "excepted"
    );
    assert!(
        !rule.matches(&exec("ebpf.exec", "/usr/sbin/sshd")),
        "other category"
    );
}

#[test]
fn usernames_are_compared_byte_for_byte() {
    let root = one("authentication", "target.user", "equals = \"root\"");
    assert!(root.matches(&failure(b"root", None)));
    assert!(!root.matches(&failure(b"root\xff", None)));
    assert!(!root.matches(&failure(b"\xffroot", None)));
    assert!(!root.matches(&failure(b"root ", None)));
    let admins = one("authentication", "target.user", "prefix = \"adm\"");
    assert!(admins.matches(&failure(b"admin", None)));
    assert!(
        admins.matches(&failure(b"adm\xff\xfe", None)),
        "a prefix of raw bytes"
    );
    assert!(!admins.matches(&failure(b"ad", None)));
    assert!(!admins.matches(&failure(b"xadm", None)));
    let many = one("authentication", "target.user", "in = [\"oracle\", \"pi\"]");
    assert!(many.matches(&failure(b"pi", None)));
    assert!(!many.matches(&failure(b"p", None)));
}

#[test]
fn an_absent_field_never_matches() {
    let password = one("authentication", "target.method", "equals = \"password\"");
    assert!(!password.matches(&failure(b"root", None)), "no method");
    let mut with_method = attempt(Outcome::Failure, b"root", None);
    with_method.method = Some(Keyword::new("password").unwrap());
    assert!(password.matches(&login(with_method)));

    let lan = one(
        "authentication",
        "target.source_ip",
        "cidr = [\"0.0.0.0/0\"]",
    );
    assert!(!lan.matches(&failure(b"root", None)));
    let port = one("authentication", "target.source_port", "in = [22, 51234]");
    assert!(port.matches(&failure(b"root", Some("203.0.113.7"))));
    assert!(!port.matches(&failure(b"root", None)));
}

#[test]
fn an_absent_field_never_excludes() {
    // Exceptions must stay narrow: a value that is not there cannot silence a detection.
    let rule = rule(
        "authentication",
        "[[match]]\nfield = \"target.user\"\nequals = \"root\"\n\
         [[except]]\nfield = \"target.source_ip\"\ncidr = [\"10.0.0.0/8\"]\n\
         [[except]]\nfield = \"target.method\"\nequals = \"publickey\"",
    );
    assert!(rule.matches(&failure(b"root", None)));
    assert!(rule.matches(&failure(b"root", Some("203.0.113.7"))));
    assert!(!rule.matches(&failure(b"root", Some("10.0.0.1"))));
    let mut publickey = attempt(Outcome::Failure, b"root", Some("203.0.113.7"));
    publickey.method = Some(Keyword::new("publickey").unwrap());
    assert!(!rule.matches(&login(publickey)));
}

#[test]
fn present_tests_whether_a_field_is_there() {
    let local = one("authentication", "target.source_ip", "present = false");
    assert!(local.matches(&failure(b"root", None)));
    assert!(!local.matches(&failure(b"root", Some("203.0.113.7"))));
    let in_container = one("process", "container.id", "present = true");
    let mut event = exec("ebpf.exec", "/bin/bash");
    assert!(!in_container.matches(&event));
    event.container = Some(Container {
        id: ContainerId::new("c0ffee").unwrap(),
    });
    assert!(in_container.matches(&event));
}

#[test]
fn cidr_blocks_match_their_own_family_only() {
    let v4 = one(
        "authentication",
        "target.source_ip",
        "cidr = [\"0.0.0.0/0\"]",
    );
    assert!(v4.matches(&failure(b"a", Some("203.0.113.7"))));
    assert!(!v4.matches(&failure(b"a", Some("2001:db8::1"))));
    let v6 = one("authentication", "target.source_ip", "cidr = [\"::/0\"]");
    assert!(v6.matches(&failure(b"a", Some("2001:db8::1"))));
    assert!(!v6.matches(&failure(b"a", Some("203.0.113.7"))));
    // A mapped address in an event is stored as IPv4, so an IPv4 block covers it.
    let lan = one(
        "authentication",
        "target.source_ip",
        "cidr = [\"10.0.0.0/8\"]",
    );
    assert!(lan.matches(&failure(b"a", Some("::ffff:10.9.8.7"))));
    let host = one(
        "authentication",
        "target.source_ip",
        "equals = \"10.9.8.7\"",
    );
    assert!(host.matches(&failure(b"a", Some("::ffff:10.9.8.7"))));
}

#[test]
fn an_attacker_chosen_name_cannot_slip_under_an_exception() {
    // The attacker picks the username: with `except target.user prefix "svc_"`, trying
    // "svc_root" would avoid detection. Such a rule is refused when it is loaded.
    let blocks = "[[match]]\nfield = \"target.outcome\"\nequals = \"failure\"\n\n\
                  [[except]]\nfield = \"target.user\"\n";
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"TW-IDN-902\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\ncategory = \"authentication\"\n\
         {blocks}prefix = \"svc_\"\n"
    );
    assert!(Rule::from_toml(Path::new("TW-IDN-902.toml"), text.as_bytes()).is_err());
    // An exact exception excludes only the account it names.
    let exact = rule("authentication", &format!("{blocks}in = [\"svc_backup\"]"));
    assert!(!exact.matches(&failure(b"svc_backup", Some("203.0.113.7"))));
    assert!(exact.matches(&failure(b"svc_root", Some("203.0.113.7"))));
    assert!(exact.matches(&failure(b"svc_backup2", Some("203.0.113.7"))));
}

#[test]
fn a_path_prefix_cannot_be_bypassed_by_a_longer_name() {
    let rule = rule(
        "process",
        "[[match]]\nfield = \"actor.uid\"\nequals = 0\n\
         [[except]]\nfield = \"actor.exe\"\nprefix = \"/usr/bin/\"",
    );
    assert!(!rule.matches(&exec("ebpf.exec", "/usr/bin/ssh")));
    assert!(rule.matches(&exec("ebpf.exec", "/usr/bin-evil/payload")));
    assert!(rule.matches(&exec("ebpf.exec", "/usr/binary")));
}

#[test]
fn a_path_prefix_never_excludes_a_path_that_is_not_canonical() {
    // `/usr/bin/../../tmp/x` starts with `/usr/bin/` but is not in it: until sensors send
    // resolved paths, an exception never trusts a path it cannot read plainly.
    let rule = rule(
        "process",
        "[[match]]\nfield = \"actor.uid\"\nequals = 0\n\
         [[except]]\nfield = \"actor.exe\"\nprefix = \"/usr/bin/\"",
    );
    for path in [
        "/usr/bin/../../tmp/x",
        "/usr/bin/./../sbin/x",
        "/usr/bin//x",
        "/usr/bin/x/..",
        "/usr/bin/",
    ] {
        assert!(rule.matches(&exec("ebpf.exec", path)), "{path}");
    }
    assert!(!rule.matches(&exec("ebpf.exec", "/usr/bin/x.d/..x")));
    // In [[match]], the prefix is compared as it is: a detection is never lost this way.
    let tmp = one("process", "actor.exe", "prefix = \"/tmp/\"");
    assert!(tmp.matches(&exec("ebpf.exec", "/tmp/./x")));
    assert!(tmp.matches(&exec("ebpf.exec", "/tmp/../tmp/x")));
}

#[test]
fn integers_and_keywords_match_exactly() {
    let root = one("process", "actor.uid", "in = [0, 1000]");
    assert!(root.matches(&exec("ebpf.exec", "/bin/bash")));
    let other = one("process", "actor.uid", "equals = 1");
    assert!(!other.matches(&exec("ebpf.exec", "/bin/bash")));
    let ppid = one("process", "actor.ppid", "equals = 0");
    assert!(
        !ppid.matches(&exec("ebpf.exec", "/bin/bash")),
        "ppid is absent"
    );
    let sshd_rule = one("authentication", "target.service", "equals = \"sshd\"");
    assert!(sshd_rule.matches(&failure(b"a", None)));
    let sudo = one("authentication", "target.service", "equals = \"sudo\"");
    assert!(!sudo.matches(&failure(b"a", None)));
    let shells = one("process", "target.exe", "equals = \"/bin/sh\"");
    assert!(shells.matches(&exec("ebpf.exec", "/bin/bash")));
    let file = FileTarget {
        path: FilePath::new("/etc/shadow").unwrap(),
        secret: None,
        scrambled: false,
        script: None,
        assistant: None,
    };
    let read = event(
        "ebpf.file",
        Body::Act {
            actor: sshd(),
            target: Target::File(file),
        },
    );
    let shadow = one("file", "target.path", "prefix = \"/etc/\"");
    assert!(shadow.matches(&read));
    assert!(!shells.matches(&read), "other category");
}

#[test]
fn a_rule_reads_only_its_own_category() {
    // Fields every category has, such as the actor, do not make a rule read other events.
    let root = one("process", "actor.uid", "equals = 0");
    assert!(root.matches(&exec("ebpf.exec", "/usr/sbin/sshd")));
    assert!(
        !root.matches(&failure(b"root", None)),
        "an authentication event by uid 0"
    );
}

#[test]
fn events_from_the_sensor_itself_are_never_matched() {
    let root = one("process", "actor.uid", "equals = 0");
    assert!(root.matches(&exec("ebpf.exec", "/bin/bash")));
    assert!(!root.matches(&exec("tw-sensor.heartbeat", "/bin/bash")));
    assert!(!root.matches(&exec("tw-sensor.anything", "/bin/bash")));
    assert!(root.matches(&exec("tw-sensorx", "/bin/bash")));
}

/// `text` as a TOML basic string, every character escaped (`\UXXXXXXXX`), so control and
/// bidirectional characters reach the rule unchanged.
fn toml_string(text: &str) -> String {
    let escaped: String = text
        .chars()
        .map(|c| format!("\\U{:08X}", u32::from(c)))
        .collect();
    format!("\"{escaped}\"")
}

/// A username made of the first `keep` bytes of `value`, then `extra`: often equal to `value`,
/// often a prefix of it or longer than it, and not always UTF-8.
fn name_near(value: &str, keep: usize, extra: Vec<u8>) -> Vec<u8> {
    let mut name: Vec<u8> = value.bytes().take(keep).collect();
    name.extend(extra);
    name
}

proptest! {
    #[test]
    fn in_is_equals_of_any_item(a in "[ab]{0,2}", b in "[ab]{0,2}", user in "[ab]{0,2}") {
        let (a, b) = (toml_string(&a), toml_string(&b));
        let both = one("authentication", "target.user", &format!("in = [{a}, {b}]"));
        let first = one("authentication", "target.user", &format!("equals = {a}"));
        let second = one("authentication", "target.user", &format!("equals = {b}"));
        let event = failure(user.as_bytes(), None);
        prop_assert_eq!(both.matches(&event), first.matches(&event) || second.matches(&event));
    }

    #[test]
    fn equals_and_prefix_agree_with_bytes(
        value in "[aé\u{1b}\u{202e}]{0,3}",
        keep in 0usize..12,
        extra in proptest::collection::vec(any::<u8>(), 0..3),
    ) {
        let user = name_near(&value, keep, extra);
        let event = failure(&user, None);
        let text = toml_string(&value);
        let equals = one("authentication", "target.user", &format!("equals = {text}"));
        prop_assert_eq!(equals.matches(&event), user == value.as_bytes());
        let prefix = one("authentication", "target.user", &format!("prefix = {text}"));
        prop_assert_eq!(prefix.matches(&event), user.starts_with(value.as_bytes()));
    }

    #[test]
    fn cidr_agrees_with_a_mask(network in any::<u128>(), len in 0u32..=128, ip in any::<u128>()) {
        let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
        let network = Ipv6Addr::from(network & mask);
        prop_assume!(len < 96 || network.to_ipv4_mapped().is_none());
        // Some addresses share the network's prefix, the rest are random.
        let ip = if ip % 2 == 0 { u128::from(network) | (ip & !mask) } else { ip };
        let ip = IpAddr::V6(Ipv6Addr::from(ip));
        prop_assume!(ip.to_canonical() == ip);
        let rule = one("authentication", "target.source_ip", &format!("cidr = [\"{network}/{len}\"]"));
        let event = failure(b"a", Some(&ip.to_string()));
        prop_assert_eq!(rule.matches(&event), (u128::from(network) ^ ip_bits(ip)) & mask == 0);
    }

    #[test]
    fn ipv4_cidr_agrees_with_a_mask(network in any::<u32>(), len in 0u32..=32, ip in any::<u32>()) {
        let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
        let network = Ipv4Addr::from(network & mask);
        let ip = if ip % 2 == 0 { u32::from(network) | (ip & !mask) } else { ip };
        let rule = one("authentication", "target.source_ip", &format!("cidr = [\"{network}/{len}\"]"));
        let event = failure(b"a", Some(&Ipv4Addr::from(ip).to_string()));
        prop_assert_eq!(rule.matches(&event), (u32::from(network) ^ ip) & mask == 0);
    }
}

fn ip_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V6(ip) => u128::from(ip),
        IpAddr::V4(ip) => u128::from(ip.to_ipv6_mapped()),
    }
}

#[test]
fn under_is_a_path_and_what_is_in_it() {
    let rule = one(
        "process",
        "actor.exe",
        "under = [\"/tmp\", \"/usr/bin/nc\"]",
    );
    for (path, expected) in [
        ("/tmp/x", true),
        ("/tmp/a/b", true),
        ("/tmp", true),
        ("/usr/bin/nc", true),
        ("/usr/bin/ncat", false),
        ("/tmpfs/x", false),
        ("/var/tmp/x", false),
    ] {
        assert_eq!(rule.matches(&exec("ebpf.exec", path)), expected, "{path}");
    }
}

#[test]
fn a_star_stands_for_any_home_and_for_nothing_else() {
    for condition in [
        "under = \"/home/*/.config\"",
        "prefix = \"/home/*/.config/\"",
        "in = [\"/home/*/.config/x/agent\"]",
    ] {
        let rule = one("process", "actor.exe", condition);
        for (path, expected) in [
            ("/home/al/.config/x/agent", true),
            // Where Fedora Silverblue keeps them.
            ("/var/home/al/.config/x/agent", true),
            ("/home/al/dev/.config/x/agent", false),
            ("/home/.config/x/agent", false),
            ("/srv/home/al/.config/x/agent", false),
            ("/home/Al/.CONFIG/x/agent", false),
        ] {
            let event = exec("ebpf.exec", path);
            assert_eq!(rule.matches(&event), expected, "{condition} {path}");
        }
    }
    for refused in ["/home/*", "/home/a*/x", "/home/*/*/x", "/opt/*/x", "/usr/*"] {
        let text = format!(
            "format = \"tw.rule/1\"\nid = \"TW-IDN-902\"\ntitle = \"t\"\nseverity = \"low\"\nattack = [\"T1110\"]\n\
             learn = \"ssh-bruteforce\"\ncategory = \"process\"\n[[match]]\nfield = \"actor.exe\"\nunder = \"{refused}\"\n"
        );
        let error = Rule::from_toml(Path::new("TW-IDN-902.toml"), text.as_bytes()).unwrap_err();
        assert!(
            error.to_string().contains("only stands for a user"),
            "{error}"
        );
    }
}

#[test]
fn a_connection_is_matched_by_what_really_runs_and_where_it_goes() {
    let goes = |program: &str, ip: &str, is_new: bool| {
        event(
            "ebpf.connect",
            Body::Act {
                actor: Process {
                    exe: FilePath::new("/usr/bin/python3.14").unwrap(),
                    ..sshd()
                },
                target: Target::Connection(ConnectionTarget {
                    protocol: Protocol::Tcp,
                    program: FilePath::new(program).unwrap(),
                    ip: ip.parse().unwrap(),
                    port: 4444,
                    is_new,
                }),
            },
        )
    };
    let rule = rule(
        "connection",
        "[[match]]\nfield = \"target.program\"\nunder = \"/home/*/.config\"\n\
         [[match]]\nfield = \"target.new\"\npresent = true\n\
         [[match]]\nfield = \"target.remote_port\"\nequals = 4444\n\
         [[match]]\nfield = \"target.protocol\"\nequals = \"tcp\"\n\
         [[except]]\nfield = \"target.remote_ip\"\ncidr = [\"192.168.0.0/16\"]",
    );
    let agent = "/home/al/.config/x/agent.py";
    assert!(rule.matches(&goes(agent, "203.0.113.7", true)));
    assert!(!rule.matches(&goes(agent, "203.0.113.7", false)));
    assert!(!rule.matches(&goes(agent, "192.168.1.2", true)));
    assert!(!rule.matches(&goes("/usr/bin/python3.14", "203.0.113.7", true)));
}

#[test]
fn an_exception_under_a_folder_does_not_trust_a_path_that_leaves_it() {
    let rule = rule(
        "process",
        "[[match]]\nfield = \"actor.uid\"\nequals = 0\n\
         [[except]]\nfield = \"actor.exe\"\nunder = \"/usr/bin\"",
    );
    assert!(!rule.matches(&exec("ebpf.exec", "/usr/bin/ssh")));
    assert!(rule.matches(&exec("ebpf.exec", "/usr/bin/../../tmp/x")));
    assert!(rule.matches(&exec("ebpf.exec", "/usr/bin-evil/x")));
}

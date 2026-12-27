//! Whom to ban, for how long, and what is remembered.

use std::fs;

use tw_schema::alert::Value;
use tw_schema::{
    Action, AuthenticationTarget, EventId, FilePath, Hostname, Keyword, Process, Remote,
    RequestUri, Source, UserName, WebRequest,
};

use super::*;

const HOUR: i128 = 3600;
const DAY: i128 = 24 * HOUR;

fn at(seconds: i128) -> Timestamp {
    Timestamp::from_unix_nanos((1_798_000_000 + seconds) * 1_000_000_000).unwrap()
}

fn rule(id: &str) -> FeatureId {
    FeatureId::new(id).unwrap()
}

fn key(ip: &str) -> Vec<(&'static str, KeyValue)> {
    let value = match Address::of(ip.parse().unwrap()) {
        Address::V4(ip) => KeyValue::Ip(ip.into()),
        Address::V6Network(network) => KeyValue::Ipv6Network(network),
    };
    vec![
        ("target.uri", KeyValue::Bytes(b"/x".to_vec())),
        (SOURCE_IP, value),
    ]
}

fn login(ip: &str, outcome: Outcome, service: &str, method: &str) -> Event {
    let body = Body::Act {
        actor: Process {
            pid: 1,
            ppid: None,
            uid: 0,
            exe: FilePath::new("/usr/sbin/sshd").unwrap(),
        },
        target: Target::Authentication(AuthenticationTarget {
            service: Keyword::new(service).unwrap(),
            outcome,
            user: UserName::new("alice").unwrap(),
            method: Some(Keyword::new(method).unwrap()),
            source: Some(Remote::new(ip.parse().unwrap(), None)),
        }),
    };
    event(body)
}

fn event(body: Body) -> Event {
    Event {
        id: EventId::generate(),
        time: at(0),
        host: Hostname::new("h").unwrap(),
        source: Source::new("tw-core.auth").unwrap(),
        action: Action::new("login").unwrap(),
        body,
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn failure(ip: &str) -> Event {
    login(ip, Outcome::Failure, "sshd", "password")
}

fn bans() -> Bans {
    Bans::without_memory(&BansConfig::default())
}

/// Asks for a ban of `ip`; returns how many seconds it lasts, and its number.
fn decide(bans: &mut Bans, ip: &str, now: i128) -> Option<(i128, u32)> {
    let ban = bans.decide(&rule("TW-IDN-001"), &key(ip), at(now))?;
    let seconds = (ban.until.as_unix_nanos() - at(now).as_unix_nanos()) / 1_000_000_000;
    Some((seconds, ban.times))
}

#[test]
fn an_address_is_banned_once_until_the_end_and_longer_each_time() {
    let mut bans = bans();
    let ip = "203.0.113.7";
    let ban = bans.decide(&rule("TW-IDN-001"), &key(ip), at(0)).unwrap();
    let expected = Ban {
        address: Value::Ip(ip.parse().unwrap()),
        by: rule("TW-IDN-001"),
        until: at(600),
        times: 1,
        simulated: true,
    };
    assert_eq!(ban, expected);
    assert_eq!(decide(&mut bans, ip, 599), None, "it lasts");
    let mut now = 600;
    for (times, lasts) in [
        (2, HOUR),
        (3, 6 * HOUR),
        (4, 36 * HOUR),
        (5, 7 * DAY),
        (6, 7 * DAY),
    ] {
        assert_eq!(decide(&mut bans, ip, now), Some((lasts, times)));
        now += lasts;
    }
    // Quiet for 30 days.
    assert_eq!(decide(&mut bans, ip, now + 30 * DAY), Some((600, 1)));
    // However many times it comes, no number overflows.
    assert_eq!(bans.lasts(u32::MAX), Duration::from_secs(7 * 24 * 3600));
}

#[test]
fn an_ipv6_address_takes_its_network_with_it() {
    let mut bans = bans();
    assert_eq!(decide(&mut bans, "2001:db8:0:1::7", 0), Some((600, 1)));
    assert_eq!(decide(&mut bans, "2001:db8:0:1:ffff::9", 1), None);
    assert_eq!(decide(&mut bans, "2001:db8:0:2::7", 1), Some((600, 1)));
    let shown = bans.status(at(2));
    assert_eq!(shown.latest[1].address, "2001:db8:0:1::/64");
}

#[test]
fn a_firing_without_an_address_bans_nobody() {
    let mut bans = bans();
    let user = ("target.user", KeyValue::Bytes(b"203.0.113.7".to_vec()));
    for key in [
        vec![],
        vec![user],
        vec![(SOURCE_IP, KeyValue::Absent)],
        vec![("target.other", KeyValue::Ip("203.0.113.7".parse().unwrap()))],
    ] {
        assert_eq!(bans.decide(&rule("TW-IDN-013"), &key, at(0)), None);
    }
    assert_eq!(bans.status(at(0)).total, 0);
}

#[test]
fn who_is_spared_is_told_with_the_reason() {
    let mut bans = bans();
    for ip in ["192.168.1.20", "127.0.0.1", "192.168.1.20"] {
        assert_eq!(decide(&mut bans, ip, 0), None);
    }
    let status = bans.status(at(1));
    assert_eq!((status.total, status.active, status.spared), (0, 0, 3));
    let shown: Vec<(&str, &str)> = status
        .latest_spared
        .iter()
        .map(|spared| (spared.address.as_str(), spared.reason.as_str()))
        .collect();
    let expected = [
        ("192.168.1.20", "a private address"),
        ("127.0.0.1", "this machine or its link"),
    ];
    assert_eq!(shown, expected);
    for n in 0..100 {
        decide(&mut bans, &format!("10.0.0.{n}"), 0);
    }
    let latest = bans.status(at(1)).latest_spared;
    assert_eq!(
        (latest.len(), latest[0].address.as_str()),
        (MAX_SPARED, "10.0.0.99")
    );
}

#[test]
fn a_key_that_opened_a_session_spares_its_address_for_a_week() {
    let mut bans = bans();
    let ip = "203.0.113.7";
    // None of these is a key that worked over SSH.
    for (outcome, service, method) in [
        (Outcome::Success, "sshd", "password"),
        (Outcome::Failure, "sshd", "publickey"),
        (Outcome::Success, "other", "publickey"),
    ] {
        bans.observe(&login("198.51.100.9", outcome, service, method), at(0));
    }
    assert!(decide(&mut bans, "198.51.100.9", 1).is_some());
    bans.observe(&login(ip, Outcome::Success, "sshd", "publickey"), at(0));
    assert_eq!(decide(&mut bans, ip, 7 * DAY - 1), None);
    assert_eq!(
        bans.status(at(0)).latest_spared[0].reason,
        "a key opened a session from it"
    );
    assert!(decide(&mut bans, ip, 7 * DAY).is_some());
}

#[test]
fn what_a_ban_would_have_stopped_is_counted_while_it_lasts() {
    let mut bans = bans();
    let ip = "203.0.113.7";
    bans.observe(&failure(ip), at(-1));
    decide(&mut bans, ip, 0);
    bans.observe(&failure(ip), at(1));
    bans.observe(&failure("203.0.113.8"), at(1));
    bans.observe(&login(ip, Outcome::Success, "sshd", "password"), at(2));
    let request = WebRequest {
        log: FilePath::new("/a.log").unwrap(),
        source: Remote::new(ip.parse().unwrap(), None),
        verb: None,
        uri: RequestUri::truncating("/"),
        status: 404,
        size: None,
        user_agent: None,
        sign: None,
        is_fallback: false,
    };
    bans.observe(&event(Body::WebRequest(request)), at(3));
    // It is over.
    bans.observe(&failure(ip), at(600));
    let status = bans.status(at(599));
    let shown = &status.latest[0];
    assert_eq!((shown.events, shown.logins, shown.active), (3, 1, true));
    let status = bans.status(at(600));
    assert_eq!((status.active, status.latest[0].active), (0, false));
}

#[test]
fn bans_that_last_are_shown_first_then_the_latest() {
    let mut bans = bans();
    decide(&mut bans, "203.0.113.1", 0);
    decide(&mut bans, "203.0.113.2", 100);
    decide(&mut bans, "203.0.113.1", 700);
    decide(&mut bans, "203.0.113.3", 800);
    decide(&mut bans, "203.0.113.4", 3000);
    let shown: Vec<_> = bans
        .status(at(3010))
        .latest
        .into_iter()
        .map(|ban| (ban.address, ban.active))
        .collect();
    let expected = [
        ("203.0.113.4", true),
        ("203.0.113.1", true),
        ("203.0.113.3", false),
        ("203.0.113.2", false),
    ];
    assert_eq!(shown, expected.map(|(ip, active)| (ip.to_owned(), active)));
}

#[test]
fn off_does_nothing() {
    let config = BansConfig {
        mode: Mode::Off,
        ..BansConfig::default()
    };
    let mut bans = Bans::open(&config);
    bans.observe(
        &login("203.0.113.7", Outcome::Success, "sshd", "publickey"),
        at(0),
    );
    assert_eq!(decide(&mut bans, "203.0.113.7", 0), None);
    let status = bans.status(at(0));
    assert_eq!(
        (status.mode.as_str(), status.spared, status.total),
        ("off", 0, 0)
    );
}

#[test]
fn bans_are_remembered_from_one_run_to_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let config = BansConfig {
        file: dir.path().join("bans.json"),
        ..BansConfig::default()
    };
    let mut bans = Bans::open(&config);
    decide(&mut bans, "203.0.113.7", 0);
    decide(&mut bans, "2001:db8::7", 0);
    bans.observe(
        &login("198.51.100.9", Outcome::Success, "sshd", "publickey"),
        at(0),
    );
    let start = Instant::now();
    bans.save_from_time_to_time(start, at(0));
    let written = fs::read(&config.file).unwrap();

    // Not again at once, nor when nothing changed.
    bans.observe(&failure("203.0.113.7"), at(1));
    bans.save_from_time_to_time(start + Duration::from_secs(9), at(9));
    assert_eq!(fs::read(&config.file).unwrap(), written);
    bans.save_from_time_to_time(start + Duration::from_secs(10), at(10));
    assert_ne!(fs::read(&config.file).unwrap(), written);

    let mut bans = Bans::open(&config);
    let status = bans.status(at(20));
    assert_eq!((status.active, status.total, status.remembered), (2, 0, 2));
    assert_eq!(status.latest.iter().map(|ban| ban.events).sum::<u64>(), 1);
    assert_eq!(decide(&mut bans, "203.0.113.7", 20), None);
    assert_eq!(decide(&mut bans, "203.0.113.7", 600), Some((HOUR, 2)));
    assert_eq!(decide(&mut bans, "198.51.100.9", 600), None, "it has a key");
    // What is old is not written again.
    bans.save(at(40 * DAY));
    let status = Bans::open(&config).status(at(0));
    assert_eq!(status.remembered, 0);
}

#[test]
fn a_damaged_file_does_not_stop_anything() {
    let dir = tempfile::tempdir().unwrap();
    let config = BansConfig {
        file: dir.path().join("bans.json"),
        ..BansConfig::default()
    };
    let record = r#"{"rule":"TW-IDN-001","since":"2026-12-23T00:00:00Z","until":"2026-12-24T00:00:00Z","times":1,"events":0,"logins":0}"#;
    let file = |address: &str| {
        format!(r#"{{"format":"tw.bans/1","bans":{{"{address}":{record}}},"keys":{{}}}}"#)
    };
    let remembered = |text: &str| {
        fs::write(&config.file, text).unwrap();
        Bans::open(&config).status(at(0)).remembered
    };
    assert_eq!(remembered(&file("203.0.113.7")), 1);
    assert_eq!(remembered(&file("2001:db8::/64")), 1);
    for bad in [
        String::new(),
        "{}".to_owned(),
        file("203.0.113.7").replace("bans/1", "bans/2"),
        file("2001:db8::7"),
        file("2001:db8::7/64"),
        file("203.0.113.7/64"),
        file("nobody"),
    ] {
        assert_eq!(remembered(&bad), 0, "{bad}");
    }
    // A folder that cannot be written is reported, not fatal.
    let mut bans = Bans::open(&BansConfig {
        file: dir.path().join("missing/bans.json"),
        ..BansConfig::default()
    });
    assert!(decide(&mut bans, "203.0.113.7", 0).is_some());
    bans.save(at(0));
    assert!(bans.unsaved && bans.save_failed);
}

#[test]
fn only_so_many_are_remembered() {
    let mut bans = bans();
    for n in 0..9000_u32 {
        let ip = std::net::Ipv4Addr::from(0xcb00_0000 + n).to_string();
        assert!(decide(&mut bans, &ip, n.into()).is_some());
        bans.observe(
            &login(&ip, Outcome::Success, "sshd", "publickey"),
            at(n.into()),
        );
    }
    let status = bans.status(at(9000));
    assert_eq!(status.remembered, 8192);
    assert_eq!(status.latest.len(), MAX_SHOWN);
    // The first ones are those that were forgotten.
    let first = "203.0.0.0";
    assert_eq!(decide(&mut bans, first, 9000), Some((600, 1)));
}

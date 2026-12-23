//! What `tracewarden bans` prints.

#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_api::{BanStatus, BansStatus, SparedStatus};
use tw_cli::bans::{render_json, render_text};
use tw_schema::Timestamp;

fn at(seconds: i128) -> Timestamp {
    Timestamp::from_unix_nanos((1_798_000_000 + seconds) * 1_000_000_000).unwrap()
}

fn ban(address: &str, since: i128, lasts: i128, now: i128) -> BanStatus {
    BanStatus {
        address: address.to_owned(),
        rule: "TW-IDN-001".to_owned(),
        since: at(since),
        until: at(since + lasts),
        active: now < since + lasts,
        times: 1,
        events: 0,
        logins: 0,
    }
}

fn simulated(latest: Vec<BanStatus>) -> BansStatus {
    BansStatus {
        mode: "simulate".to_owned(),
        active: latest.iter().filter(|ban| ban.active).count() as u64,
        total: latest.len() as u64,
        remembered: latest.len() as u64,
        latest,
        ..BansStatus::default()
    }
}

#[test]
fn bans_are_shown_with_what_they_would_have_done() {
    let mut first = ban("2001:db8:0:1::/64", 0, 21_600, 60);
    first.times = 3;
    first.events = 340;
    first.logins = 1;
    let mut bans = simulated(vec![first, ban("203.0.113.7", -900, 600, 60)]);
    bans.remembered = 5;
    bans.spared = 4;
    bans.latest_spared = vec![SparedStatus {
        address: "192.168.1.20".to_owned(),
        rule: "TW-SVC-001".to_owned(),
        reason: "a private address".to_owned(),
    }];
    let expected = "\
SIMULATION: nothing is blocked. This is what bans would do.

1 address would be blocked now, 5 in the last 30 days:
  2001:db8:0:1::/64    TW-IDN-001, 5h 59m left: ban number 3 of 6h
                       340 events would have been stopped, 1 LOGIN THAT WORKED among them
  203.0.113.7          TW-IDN-001, over since 2026-12-23T04:21:40Z: ban number 1 of 10m
  and 3 more

Never banned, although a rule fired for them:
  192.168.1.20         TW-SVC-001: a private address

LOOK AT THE LOGINS ABOVE: if they are yours, add the address to `allow` under [bans], or a real
ban will lock you out. If they are not, someone got in.
";
    assert_eq!(render_text(&bans, at(60)), expected);
    let json: serde_json::Value = serde_json::from_str(&render_json(&bans)).unwrap();
    assert_eq!(json["latest"][0]["logins"], 1);
}

#[test]
fn without_any_ban_it_says_so() {
    let text = render_text(&simulated(Vec::new()), at(0));
    assert!(text.contains("nothing is blocked") && text.contains("No rule has fired"));
    let off = BansStatus {
        mode: "off".to_owned(),
        ..BansStatus::default()
    };
    assert!(render_text(&off, at(0)).starts_with("Bans are off"));
    let older = render_text(&BansStatus::default(), at(0));
    assert!(older.contains("not in this version"), "{older}");
}

#[test]
fn what_tw_core_says_is_escaped() {
    let mut hostile = ban("203.0.113.7\u{1b}[2J", 0, 600, 0);
    hostile.rule = "x\ny".to_owned();
    let mut bans = simulated(vec![hostile]);
    bans.latest_spared = vec![SparedStatus {
        address: "a\u{1b}".to_owned(),
        rule: "b\r".to_owned(),
        reason: "c\u{202e}".to_owned(),
    }];
    let text = render_text(&bans, at(0));
    let hidden = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
    assert!(!text.contains(hidden) && !text.contains("x\ny"), "{text:?}");
    bans.mode = "\u{1b}[2J".to_owned();
    assert!(!render_text(&bans, at(0)).contains('\u{1b}'));
}

//! What `tracewarden devices` prints.

#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_api::{DeviceStatus, DevicesStatus};
use tw_cli::devices::{render_json, render_text};
use tw_schema::{RawText, Timestamp};

fn said(text: &[u8]) -> Option<RawText> {
    Some(RawText::new(text).unwrap())
}

fn keyboard() -> DeviceStatus {
    DeviceStatus {
        port: "1-1".to_owned(),
        vendor_id: "046d".to_owned(),
        product_id: "c52b".to_owned(),
        vendor: said(b"Logitech"),
        product: said(b"USB Receiver"),
        kinds: vec!["keyboard".to_owned(), "pointer".to_owned()],
        new: false,
        since: None,
    }
}

fn on(present: Vec<DeviceStatus>) -> DevicesStatus {
    DevicesStatus {
        mode: "on".to_owned(),
        known: 12,
        present,
        present_more: 0,
    }
}

#[test]
fn each_device_is_shown_with_what_it_can_do() {
    let since = Timestamp::from_unix_nanos(1_798_000_000_123_000_000).unwrap();
    let stick = DeviceStatus {
        port: "1-2.4".to_owned(),
        vendor: None,
        product: None,
        kinds: Vec::new(),
        new: true,
        since: Some(since),
        ..keyboard()
    };
    let mut devices = on(vec![keyboard(), stick]);
    devices.present_more = 1;
    let expected = "\
3 devices plugged into USB, 12 known on this machine

  1-1      046d:c52b  Logitech USB Receiver
           keyboard, pointer
  1-2.4    046d:c52b  (gives no name)
           other, since 2026-12-23T04:26:40Z, NEW
  and 1 more

NEW: never seen on this machine before it was plugged in, or never able to do this.
";
    assert_eq!(render_text(&devices), expected);
    let json: serde_json::Value = serde_json::from_str(&render_json(&devices)).unwrap();
    assert_eq!(json["present"][0]["product"], "USB Receiver");
    assert_eq!(
        render_text(&on(Vec::new())),
        "0 devices plugged into USB, 12 known on this machine\n"
    );
}

#[test]
fn a_reader_that_does_not_run_says_so() {
    let with = |mode: &str| {
        render_text(&DevicesStatus {
            mode: mode.to_owned(),
            ..DevicesStatus::default()
        })
    };
    assert!(with("off").starts_with("USB is not watched"));
    assert!(with("failed").starts_with("NOT WATCHED"));
    assert_eq!(with(""), "not in this version of tw-core\n");
}

#[test]
fn what_a_device_calls_itself_cannot_write_on_the_terminal() {
    let hostile = DeviceStatus {
        vendor: said(b"\x1b[2J\nevil"),
        product: said(b"\xff"),
        ..keyboard()
    };
    let text = render_text(&on(vec![hostile]));
    assert!(text.contains(r"\u{1b}[2J\u{a}evil \xff"), "{text}");
    assert!(!text.contains('\u{1b}'));
    let mut odd = on(Vec::new());
    odd.mode = "\u{1b}[2J".to_owned();
    assert!(!render_text(&odd).contains('\u{1b}'));
}

use super::*;

fn restart(last_valid: Option<Anchor>) -> Restart {
    Restart {
        quarantine: "quarantine/2026-12-05T101530.123456789Z".to_owned(),
        last_valid,
        reason: "record was modified in \"x\"\n at byte 3".to_owned(),
    }
}

#[test]
fn a_restart_payload_round_trips() {
    let anchor = Anchor {
        seq: 9,
        hash: Digest::from_bytes([7; 32]),
    };
    for value in [restart(Some(anchor)), restart(None)] {
        assert_eq!(Restart::decode(&value.encode()), Some(value));
    }
}

#[test]
fn a_restart_payload_is_readable_json() {
    let payload = restart(None).encode();
    let text = std::str::from_utf8(&payload).unwrap();
    assert!(text.contains(r#""quarantine":"quarantine/2026-12-05T101530.123456789Z""#));
    assert!(text.contains(r#""last_seq":null"#));
}

#[test]
fn invalid_restart_payloads_are_refused() {
    let hash = "07".repeat(32);
    for payload in [
        "not json".to_owned(),
        r#"{"quarantine":"q","last_seq":null,"last_hash":null}"#.to_owned(),
        r#"{"quarantine":"q","last_seq":null,"last_hash":null,"reason":"r","x":1}"#.to_owned(),
        format!(r#"{{"quarantine":"q","last_seq":null,"last_hash":"{hash}","reason":"r"}}"#),
        r#"{"quarantine":"q","last_seq":1,"last_hash":"zz","reason":"r"}"#.to_owned(),
    ] {
        assert_eq!(Restart::decode(payload.as_bytes()), None, "{payload}");
    }
}

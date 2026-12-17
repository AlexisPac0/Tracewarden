use super::*;

fn sample_prev() -> Digest {
    let mut bytes = [0_u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap();
    }
    Digest(bytes)
}

// Known answers computed independently with Python's hashlib (see the ADR for the formulas).
// If one of these fails, the on-disk format changed: existing journals would stop verifying.

#[test]
fn record_hash_matches_the_documented_formula() {
    let hash = record_hash(42, &sample_prev(), RecordKind::Event, br#"{"x":1}"#);
    assert_eq!(
        hash.to_string(),
        "a8b7f01d59cae7194ec20734b780e99a0bf98c1577abf4635122218abcf16070"
    );
}

#[test]
fn header_hash_matches_the_documented_formula() {
    let header = SegmentHeader {
        created_at_nanos: 1_796_485_862_481_000_000,
        prev_hash: sample_prev(),
    };
    assert_eq!(
        header.hash().to_string(),
        "84195152c8ac29b01b5ce0ec686dd14f5e09c86a3cd3f01bfb6a9e1e24759578"
    );
}

#[test]
fn header_round_trips_and_has_the_documented_layout() {
    let header = SegmentHeader {
        created_at_nanos: -5,
        prev_hash: sample_prev(),
    };
    let bytes = header.encode();
    assert_eq!(&bytes[0..8], b"TWJOURNL");
    assert_eq!(&bytes[8..12], &1_u32.to_le_bytes());
    assert_eq!(&bytes[12..16], &[0, 0, 0, 0]);
    assert_eq!(&bytes[16..24], &(-5_i64).to_le_bytes());
    assert_eq!(&bytes[24..56], sample_prev().as_bytes());
    assert_eq!(SegmentHeader::decode(&bytes), Ok(header));
}

#[test]
fn header_decoding_refuses_bad_magic_version_and_reserved_bits() {
    let good = SegmentHeader {
        created_at_nanos: 0,
        prev_hash: Digest::GENESIS,
    }
    .encode();

    let mut magic = good;
    magic[0] = b'X';
    assert_eq!(SegmentHeader::decode(&magic), Err(HeaderFault::Magic));

    let mut version = good;
    version[8] = 2;
    assert_eq!(
        SegmentHeader::decode(&version),
        Err(HeaderFault::Version(2))
    );

    let mut reserved = good;
    reserved[13] = 1;
    assert_eq!(SegmentHeader::decode(&reserved), Err(HeaderFault::Reserved));
}

#[test]
fn every_header_field_changes_its_hash() {
    let base = SegmentHeader {
        created_at_nanos: 10,
        prev_hash: sample_prev(),
    };
    let later = SegmentHeader {
        created_at_nanos: 11,
        ..base
    };
    let other_prev = SegmentHeader {
        prev_hash: Digest::GENESIS,
        ..base
    };
    assert_ne!(base.hash(), later.hash());
    assert_ne!(base.hash(), other_prev.hash());
}

#[test]
fn record_has_the_documented_layout() {
    let mut out = Vec::new();
    let payload = b"payload";
    let hash = encode_record(&mut out, 7, &sample_prev(), RecordKind::Prune, payload);

    assert_eq!(out.len(), RECORD_OVERHEAD + payload.len());
    assert_eq!(&out[0..4], &7_u32.to_le_bytes()); // payload length
    assert_eq!(&out[4..12], &7_u64.to_le_bytes()); // sequence number
    assert_eq!(&out[12..44], sample_prev().as_bytes());
    assert_eq!(out[44], 2); // kind
    assert_eq!(&out[45..52], payload);
    assert_eq!(&out[52..84], hash.as_bytes());
    assert_eq!(
        hash,
        record_hash(7, &sample_prev(), RecordKind::Prune, payload)
    );

    let prefix = RecordPrefix::decode(&out[..RECORD_PREFIX_LEN]);
    assert_eq!(
        prefix,
        RecordPrefix {
            len: 7,
            seq: 7,
            prev_hash: sample_prev(),
            kind: 2
        }
    );
}

#[test]
fn every_record_field_changes_its_hash() {
    let prev = sample_prev();
    let base = record_hash(1, &prev, RecordKind::Event, b"abc");
    assert_ne!(base, record_hash(2, &prev, RecordKind::Event, b"abc"));
    assert_ne!(
        base,
        record_hash(1, &Digest::GENESIS, RecordKind::Event, b"abc")
    );
    assert_ne!(base, record_hash(1, &prev, RecordKind::Restart, b"abc"));
    assert_ne!(base, record_hash(1, &prev, RecordKind::Event, b"abd"));
}

#[test]
fn record_kinds_have_stable_codes() {
    for (kind, code) in [
        (RecordKind::Event, 1),
        (RecordKind::Prune, 2),
        (RecordKind::Restart, 3),
        (RecordKind::Alert, 4),
    ] {
        assert_eq!(kind as u8, code);
        assert_eq!(RecordKind::from_byte(code), Some(kind));
    }
    assert_eq!(RecordKind::from_byte(0), None);
    assert_eq!(RecordKind::from_byte(5), None);
}

#[test]
fn digest_text_form_is_lowercase_hex_and_parses_back() {
    let text = sample_prev().to_string();
    assert_eq!(
        text,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    );
    assert_eq!(text.parse::<Digest>(), Ok(sample_prev()));
    assert!("00".parse::<Digest>().is_err());
    assert!("zz".repeat(32).parse::<Digest>().is_err());
}

#[test]
fn a_prune_payload_round_trips_and_has_a_fixed_length() {
    let through = crate::journal::Anchor {
        seq: 0x0102_0304_0506_0708,
        hash: Digest([9; 32]),
    };
    let payload = encode_prune(&through);
    assert_eq!(&payload[..8], &[8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(decode_prune(&payload), Some(through));
    assert_eq!(decode_prune(&payload[..39]), None);
    assert_eq!(decode_prune(&[0; 41]), None);
}

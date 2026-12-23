//! What is taken for noise, and what is not.

use super::*;

/// Bytes that a good cipher could have given: xorshift, the same at each run.
fn noise(size: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut bytes = Vec::with_capacity(size);
    while bytes.len() < size {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend(state.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes());
    }
    bytes.truncate(size);
    bytes
}

fn after(mark: &[u8]) -> Vec<u8> {
    [mark, &noise(START - mark.len(), 7)].concat()
}

#[test]
fn noise_is_found_whatever_its_size() {
    for size in [LEAST, 300, 1000, START] {
        for seed in 1..200 {
            assert!(is_scrambled(&noise(size, seed)), "{size} {seed}");
        }
    }
    assert!(!is_scrambled(&noise(LEAST - 1, 1)), "too little to tell");
    assert!(!is_scrambled(&[]));
}

#[test]
fn what_encryption_tools_write_before_the_noise_does_not_hide_it() {
    // `openssl enc`, a message of GnuPG, and a header of numbers.
    for mark in [
        &b"Salted__\x01\x02\x03\x04\x05\x06\x07\x08"[..],
        b"\x85\x02\x0c\x03\x12\x34\x56\x78",
        b"LOCKED\0\0\0\0\0\0\0\0\0\x01",
    ] {
        assert!(is_scrambled(&after(mark)), "{mark:?}");
    }
}

#[test]
fn a_known_format_is_left_alone_though_the_rest_looks_like_noise() {
    for mark in FORMATS {
        assert!(!is_scrambled(&after(mark)), "{mark:?}");
    }
    for mark in [
        &b"\0\0\0\x20ftypisom"[..],
        b"\x12\x34\x56\x78mdat",
        b"\xff\xfb\x90\x64",
        b"\xff\xf1\x50\x80",
    ] {
        assert!(!is_scrambled(&after(mark)), "{mark:?}");
    }
}

#[test]
fn text_zeros_and_numbers_are_not_noise() {
    let text = "The quick brown fox jumps over the lazy dog, and « déjà vu » too.\n".repeat(80);
    assert!(!is_scrambled(&text.as_bytes()[..START]));
    assert!(!is_scrambled(&text.as_bytes()[..LEAST]));
    assert!(!is_scrambled(&[0; START]));
    // In base64: 64 values out of 256.
    let letters: Vec<u8> = noise(START, 3).iter().map(|b| b'0' + b % 64).collect();
    assert!(!is_scrambled(&letters));
    // Half a file: a download whose end is not there yet.
    let mut half = noise(START, 3);
    half[START / 2..].fill(0);
    assert!(!is_scrambled(&half));
}

#[test]
fn a_name_promises_wherever_its_format_is_said() {
    for name in [
        "photo.jpg",
        "PHOTO.JPG",
        "photo.jpg.locked",
        "report.v2.docx.id-12.[me@example.org].x",
        ".photo.jpg.Xy12ab",
        "main.rs",
        "notes.txt",
    ] {
        assert!(has_a_promise(name), "{name}");
    }
    for name in [
        "photo",
        "jpg",
        "a9f3c1",
        "data.bin",
        "cookies.sqlite-wal",
        "index.jsonlz4",
        "app.js.br",
        "video.ts",
        "photo.jpgx",
        "",
    ] {
        assert!(!has_a_promise(name), "{name}");
    }
}

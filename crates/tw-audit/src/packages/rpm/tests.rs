//! A real header, as RPM 4.18 wrote it in its database for a small package, and the same damaged.

use std::path::Path;

use super::*;

fn header() -> Vec<u8> {
    let path = "tests/fixtures/packages/tw-demo.header";
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}

/// `header` with the first value of `tag` replaced.
fn with(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut bytes = header();
    let read = Header::read(&bytes).unwrap();
    let start = 8 + 16 * read.tags.len() + read.tag(tag).unwrap().0.at;
    bytes[start..start + value.len()].copy_from_slice(value);
    bytes
}

fn files_of(header: &[u8]) -> Vec<(String, Expected)> {
    let package = package(header).unwrap().unwrap();
    let named = |file: Expected| (String::from_utf8(file.path.clone()).unwrap(), file);
    package.files.into_iter().map(named).collect()
}

#[test]
fn a_header_says_what_each_file_was() {
    assert_eq!(
        package(&header()).unwrap().unwrap().name,
        "tw-demo-1.2-3.noarch"
    );
    let files = files_of(&header());
    // Neither the folder nor the log, which is not installed.
    let paths: Vec<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/etc/tw-demo.conf",
            "/usr/bin/tw-demo",
            "/usr/bin/tw-link",
            "/usr/lib/tw-demo/lib.so",
            "/usr/share/doc/tw-demo/README"
        ]
    );
    let of = |path: &str| &files.iter().find(|(p, _)| p == path).unwrap().1;
    assert_eq!(of("/etc/tw-demo.conf").role, Role::Setting);
    assert_eq!(
        of("/usr/share/doc/tw-demo/README").role,
        Role::Documentation
    );
    let program = of("/usr/bin/tw-demo");
    assert_eq!((program.role, program.kind), (Role::Other, FILE));
    assert_eq!(program.permissions, Some(0o100_755));
    assert!(program.of_root && !program.may_be_missing);
    let Content::Sha256(sum) = &program.content else {
        panic!("{program:?}");
    };
    let expected: [u8; 32] = sha2::Digest::finalize(
        <sha2::Sha256 as sha2::Digest>::new_with_prefix("#!/bin/sh\n"),
    )
    .into();
    assert_eq!(*sum, expected);
    let link = of("/usr/bin/tw-link");
    assert_eq!(
        (link.kind, &link.content),
        (LINK, &Content::Link(b"tw-demo".to_vec()))
    );
    assert_eq!(of("/usr/lib/tw-demo/lib.so").permissions, Some(0o104_755));
}

#[test]
fn what_the_package_leaves_out_is_not_compared() {
    // The first file is the setting: what may be compared, its state, and what it is for.
    let first = |header: &[u8]| files_of(header).remove(0);
    let (path, file) = first(&with(FILE_VERIFY, &[0; 4]));
    assert_eq!(path, "/etc/tw-demo.conf");
    assert_eq!((file.content, file.permissions), (Content::Unknown, None));
    assert!(!file.of_root);
    let replaced = files_of(&with(FILE_STATES, &[1]));
    assert_eq!(replaced.len(), 4, "another package has it now");
    let (_, file) = first(&with(FILE_FLAGS, &(1_u32 << 3 | 1).to_be_bytes()));
    assert!(file.may_be_missing);
    assert_eq!(
        first(&with(FILE_FLAGS, &[0, 0, 0, 1 << 6])).0,
        "/usr/bin/tw-demo"
    );
}

#[test]
fn each_kind_of_hash_is_known_by_its_number_and_its_length() {
    assert_eq!(
        digest(MD5, "0f".repeat(16).as_bytes()),
        Content::Md5([15; 16])
    );
    assert_eq!(
        digest(SHA512, "0f".repeat(64).as_bytes()),
        Content::Sha512(Box::new([15; 64]))
    );
    for (algorithm, text) in [
        (SHA256, "0f".repeat(16)),
        (2, "0f".repeat(20)),
        (SHA256, String::new()),
    ] {
        assert_eq!(digest(algorithm, text.as_bytes()), Content::Unknown);
    }
}

#[test]
fn a_key_is_not_a_package() {
    let mut key = header();
    // Hides the architecture behind the number of a tag nobody reads.
    let at = (0..).step_by(16).skip(1).find(|at| {
        let at: usize = at - 8;
        key[at..at + 4] == ARCH.to_be_bytes()
    });
    let at = at.unwrap() - 8;
    key[at..at + 4].copy_from_slice(&9999_u32.to_be_bytes());
    assert_eq!(package(&key), Some(None));
}

#[test]
fn a_damaged_header_is_refused_and_never_a_panic() {
    let whole = header();
    for at in 0..whole.len() {
        for byte in [0x00, 0x7f, 0xff] {
            let mut damaged = whole.clone();
            damaged[at] = byte;
            let _ = package(&damaged);
        }
        assert_eq!(package(&whole[..at]), None, "cut at {at}");
    }
    // One file less in one list only.
    let read = Header::read(&whole).unwrap();
    for tag in [
        FILE_MODES,
        FILE_FLAGS,
        FILE_DIGESTS,
        FILE_LINKS,
        FILE_USERS,
        FILE_STATES,
        FILE_VERIFY,
        FOLDER_OF,
    ] {
        let n = read.tags.iter().position(|t| t.number == tag).unwrap();
        let mut damaged = whole.clone();
        damaged[8 + 16 * n + 15] -= 1;
        assert_eq!(package(&damaged), None, "tag {tag}");
    }
}

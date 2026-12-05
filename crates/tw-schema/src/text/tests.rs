use super::*;
use crate::ValidationError;

fn too_long(field: &'static str, len: usize, max: usize) -> ValidationError {
    ValidationError::TooLong { field, len, max }
}

#[test]
fn hostname_accepts_exactly_the_limit_and_rejects_one_byte_more() {
    assert!(Hostname::new("h".repeat(Hostname::MAX_LEN)).is_ok());
    assert_eq!(
        Hostname::new("h".repeat(Hostname::MAX_LEN + 1)),
        Err(too_long("host", 254, 253))
    );
}

#[test]
fn length_is_counted_in_bytes_not_characters() {
    // "é" is 2 bytes in UTF-8: 2049 of them is 4098 bytes, over the 4096 limit.
    let path = "é".repeat(2049);
    assert_eq!(path.chars().count(), 2049);
    assert_eq!(FilePath::new(path), Err(too_long("path", 4098, 4096)));
}

#[test]
fn empty_values_are_rejected_except_for_arguments() {
    assert_eq!(
        Hostname::new(""),
        Err(ValidationError::Empty { field: "host" })
    );
    assert_eq!(
        FilePath::new(""),
        Err(ValidationError::Empty { field: "path" })
    );
    assert_eq!(
        ContainerId::new(""),
        Err(ValidationError::Empty {
            field: "container.id"
        })
    );
    assert_eq!(
        Source::new(""),
        Err(ValidationError::Empty { field: "source" })
    );
    assert_eq!(
        Action::new(""),
        Err(ValidationError::Empty { field: "action" })
    );
    // `execve` accepts empty arguments, so the schema must too.
    assert!(Arg::new("").is_ok());
}

#[test]
fn attacker_controlled_text_keeps_every_character() {
    // A file name with a newline and a terminal escape sequence is legal on Linux.
    // Rejecting it would drop the event, so it must be stored as is.
    let name = "/tmp/evil\n\u{1b}[2Jfake log line\u{0}";
    let path = FilePath::new(name);
    assert_eq!(path.as_ref().map(FilePath::as_str), Ok(name));
    assert!(Hostname::new("host\twith\ttabs").is_ok());
    assert!(Arg::new("\u{202e}txt.exe").is_ok());
}

#[test]
fn identifiers_only_accept_their_character_set() {
    assert!(Source::new("ebpf.exec").is_ok());
    assert!(Source::new("journald-ssh_2").is_ok());
    for bad in ["Ebpf.exec", "ebpf exec", "ebpf/exec", "ébpf", "ebpf\n"] {
        assert!(
            matches!(
                Source::new(bad),
                Err(ValidationError::InvalidCharacter {
                    field: "source",
                    ..
                })
            ),
            "{bad:?} should be rejected"
        );
    }
    assert!(Action::new("exec").is_ok());
    assert!(Action::new("open_write").is_ok());
    assert!(matches!(
        Action::new("exec.at"),
        Err(ValidationError::InvalidCharacter {
            field: "action",
            ..
        })
    ));
}

#[test]
fn identifier_limits() {
    assert!(Source::new("a".repeat(64)).is_ok());
    assert_eq!(Source::new("a".repeat(65)), Err(too_long("source", 65, 64)));
    assert!(Action::new("a".repeat(32)).is_ok());
    assert_eq!(Action::new("a".repeat(33)), Err(too_long("action", 33, 32)));
    assert!(ContainerId::new("c".repeat(128)).is_ok());
    assert_eq!(
        ContainerId::new("c".repeat(129)),
        Err(too_long("container.id", 129, 128))
    );
    assert!(Arg::new("a".repeat(4096)).is_ok());
    assert_eq!(
        Arg::new("a".repeat(4097)),
        Err(too_long("argv item", 4097, 4096))
    );
}

#[test]
fn json_uses_plain_strings_and_validates_on_decode() {
    let host = Hostname::new("fedora-laptop").unwrap();
    assert_eq!(serde_json::to_string(&host).unwrap(), r#""fedora-laptop""#);
    let back: Hostname = serde_json::from_str(r#""fedora-laptop""#).unwrap();
    assert_eq!(back, host);

    let oversized = format!("\"{}\"", "h".repeat(300));
    let error = serde_json::from_str::<Hostname>(&oversized).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("`host` is 300 bytes long, the maximum is 253"),
        "unexpected error: {error}"
    );
}

#[test]
fn prefix_never_splits_a_character() {
    assert_eq!(prefix("abcdef", 3), "abc");
    assert_eq!(prefix("abc", 10), "abc");
    // "é" is 2 bytes: cutting at 3 bytes of "éé" must keep only the first one.
    assert_eq!(prefix("éé", 3), "é");
    // A 4-byte character with a budget of 3 leaves nothing.
    assert_eq!(prefix("🦀", 3), "");
}

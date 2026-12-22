//! A journald record, as `journalctl --output=json` writes it.

use std::fmt;

use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use tw_schema::{FilePath, Timestamp};

/// The fields the parser needs. Those starting with `_` are set by journald, which a client
/// cannot forge; `message` is what the program wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    pub(super) message: Vec<u8>,
    pub(super) exe: FilePath,
    pub(super) pid: u32,
    pub(super) uid: u32,
    /// How the record reached journald: `syslog`, `journal`, `stdout`...
    pub(super) transport: Vec<u8>,
    /// When journald received it, on its own clock.
    pub(super) time: Timestamp,
}

/// The record as JSON: typed, so nothing nested or unknown is ever kept (ADR 0014). journald
/// adds fields with its versions: the others are skipped.
#[derive(Deserialize)]
struct Wire {
    #[serde(rename = "MESSAGE", default)]
    message: Field,
    #[serde(rename = "_EXE", default)]
    exe: Field,
    #[serde(rename = "_PID", default)]
    pid: Field,
    #[serde(rename = "_UID", default)]
    uid: Field,
    #[serde(rename = "_TRANSPORT", default)]
    transport: Field,
    #[serde(rename = "__REALTIME_TIMESTAMP", default)]
    time: Field,
}

impl Record {
    /// Reads a record; `None` if it is not one, or if a field is missing, repeated or not of its
    /// form.
    pub(super) fn from_json(json: &[u8]) -> Option<Self> {
        let wire: Wire = serde_json::from_slice(json).ok()?;
        let micros: i128 = wire.time.number()?.into();
        Some(Self {
            message: wire.message.0?,
            exe: FilePath::new(String::from_utf8(wire.exe.0?).ok()?).ok()?,
            pid: wire.pid.number()?.try_into().ok()?,
            uid: wire.uid.number()?.try_into().ok()?,
            transport: wire.transport.0?,
            time: Timestamp::from_unix_nanos(micros * 1000).ok()?,
        })
    }
}

/// One field: a string, or an array of byte values when it is not printable UTF-8. `None` when
/// it is missing, `null` (too large for journalctl), or repeated, which journalctl writes as an
/// array of values: no field read here is ever sent twice.
#[derive(Default)]
struct Field(Option<Vec<u8>>);

impl Field {
    /// A decimal number, as journald writes them: digits only.
    fn number(&self) -> Option<u64> {
        let text = std::str::from_utf8(self.0.as_ref()?).ok()?;
        text.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| text.parse().ok())?
    }
}

impl<'de> Deserialize<'de> for Field {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldVisitor;

        impl<'de> Visitor<'de> for FieldVisitor {
            type Value = Field;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string, an array of byte values or null")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Field, E> {
                Ok(Field(Some(text.as_bytes().to_vec())))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Field, E> {
                Ok(Field(None))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Field, A::Error> {
                let mut bytes = Some(Vec::new());
                while let Some(item) = seq.next_element::<Item>()? {
                    match (item, &mut bytes) {
                        (Item::Byte(byte), Some(bytes)) => bytes.push(byte),
                        _ => bytes = None,
                    }
                }
                Ok(Field(bytes))
            }
        }

        deserializer.deserialize_any(FieldVisitor)
    }
}

/// An element of an array: a byte, or anything else, which is not kept.
#[derive(Deserialize)]
#[serde(untagged)]
enum Item {
    Byte(u8),
    Other(IgnoredAny),
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"{"MESSAGE":"hello","_EXE":"/usr/sbin/sshd","_PID":"812","_UID":"0",
        "_TRANSPORT":"syslog","__REALTIME_TIMESTAMP":"1797000000123456","__CURSOR":"s=1",
        "PRIORITY":"6","_SOURCE":{"deep":[1,{"a":null}]}}"#;

    fn with(from: &str, to: &str) -> Option<Record> {
        assert!(GOOD.contains(from));
        Record::from_json(GOOD.replacen(from, to, 1).as_bytes())
    }

    #[test]
    fn a_record_is_read_and_other_fields_are_skipped() {
        let record = Record::from_json(GOOD.as_bytes()).unwrap();
        let expected = Record {
            message: b"hello".to_vec(),
            exe: FilePath::new("/usr/sbin/sshd").unwrap(),
            pid: 812,
            uid: 0,
            transport: b"syslog".to_vec(),
            time: Timestamp::from_unix_nanos(1_797_000_000_123_456_000).unwrap(),
        };
        assert_eq!(record, expected);
    }

    #[test]
    fn a_message_that_is_not_printable_text_comes_as_bytes() {
        let record = with(r#""hello""#, "[104,255,0]").unwrap();
        assert_eq!(record.message, b"h\xff\0");
        assert_eq!(with(r#""hello""#, "[]").unwrap().message, b"");
    }

    #[test]
    fn a_missing_null_repeated_or_malformed_field_refuses_the_record() {
        for (from, to) in [
            (r#""MESSAGE":"hello","#, ""),
            (r#""hello""#, "null"),
            // Repeated: an array of values.
            (r#""hello""#, r#"["hello","again"]"#),
            (r#""hello""#, "[[104],[105]]"),
            (r#""hello""#, "[104,256]"),
            (r#""hello""#, "[104,-1]"),
            (r#""hello""#, "5"),
            (r#""hello""#, r#"{"a":1}"#),
            (r#""_EXE":"/usr/sbin/sshd","#, ""),
            (r#""/usr/sbin/sshd""#, "[47,255]"),
            (r#""812""#, r#""-812""#),
            (r#""812""#, r#""+812""#),
            (r#""812""#, r#""""#),
            (r#""812""#, r#""4294967296""#),
            (r#""0""#, r#""root""#),
            (r#""_TRANSPORT":"syslog","#, ""),
            (r#""1797000000123456""#, r#""18446744073709551615""#),
            (r#""1797000000123456""#, r#""99999999999999999999""#),
            ("{", "["),
        ] {
            assert_eq!(with(from, to), None, "{to}");
        }
        for not_json in ["", "null", "[]", "\u{0}", &GOOD[..80]] {
            assert_eq!(Record::from_json(not_json.as_bytes()), None, "{not_json}");
        }
    }

    #[test]
    fn deep_nesting_cannot_exhaust_the_stack() {
        let deep = format!("{}1{}", "[".repeat(30_000), "]".repeat(30_000));
        // In a field that is skipped, it is skipped without recursion; in one that is read, it
        // is refused.
        assert!(with(r#"{"deep":[1,{"a":null}]}"#, &deep).is_some());
        assert_eq!(with(r#""hello""#, &deep), None);
    }
}

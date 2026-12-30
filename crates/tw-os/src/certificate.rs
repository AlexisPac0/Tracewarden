//! Whom a certificate speaks for, and whether it can speak for others (TW-NET-032, ADR 0060).
//!
//! It is read by programs without rights only: anyone can write one. Nothing is checked but what is asked.

use crate::base64;

/// What is known of a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// The name that it gives itself: anyone can take any.
    pub name: String,
    /// Whether it can vouch for others: one that cannot only speaks for itself, as the one that a tool makes for `localhost`.
    pub vouches: bool,
}

/// The longest name kept, in characters.
const LONGEST: usize = 120;

/// The number that Windows gives to the certificate itself, in what it keeps beside.
const ITSELF: u32 = 32;

/// Reads a certificate as it is in a file, in letters or not, or as the registry of Windows keeps it. `None` if it is none.
#[must_use]
pub fn read(bytes: &[u8]) -> Option<Certificate> {
    if bytes.first() == Some(&0x30) {
        return of_der(bytes);
    }
    if let Some(der) = of_registry(bytes) {
        return of_der(der);
    }
    let text = String::from_utf8_lossy(bytes);
    let start = [
        "-----BEGIN CERTIFICATE-----",
        "-----BEGIN TRUSTED CERTIFICATE-----",
    ]
    .iter()
    .find_map(|mark| text.find(mark).map(|at| at + mark.len()))?;
    let body = text[start..].split('-').next()?;
    // It may have been cut: the name comes first.
    let whole = body.len() / 4 * 4;
    of_der(&base64::decode(body.get(..whole).unwrap_or(body)).or_else(|| base64::decode(body))?)
}

/// The certificate among what the registry keeps: each part has a number, a mark, its length, and then what it is.
fn of_registry(mut bytes: &[u8]) -> Option<&[u8]> {
    let number = |bytes: &[u8], at: usize| {
        let four = bytes.get(at..at + 4)?.first_chunk()?;
        Some(u32::from_le_bytes(*four))
    };
    loop {
        let (id, len) = (number(bytes, 0)?, number(bytes, 8)?);
        let len = usize::try_from(len).ok()?;
        let rest = bytes.get(12..)?;
        if id == ITSELF {
            // It may have been cut.
            return Some(&rest[..len.min(rest.len())]);
        }
        bytes = rest.get(len..)?;
    }
}

/// One thing of a certificate: what it is, what is in it, and what comes after.
fn next(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 3 {
            return None;
        }
        let (size, rest) = rest.split_at_checked(count)?;
        let len = size
            .iter()
            .fold(0, |len, byte| len << 8 | usize::from(*byte));
        (len, rest)
    };
    // The whole may have been cut, and what is at its start is still there.
    let (inside, after) = rest.split_at(len.min(rest.len()));
    Some((tag, inside, after))
}

fn of_der(der: &[u8]) -> Option<Certificate> {
    const SEQUENCE: u8 = 0x30;
    const VERSION: u8 = 0xa0;
    const EXTENSIONS: u8 = 0xa3;
    let (tag, whole, _) = next(der)?;
    let (_, mut rest, _) = next(whole).filter(|_| tag == SEQUENCE)?;
    if rest.first() == Some(&VERSION) {
        rest = next(rest)?.2;
    }
    // Its number, how it is signed, by whom, and for how long.
    for _ in 0..4 {
        rest = next(rest)?.2;
    }
    let (tag, subject, mut rest) = next(rest)?;
    if tag != SEQUENCE {
        return None;
    }
    let mut vouches = true;
    while let Some((tag, inside, after)) = next(rest) {
        if tag == EXTENSIONS {
            vouches = next(inside).is_none_or(|(_, all, _)| can_vouch(all));
        }
        rest = after;
    }
    Some(Certificate {
        name: name(subject).unwrap_or_else(|| "without a name".to_owned()),
        vouches,
    })
}

/// Whether the extensions `all` let it vouch for others. Without the one that says it, old programs let it.
fn can_vouch(mut all: &[u8]) -> bool {
    /// `basicConstraints`, 2.5.29.19.
    const LIMITS: &[u8] = &[0x55, 0x1d, 0x13];
    const TEXT: u8 = 0x04;
    const TRUE: &[u8] = &[0x01, 0x01, 0xff];
    while let Some((_, one, after)) = next(all) {
        all = after;
        let Some((_, id, mut rest)) = next(one) else {
            continue;
        };
        if id != LIMITS {
            continue;
        }
        while let Some((tag, value, after)) = next(rest) {
            if tag == TEXT {
                return next(value).is_some_and(|(_, limits, _)| limits.starts_with(TRUE));
            }
            rest = after;
        }
    }
    true
}

/// The name in `subject`: the common one, or that of the organisation.
fn name(mut subject: &[u8]) -> Option<String> {
    const COMMON: &[u8] = &[0x55, 0x04, 0x03];
    const ORGANISATION: &[u8] = &[0x55, 0x04, 0x0a];
    const WIDE: u8 = 0x1e;
    let mut organisation = None;
    while let Some((_, mut set, after)) = next(subject) {
        subject = after;
        while let Some((_, pair, after)) = next(set) {
            set = after;
            let Some((_, id, value)) = next(pair) else {
                continue;
            };
            let Some((tag, value, _)) = next(value) else {
                continue;
            };
            let text = if tag == WIDE {
                let units: Vec<u16> = value
                    .chunks_exact(2)
                    .map(|two| u16::from_be_bytes([two[0], two[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                String::from_utf8_lossy(value).into_owned()
            };
            let text: String = text.trim().chars().take(LONGEST).collect();
            if text.is_empty() {
                continue;
            }
            if id == COMMON {
                return Some(text);
            }
            if id == ORGANISATION {
                organisation = Some(text);
            }
        }
    }
    organisation
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Made for this test, with `openssl req -x509`: `CN = Lab Root, O = Tracewarden`, that vouches for others.
    const ROOT: &str = include_str!("certificate/root.crt");
    /// `CN = localhost`, that does not.
    const LOCAL: &str = include_str!("certificate/localhost.crt");
    /// Only `O = Tracewarden Lab`.
    const NAMELESS: &str = include_str!("certificate/nameless.crt");

    fn der(pem: &str) -> Vec<u8> {
        let body: String = pem.lines().filter(|line| !line.starts_with('-')).collect();
        base64::decode(&body).unwrap()
    }

    #[test]
    fn a_certificate_says_its_name_and_whether_it_vouches() {
        let of = |pem: &str| {
            let read = read(pem.as_bytes()).unwrap();
            (read.name, read.vouches)
        };
        assert_eq!(of(ROOT), ("Lab Root".to_owned(), true));
        assert_eq!(of(LOCAL), ("localhost".to_owned(), false));
        assert_eq!(of(NAMELESS), ("Tracewarden Lab".to_owned(), true));
        assert_eq!(
            of(&format!("Subject: x\n{ROOT}\n{LOCAL}")),
            ("Lab Root".to_owned(), true)
        );
    }

    #[test]
    fn it_is_read_from_a_file_in_bytes_and_from_the_registry() {
        let der = der(ROOT);
        assert_eq!(read(&der).unwrap().name, "Lab Root");
        // Two other parts before: a hash, and a name that someone gave it.
        let mut kept = Vec::new();
        for (id, part) in [
            (3_u32, &b"01234567890123456789"[..]),
            (11, b"a\0b\0\0\0"),
            (32, &der),
        ] {
            kept.extend(id.to_le_bytes());
            kept.extend(1_u32.to_le_bytes());
            kept.extend(u32::try_from(part.len()).unwrap().to_le_bytes());
            kept.extend(part);
        }
        assert_eq!(read(&kept).unwrap().name, "Lab Root");
        // Cut, as a long one is on its way: its name is at the start.
        assert_eq!(read(&kept[..kept.len() - 120]).unwrap().name, "Lab Root");
        let pem = &ROOT[..ROOT.len() - 200];
        assert_eq!(read(pem.as_bytes()).unwrap().name, "Lab Root");
    }

    #[test]
    fn what_is_none_says_nothing() {
        for bytes in [
            &b""[..],
            b"hello",
            b"\x30",
            b"\x30\x80\x01",
            b"-----BEGIN CERTIFICATE-----\n!!",
            &[0xff; 40],
        ] {
            assert_eq!(read(bytes), None);
        }
    }

    proptest! {
        #[test]
        fn anything_can_be_read_without_harm(bytes in proptest::collection::vec(any::<u8>(), 0..400), at in 0_usize..600, by in any::<u8>()) {
            let _ = read(&bytes);
            let mut der = der(ROOT);
            let at = at % der.len();
            der[at] = by;
            let _ = read(&der);
        }
    }
}

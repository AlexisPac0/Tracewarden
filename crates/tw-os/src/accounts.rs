//! Accounts of Windows as the numbers that events hold (ADR 0031).
//!
//! Events and rules name a user by a number, as Linux does. Windows has a longer name, the SID, whose last part is a number too, and already
//! follows the same habit: people start at 1000.

/// The number of the account `sid`: 0 for Windows itself, which may do everything as root does; the last part for those of the machine or of its
/// domain, `500` for the first administrator and from `1000` for people; the kind of service for those of services.
#[must_use]
pub fn number(sid: &str) -> Option<u32> {
    let mut parts = sid.strip_prefix("S-1-")?.split('-');
    let authority: u64 = parts.next()?.parse().ok()?;
    let parts: Vec<u32> = parts.map(|part| part.parse().ok()).collect::<Option<_>>()?;
    match (authority, parts.as_slice()) {
        (5, [18]) => Some(0),
        // Accounts, of the machine or of a domain, then of Microsoft Entra.
        (5, [21, .., last]) | (12, [1, .., last]) => Some(*last),
        (_, [kind, ..]) => Some(*kind),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::number;

    #[test]
    fn each_account_has_the_number_that_rules_expect() {
        for (sid, expected) in [
            ("S-1-5-18", 0),
            ("S-1-5-19", 19),
            ("S-1-5-20", 20),
            ("S-1-5-21-1004336348-1177238915-682003330-500", 500),
            ("S-1-5-21-1004336348-1177238915-682003330-1001", 1001),
            // A service, and never a person: its last part can be anything.
            (
                "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
                80,
            ),
            ("S-1-5-90-0-1", 90),
        ] {
            assert_eq!(number(sid), Some(expected), "{sid}");
        }
        for sid in [
            "",
            "S-1-5",
            "S-1-5-x",
            "S-1-5-21-99999999999",
            "alice",
            "S-1-",
        ] {
            assert_eq!(number(sid), None, "{sid}");
        }
    }
}

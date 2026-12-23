//! One line of an access log, in the `combined` or `common` format of nginx and Apache:
//!
//! ```text
//! 203.0.113.7 - alice [23/Dec/2026:09:55:01 +0100] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.5"
//! ```
//!
//! The name of the user, the request, the referrer and the user agent are the client's. Both servers
//! write a quote inside them as `\x22` or `\"`, and a backslash as `\x5C` or `\\`: **the first bare
//! quote starts the request, whatever the client sent**, and the bracket just before it closes the
//! real time.

use std::net::IpAddr;

use tw_schema::{Timestamp, Verb};

/// What a line says. The texts are as the client sent them, `-` read as nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Line {
    pub(super) ip: IpAddr,
    pub(super) time: Timestamp,
    pub(super) request: Vec<u8>,
    pub(super) status: u16,
    /// How long the answer was; Apache writes `-` for an empty one.
    pub(super) size: Option<u64>,
    pub(super) referrer: Vec<u8>,
    pub(super) user_agent: Vec<u8>,
}

impl Line {
    /// Reads a line; `None` if it is not of a known format.
    pub(super) fn read(line: &[u8]) -> Option<Self> {
        let (before, rest) = split_at_quote(line)?;
        let (request, rest) = split_at_quote(rest)?;
        let mut after = rest.strip_prefix(b" ")?.splitn(2, |byte| *byte == b' ');
        let status = number(after.next()?, 3)?;
        let after = after.next().unwrap_or_default();
        let (referrer, user_agent) = quoted_pair(after);
        Some(Self {
            ip: address(before)?,
            time: time(before)?,
            request: unescaped(request),
            status: status.try_into().ok()?,
            size: size(after),
            referrer: unescaped(referrer),
            user_agent: unescaped(user_agent),
        })
    }

    /// What the request asks and of what: `GET` and `/.env` for `GET /.env HTTP/1.1`. When it is not
    /// a request, there is no verb, and all of it is the second.
    pub(super) fn verb_and_uri(&self) -> (Option<Verb>, &[u8]) {
        let request = self.request.as_slice();
        let read = || {
            let space = request.iter().position(|byte| *byte == b' ')?;
            let verb = std::str::from_utf8(&request[..space]).ok()?;
            let verb = Verb::new(verb).ok()?;
            let rest = &request[space + 1..];
            // HTTP/0.9 has no version. A path may hold spaces: servers write it as it came.
            let uri = match rest.iter().rposition(|byte| *byte == b' ') {
                Some(end) if rest[end + 1..].starts_with(b"HTTP/") => &rest[..end],
                _ => rest,
            };
            Some((verb, uri))
        };
        match read() {
            Some((verb, uri)) => (Some(verb), uri),
            None => (None, request),
        }
    }
}

/// What comes before the first bare quote, and after it.
fn split_at_quote(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut at = 0;
    while at < text.len() {
        match text[at] {
            b'"' => return Some((&text[..at], &text[at + 1..])),
            // Whatever comes next is not bare.
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
    None
}

/// The first two quoted texts: the referrer and the user agent. Empty if they are missing, as in
/// the `common` format.
fn quoted_pair(text: &[u8]) -> (&[u8], &[u8]) {
    let next = |text| {
        let (_, inside) = split_at_quote(text)?;
        split_at_quote(inside)
    };
    let Some((first, rest)) = next(text) else {
        return (b"", b"");
    };
    (first, next(rest).map_or(b"", |(second, _)| second))
}

/// The address: the first word or, after the name of the site (`example.org:443`), the second. The
/// second word of the other formats is always `-`, or what the client's `identd` says, which no
/// server asks for unless told to.
fn address(before: &[u8]) -> Option<IpAddr> {
    let mut words = before.split(|byte| *byte == b' ').take(2);
    words.find_map(|word| std::str::from_utf8(word).ok()?.parse().ok())
}

/// The number that `after` starts with.
fn size(after: &[u8]) -> Option<u64> {
    let digits = after.split(|byte| *byte == b' ').next()?;
    // `parse` would take a sign.
    let is_number = digits.iter().all(u8::is_ascii_digit);
    is_number.then(|| std::str::from_utf8(digits).ok()?.parse().ok())?
}

/// The time between brackets at the end of `before`: `[23/Dec/2026:09:55:01 +0100] `.
fn time(before: &[u8]) -> Option<Timestamp> {
    const MONTHS: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let before = before.strip_suffix(b"] ")?;
    let start = before.iter().rposition(|byte| *byte == b'[')?;
    let text = &before[start + 1..];
    // Fixed places: `23/Dec/2026:09:55:01 +0100`.
    let separators = [(2, b'/'), (6, b'/'), (11, b':'), (14, b':'), (17, b':')];
    if text.len() != 26 || separators.iter().any(|(at, byte)| text[*at] != *byte) {
        return None;
    }
    let two = |at: usize| number(&text[at..at + 2], 2).map(i64::from);
    let month = MONTHS.iter().position(|month| *month == &text[3..6])?;
    let day = two(0).filter(|day| (1..=31).contains(day))?;
    let year = number(&text[7..11], 4)?;
    let (hours, minutes, seconds) = (two(12)?, two(15)?, two(18)?);
    let offset = (two(22)? * 60 + two(24)?) * 60;
    let offset = match &text[20..22] {
        b" +" => offset,
        b" -" => -offset,
        _ => return None,
    };
    if hours > 23 || minutes > 59 || seconds > 60 {
        return None;
    }
    let days = days_since_1970(i64::from(year), i64::try_from(month).ok()? + 1, day);
    let seconds = days * 86_400 + hours * 3600 + minutes * 60 + seconds - offset;
    Timestamp::from_unix_nanos(i128::from(seconds) * 1_000_000_000).ok()
}

/// Days from 1970-01-01 to a date of the Gregorian calendar. Years are counted from March, so that
/// the day a leap year adds comes last.
fn days_since_1970(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    365 * year + year / 4 - year / 100 + year / 400 + day_of_year - 719_468
}

/// A number of at most `digits` digits, and nothing else.
fn number(text: &[u8], digits: usize) -> Option<u32> {
    let valid = !text.is_empty() && text.len() <= digits && text.iter().all(u8::is_ascii_digit);
    valid.then(|| {
        text.iter()
            .fold(0, |sum, digit| sum * 10 + u32::from(digit - b'0'))
    })
}

/// The text a server wrote with `\x22`, `\"` or `\n` in it, as the client sent it.
fn unescaped(text: &[u8]) -> Vec<u8> {
    if text == b"-" {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let (plain, len) = match after {
            [b'x', high, low, ..] => match (hex(*high), hex(*low)) {
                (Some(high), Some(low)) => (high << 4 | low, 3),
                _ => (byte, 0),
            },
            [b'n', ..] => (b'\n', 1),
            [b'r', ..] => (b'\r', 1),
            [b't', ..] => (b'\t', 1),
            [b'v', ..] => (0x0b, 1),
            [b'b', ..] => (0x08, 1),
            [b'f', ..] => (0x0c, 1),
            [b'"' | b'\\', ..] => (after[0], 1),
            _ => (byte, 0),
        };
        out.push(plain);
        rest = &after[len..];
    }
    out
}

/// The value of a hexadecimal digit.
pub(super) fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NGINX: &str = r#"203.0.113.7 - - [23/Dec/2026:09:55:01 +0100] "GET /a?b=1 HTTP/1.1" 404 153 "http://x/" "curl/8.5""#;

    fn read(line: &str) -> Option<Line> {
        Line::read(line.as_bytes())
    }

    fn with(from: &str, to: &str) -> Option<Line> {
        assert!(NGINX.contains(from), "{from}");
        read(&NGINX.replacen(from, to, 1))
    }

    fn asked(line: &Line) -> (Option<String>, String) {
        let (verb, uri) = line.verb_and_uri();
        let uri = String::from_utf8_lossy(uri).into_owned();
        (verb.map(|verb| verb.to_string()), uri)
    }

    #[test]
    fn a_line_is_read() {
        let line = read(NGINX).unwrap();
        let expected = Line {
            ip: "203.0.113.7".parse().unwrap(),
            time: Timestamp::from_unix_nanos(1_798_016_101_000_000_000).unwrap(),
            request: b"GET /a?b=1 HTTP/1.1".to_vec(),
            status: 404,
            size: Some(153),
            referrer: b"http://x/".to_vec(),
            user_agent: b"curl/8.5".to_vec(),
        };
        assert_eq!(line, expected);
        assert_eq!(asked(&line), (Some("GET".to_owned()), "/a?b=1".to_owned()));
        assert_eq!(line.time.to_string(), "2026-12-23T08:55:01Z");
    }

    #[test]
    fn the_other_formats_are_read() {
        // `common`: nothing after the size.
        let line = with(r#" "http://x/" "curl/8.5""#, "").unwrap();
        assert!(line.referrer.is_empty() && line.user_agent.is_empty());
        // Debian's `vhost_combined`: the site first.
        let line = with("203.0.113.7", "example.org:443 2001:db8::7").unwrap();
        assert_eq!(line.ip.to_string(), "2001:db8::7");
        for (written, size) in [("-", None), ("+5", None), ("0", Some(0))] {
            assert_eq!(with("153", written).unwrap().size, size);
        }
        // More at the end.
        assert!(read(&format!("{NGINX} \"-\" rt=0.1")).is_some());
        // Nothing was sent.
        let line = with("GET /a?b=1 HTTP/1.1", "-").unwrap();
        assert_eq!(asked(&line), (None, String::new()));
    }

    #[test]
    fn what_a_client_writes_cannot_pass_for_another_part() {
        // The name of a user, as nginx then Apache write it: it holds a whole line of its own.
        for quote in [r"\x22", r#"\""#] {
            let forged = format!(
                "x 6.6.6.6 [01/Jan/2020:00:00:00 +0000] {quote}GET / HTTP/1.1{quote} 200 1"
            );
            let line = with("- - [", &format!("- {forged} [")).unwrap();
            assert_eq!(line, read(NGINX).unwrap(), "{quote}");
        }
        // A path that closes the quotes.
        let line = with("/a?b=1", r"/\x22 200 1 \x22-\x22").unwrap();
        assert_eq!(
            (line.status, asked(&line).1.as_str()),
            (404, "/\" 200 1 \"-\"")
        );
        // A backslash that would free the quote after it.
        for (written, sent) in [(r"/\x5C", "/\\"), (r"/\\", "/\\")] {
            let line = with("/a?b=1 HTTP/1.1", written).unwrap();
            assert_eq!((line.status, asked(&line).1.as_str()), (404, sent));
        }
    }

    #[test]
    fn what_is_not_a_request_has_no_verb() {
        let request = |text: &str| asked(&with("GET /a?b=1 HTTP/1.1", text).unwrap());
        let verb = |verb: &str, uri: &str| (Some(verb.to_owned()), uri.to_owned());
        assert_eq!(request("GET /a b HTTP/1.1"), verb("GET", "/a b"));
        assert_eq!(request("GET /a"), verb("GET", "/a"));
        assert_eq!(request("GET /a HTTP"), verb("GET", "/a HTTP"));
        assert_eq!(request("OPTIONS * HTTP/1.0"), verb("OPTIONS", "*"));
        for text in ["", "hello", "get / HTTP/1.1"] {
            assert_eq!(request(text), (None, text.to_owned()));
        }
        let tls = with("GET /a?b=1 HTTP/1.1", r"\x16\x03\x01 \xFF\xg").unwrap();
        assert_eq!(tls.verb_and_uri(), (None, &b"\x16\x03\x01 \xff\\xg"[..]));
    }

    #[test]
    fn escapes_are_undone_once() {
        assert_eq!(unescaped(br#"a\"b\\n\x5Cx41\t\q\"#), b"a\"b\\n\\x41\t\\q\\");
        assert_eq!(unescaped(br"\x4"), br"\x4");
    }

    #[test]
    fn times_are_read_in_any_zone_and_month() {
        let time = |text: &str| {
            let line = with("23/Dec/2026:09:55:01 +0100", text)?;
            Some(line.time.to_string())
        };
        for (text, expected) in [
            ("29/Feb/2028:23:59:59 +0000", "2028-02-29T23:59:59Z"),
            ("01/Mar/2028:00:00:00 +0000", "2028-03-01T00:00:00Z"),
            ("01/Mar/2027:00:00:00 +0000", "2027-03-01T00:00:00Z"),
            ("01/Jan/2027:00:30:00 +0530", "2026-12-31T19:00:00Z"),
            ("31/Dec/2026:20:00:00 -0700", "2027-01-01T03:00:00Z"),
            ("01/Jan/1970:00:00:00 +0000", "1970-01-01T00:00:00Z"),
            ("15/Jun/2000:12:00:00 +0000", "2000-06-15T12:00:00Z"),
            ("15/Jun/2100:12:00:00 +0000", "2100-06-15T12:00:00Z"),
        ] {
            assert_eq!(time(text).as_deref(), Some(expected));
        }
        for bad in [
            "",
            "23/dec/2026:09:55:01 +0100",
            "00/Dec/2026:09:55:01 +0100",
            "32/Dec/2026:09:55:01 +0100",
            "23/Dec/2026:24:55:01 +0100",
            "23/Dec/2026:09:60:01 +0100",
            "23/Dec/2026:09:55:61 +0100",
            "23/Dec/2026:09:55:01 *0100",
            "23/Dec/2026:09:55:01 +01:0",
            "23/Dec/2026 09:55:01 +0100",
            "3/Dec/2026:09:55:01 +01000",
            "2026-12-23T09:55:01+01:000",
        ] {
            assert_eq!(time(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_line_of_another_format_is_refused() {
        for (from, to) in [
            ("203.0.113.7", "client.example"),
            ("203.0.113.7 -", "- - 203.0.113.7"),
            (" 404 ", " - "),
            (" 404 ", " 4040 "),
            (" 404 ", "404 "),
            ("[23/Dec/2026:09:55:01 +0100] ", ""),
            ("] \"", "]  \""),
            ("GET", "\"GET"),
        ] {
            assert_eq!(with(from, to), None, "{to}");
        }
        for bad in ["", "\"", "\"\"", "\\", r#"{"level":"info"}"#, &NGINX[..60]] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }
}

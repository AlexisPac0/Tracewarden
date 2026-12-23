//! A request spelled one way.
//!
//! `/%2e%2e/`, `/%252e%252e/` and `/..%c0%af` ask for the same thing. `UNION/**/SELECT` and
//! `union+select` too. Everything is undone here once, so that the lists of [`super::signs`] hold
//! plain words.

use super::line::hex;

/// How many times a percent sign is undone: attackers write `%252e` for servers that do it twice.
const ROUNDS: usize = 3;

/// The path and the query of a request, decoded, in lowercase, with `/` for `\` and one space for any
/// blank. The path is not simplified: its `..` are what is looked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Plain {
    pub(super) path: Vec<u8>,
    pub(super) query: Vec<u8>,
}

impl Plain {
    pub(super) fn of(uri: &[u8]) -> Self {
        let uri = without_site(uri);
        let mark = uri.iter().position(|byte| *byte == b'?');
        let (path, query) = match mark {
            Some(mark) => (&uri[..mark], &uri[mark + 1..]),
            None => (uri, &b""[..]),
        };
        let query: Vec<u8> = query
            .iter()
            .map(|byte| if *byte == b'+' { b' ' } else { *byte })
            .collect();
        Self {
            path: plain(path),
            query: plain(&query),
        }
    }

    /// The names between the slashes of the path, empty ones left out.
    pub(super) fn names(&self) -> impl Iterator<Item = &[u8]> {
        self.path
            .split(|byte| *byte == b'/')
            .filter(|name| !name.is_empty())
    }
}

/// `/a` for `http://example.org/a`: the form clients use with a proxy.
fn without_site(uri: &[u8]) -> &[u8] {
    let rest = [&b"http://"[..], b"https://"]
        .into_iter()
        .find_map(|scheme| uri.strip_prefix(scheme));
    match rest {
        Some(rest) => {
            let end = rest.iter().position(|byte| matches!(byte, b'/' | b'?'));
            &rest[end.unwrap_or(rest.len())..]
        }
        None => uri,
    }
}

/// `text` decoded, then put in one form.
pub(super) fn plain(text: &[u8]) -> Vec<u8> {
    let mut text = text.to_vec();
    for _ in 0..ROUNDS {
        if !undo_percents(&mut text) {
            break;
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let (byte, len) = match rest {
            // Longer UTF-8 than allowed for `.`, `/` and `\`: some decoders accept it.
            [0xc0, 0xae, ..] => (b'.', 2),
            [0xc0, 0xaf, ..] | [0xc1, 0x9c, ..] => (b'/', 2),
            [b'\\', ..] => (b'/', 1),
            // A comment stands for a blank in SQL.
            [b'/', b'*', inside @ ..] => match inside.windows(2).position(|two| two == b"*/") {
                Some(end) => (b' ', end + 4),
                None => (b'/', 1),
            },
            [0, ..] => {
                at += 1;
                continue;
            }
            [byte, ..] if byte.is_ascii_whitespace() || *byte == 0x0b => (b' ', 1),
            _ => (rest[0].to_ascii_lowercase(), 1),
        };
        at += len;
        if byte != b' ' || out.last() != Some(&b' ') {
            out.push(byte);
        }
    }
    out
}

/// Undoes `%2e` and `%u002e` once, in place; returns whether there was any.
fn undo_percents(text: &mut Vec<u8>) -> bool {
    let (mut from, mut to) = (0, 0);
    while from < text.len() {
        let (byte, len) = match &text[from..] {
            [b'%', b'u' | b'U', b'0', b'0', high, low, ..] => pair(*high, *low).map(|b| (b, 6)),
            [b'%', high, low, ..] => pair(*high, *low).map(|b| (b, 3)),
            _ => None,
        }
        .unwrap_or((text[from], 1));
        // It never grows: `to` is at most `from`.
        text[to] = byte;
        from += len;
        to += 1;
    }
    let changed = to != text.len();
    text.truncate(to);
    changed
}

fn pair(high: u8, low: u8) -> Option<u8> {
    Some(hex(high)? << 4 | hex(low)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(uri: &str) -> (String, String) {
        let Plain { path, query } = Plain::of(uri.as_bytes());
        let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
        (text(path), text(query))
    }

    #[test]
    fn many_spellings_are_one() {
        for path in [
            "/../../etc/passwd",
            "/%2e%2e/%2E%2E/etc/passwd",
            "/..%2f..%2fetc%2fpasswd",
            "/..%5c..\\etc/passwd",
            "/%252e%252e/%25252e%25252e/etc/passwd",
            "/%c0%ae%c0%ae/..%c0%afetc/passwd",
            "/%u002e%u002E/..%c1%9cetc/PASSWD",
            "/..%00/../etc/pass%00wd",
            "http://site.example/../../etc/passwd",
        ] {
            assert_eq!(of(path).0, "/../../etc/passwd", "{path}");
        }
        for query in [
            "?a=1 union select",
            "?a=1+UNION+SELECT",
            "?a=1%20union%0a%09select",
            "?a=1/**/union/*x y*/select",
            "?a=1%2f%2a%2a%2funion%0bselect",
        ] {
            assert_eq!(of(query).1, "a=1 union select", "{query}");
        }
    }

    #[test]
    fn what_is_not_encoded_stays() {
        assert_eq!(of("/a%2"), ("/a%2".to_owned(), String::new()));
        assert_eq!(of("/100%/%zz"), ("/100%/%zz".to_owned(), String::new()));
        assert_eq!(of("/a?b?c"), ("/a".to_owned(), "b?c".to_owned()));
        // A plus is a blank in the query only, and only a bare one.
        assert_eq!(of("/c++?c%2b%2b+"), ("/c++".to_owned(), "c++ ".to_owned()));
        assert_eq!(of("/a%3fb"), ("/a?b".to_owned(), String::new()));
        assert_eq!(of("/*a"), ("/*a".to_owned(), String::new()));
        assert_eq!(of(""), (String::new(), String::new()));
        assert_eq!(of("http://site.example?q"), (String::new(), "q".to_owned()));
    }

    #[test]
    fn names_are_between_the_slashes() {
        let plain = Plain::of(b"//A/%2e%2e/b.php/");
        let names: Vec<&[u8]> = plain.names().collect();
        assert_eq!(names, [&b"a"[..], b"..", b"b.php"]);
    }
}

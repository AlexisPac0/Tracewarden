//! The one way Tracewarden shows untrusted text in a log, an error or a terminal.
//!
//! Usernames, paths, arguments and file names are chosen by whoever attacks. Shown raw, they can
//! end a log line and forge the next, clear a screen, write the clipboard, or reorder what a
//! reader sees. Here every character that is not plainly printable is written `\u{..}`, visible
//! rather than dropped, and every backslash is doubled so input cannot imitate an escape. Bytes
//! that are not UTF-8 are written `\xNN`.
//!
//! Quotes are kept: a caller that puts text between quotes escapes them itself, with
//! [`quoted`].
//!
//! ```
//! use tw_schema::escape::{escaped, quoted};
//!
//! assert_eq!(escaped("root\u{1b}[2J").to_string(), r"root\u{1b}[2J");
//! assert_eq!(escaped(b"caf\xe9").to_string(), r"caf\xe9");
//! assert_eq!(quoted("a\" b").to_string(), r#""a\" b""#);
//! ```

use std::fmt::{self, Write as _};

/// Whether `c` can be shown as it is: not a control character, a line or paragraph separator, a
/// bidirectional control, or any other invisible or combining character. A backslash is
/// printable, though it is doubled when escaping.
#[must_use]
pub fn is_printable(c: char) -> bool {
    matches!(c, '"' | '\'' | '\\') || c.escape_debug().len() == 1
}

/// Writes `c`, escaped if it must be.
///
/// # Errors
///
/// Fails only if `out` does.
pub fn write_char(out: &mut impl fmt::Write, c: char) -> fmt::Result {
    match c {
        '\\' => out.write_str(r"\\"),
        c if is_printable(c) => out.write_char(c),
        c => write!(out, "\\u{{{:x}}}", u32::from(c)),
    }
}

/// `text`, escaped when displayed.
pub fn escaped<T: AsRef<[u8]> + ?Sized>(text: &T) -> Escaped<'_> {
    Escaped {
        bytes: text.as_ref(),
        max_chars: usize::MAX,
        quotes: false,
        backslashes: true,
    }
}

/// `text` between double quotes, escaped when displayed; a `"` inside is written `\"`, so the
/// text cannot pass for its own end.
pub fn quoted<T: AsRef<[u8]> + ?Sized>(text: &T) -> Escaped<'_> {
    Escaped {
        quotes: true,
        ..escaped(text)
    }
}

/// Untrusted text, safe to display. Made by [`escaped`] and [`quoted`].
#[derive(Debug, Clone, Copy)]
pub struct Escaped<'a> {
    bytes: &'a [u8],
    max_chars: usize,
    quotes: bool,
    backslashes: bool,
}

impl Escaped<'_> {
    /// Shows at most `max_chars` characters of the text, then an ellipsis if there were more. A
    /// character written as an escape counts for one.
    #[must_use]
    pub fn at_most(self, max_chars: usize) -> Self {
        Self { max_chars, ..self }
    }
}

impl Escaped<'_> {
    /// Leaves each backslash as it is: for a person who reads a path of Windows, or copies a command. The text can then imitate an escape,
    /// but still holds only printable characters. Between quotes they are doubled whatever is asked, or the text could pass for its own end.
    #[must_use]
    pub fn with_plain_backslashes(self) -> Self {
        Self {
            backslashes: self.quotes,
            ..self
        }
    }
}

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.quotes {
            f.write_char('"')?;
        }
        let mut left = self.max_chars;
        // Whether there is room for one more character; if not, says that text was cut.
        let mut room = |f: &mut fmt::Formatter<'_>| {
            let room = left > 0;
            left = left.saturating_sub(1);
            if room {
                Ok(true)
            } else {
                f.write_char('…').map(|()| false)
            }
        };
        'text: for chunk in self.bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                if !room(f)? {
                    break 'text;
                }
                match c {
                    '"' if self.quotes => f.write_str("\\\"")?,
                    '\\' if !self.backslashes => f.write_char(c)?,
                    c => write_char(f, c)?,
                }
            }
            for byte in chunk.invalid() {
                if !room(f)? {
                    break 'text;
                }
                write!(f, "\\x{byte:02x}")?;
            }
        }
        if self.quotes {
            f.write_char('"')?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dangerous_character_is_shown_as_an_escape() {
        for (c, shown) in [
            ('\0', r"\u{0}"),
            ('\t', r"\u{9}"),
            ('\n', r"\u{a}"),
            ('\r', r"\u{d}"),
            ('\u{7}', r"\u{7}"),
            ('\u{1b}', r"\u{1b}"),
            ('\u{7f}', r"\u{7f}"),
            // C1 codes: a terminal reads 0x9b as the start of an escape sequence.
            ('\u{9b}', r"\u{9b}"),
            ('\u{200e}', r"\u{200e}"),
            ('\u{200f}', r"\u{200f}"),
            ('\u{2028}', r"\u{2028}"),
            ('\u{2029}', r"\u{2029}"),
            ('\u{202a}', r"\u{202a}"),
            ('\u{202e}', r"\u{202e}"),
            ('\u{2066}', r"\u{2066}"),
            ('\u{2069}', r"\u{2069}"),
            // Invisible: two names that differ by one look the same.
            ('\u{200b}', r"\u{200b}"),
            ('\u{feff}', r"\u{feff}"),
            ('\u{ad}', r"\u{ad}"),
            // Combining: it would merge with what comes before it.
            ('\u{301}', r"\u{301}"),
        ] {
            assert!(!is_printable(c), "{shown}");
            assert_eq!(escaped(&c.to_string()).to_string(), shown);
        }
    }

    #[test]
    fn printable_text_is_kept_and_backslashes_are_doubled() {
        for c in ['a', 'é', ' ', '"', '\'', '\\', '→', '漢', '🦀'] {
            assert!(is_printable(c), "{c:?}");
        }
        assert_eq!(escaped("é \"it's\" 漢→🦀").to_string(), "é \"it's\" 漢→🦀");
        assert_eq!(escaped(r"a\u{a}").to_string(), r"a\\u{a}");
    }

    #[test]
    fn bytes_that_are_not_utf8_are_shown_one_by_one() {
        assert_eq!(escaped(b"\xff\x00a\xc3").to_string(), r"\xff\u{0}a\xc3");
        // The same text written out is not the same bytes, and does not look like them.
        assert_eq!(escaped(r"\xff").to_string(), r"\\xff");
    }

    #[test]
    fn quoted_text_cannot_end_its_own_quotes() {
        assert_eq!(quoted("").to_string(), r#""""#);
        assert_eq!(quoted(r#"a" (9)"#).to_string(), r#""a\" (9)""#);
        assert_eq!(quoted(r#"a\"#).to_string(), r#""a\\""#);
        assert_eq!(quoted(b"\xff\n").to_string(), r#""\xff\u{a}""#);
    }

    #[test]
    fn backslashes_can_be_left_but_not_between_quotes() {
        let path = "C:\\Users\u{202e}";
        let plain = escaped(path).with_plain_backslashes().to_string();
        assert_eq!(plain, r"C:\Users\u{202e}");
        let quoted = quoted(r#"a\"#).with_plain_backslashes().to_string();
        assert_eq!(quoted, r#""a\\""#);
    }

    #[test]
    fn long_text_is_cut_by_characters_and_says_so() {
        assert_eq!(escaped("abc").at_most(3).to_string(), "abc");
        assert_eq!(escaped("abcd").at_most(3).to_string(), "abc…");
        assert_eq!(escaped("\n\n\n").at_most(2).to_string(), r"\u{a}\u{a}…");
        assert_eq!(escaped(b"a\xff\xfe").at_most(2).to_string(), r"a\xff…");
        assert_eq!(quoted("abcd").at_most(3).to_string(), r#""abc…""#);
        assert_eq!(escaped("").at_most(0).to_string(), "");
    }
}

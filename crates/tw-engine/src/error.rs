//! Errors in a rule file: which file, where in it, and why.

use std::fmt;
use std::path::{Path, PathBuf};

/// Longest value quoted in an error, in characters, before it is cut with an ellipsis.
const MAX_QUOTED_CHARS: usize = 64;

/// Longest message kept from the TOML parser, in characters.
const MAX_MESSAGE_CHARS: usize = 300;

/// Why a value was refused, and where it starts in the file (a byte offset), when known.
pub(crate) type Refusal = (Option<usize>, String);

/// A rule file was refused.
///
/// It is shown as `file:line:column: message` when the position is known. Values from the
/// file are escaped in the message: it is safe to log and to show in a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    file: PathBuf,
    position: Option<Position>,
    message: String,
}

/// A place in a rule file, counted from 1; the column counts characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    /// The line.
    pub line: usize,
    /// The character in the line.
    pub column: usize,
}

impl RuleError {
    /// An error about `file`, at byte `offset` of its `text` when known.
    pub(crate) fn new(file: &Path, text: &str, offset: Option<usize>, message: String) -> Self {
        Self {
            file: file.to_path_buf(),
            position: offset.map(|offset| position(text, offset)),
            message,
        }
    }

    /// The rule file.
    #[must_use]
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Where in the file, when known.
    #[must_use]
    pub fn position(&self) -> Option<Position> {
        self.position
    }

    /// What is wrong, already escaped.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let file = escape_text(&self.file.to_string_lossy(), usize::MAX);
        match self.position {
            Some(Position { line, column }) => write!(f, "{file}:{line}:{column}: "),
            None => write!(f, "{file}: "),
        }?;
        f.write_str(&self.message)
    }
}

impl std::error::Error for RuleError {}

/// The line and column of byte `offset` in `text`.
fn position(text: &str, offset: usize) -> Position {
    let mut end = offset.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let before = &text[..end];
    let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
    Position {
        line: before.matches('\n').count() + 1,
        column: before[line_start..].chars().count() + 1,
    }
}

/// `value` in double quotes, escaped and cut, for an error message.
pub(crate) fn quote(value: &str) -> String {
    format!("\"{}\"", escape_text(value, MAX_QUOTED_CHARS))
}

/// A message from the TOML parser, which may quote the file, escaped and cut.
pub(crate) fn escape_message(message: &str) -> String {
    escape_text(message.trim_end(), MAX_MESSAGE_CHARS)
}

/// At most `max_chars` characters of `text`, with every character Rust would escape in a debug
/// string (controls, line separators, bidirectional and other invisible characters, the
/// backslash) written as an escape, so the text can neither forge a log line nor drive a
/// terminal. Quotes are kept as they are.
fn escape_text(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (index, c) in text.chars().enumerate() {
        if index == max_chars {
            out.push('…');
            break;
        }
        if matches!(c, '"' | '\'') {
            out.push(c);
        } else {
            out.extend(c.escape_debug());
        }
    }
    out
}

/// A display check shared by titles and descriptions: no control character, line separator,
/// bidirectional control or other character that would be escaped when shown.
pub(crate) fn is_plain(c: char) -> bool {
    matches!(c, '"' | '\'' | '\\') || c.escape_debug().len() == 1
}

#[cfg(test)]
mod tests {
    use super::{escape_text, is_plain, position};

    #[test]
    fn positions_count_lines_and_characters() {
        let text = "ab\néé = 1\n";
        assert_eq!((position(text, 0).line, position(text, 0).column), (1, 1));
        let at = text.find('=').unwrap_or_default();
        assert_eq!((position(text, at).line, position(text, at).column), (2, 4));
        assert_eq!(position(text, 10_000).line, 3);
    }

    #[test]
    fn escaping_covers_controls_and_bidi_and_cuts() {
        assert_eq!(
            escape_text("a\u{1b}[\u{202e}\\\"é", 100),
            "a\\u{1b}[\\u{202e}\\\\\"é"
        );
        assert_eq!(escape_text("abcdef", 3), "abc…");
        for c in [
            '\n', '\t', '\u{1b}', '\u{2028}', '\u{202e}', '\u{2066}', '\u{feff}',
        ] {
            assert!(!is_plain(c), "{c:?}");
        }
        for c in ['a', 'é', ' ', '"', '\'', '\\', '→'] {
            assert!(is_plain(c), "{c:?}");
        }
    }
}

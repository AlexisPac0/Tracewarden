//! Errors in a rule file: which file, where in it, and why.

use std::fmt;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use tw_schema::escape::{escaped, quoted};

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
        let file = escaped(self.file.as_os_str().as_bytes());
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
    quoted(value).at_most(MAX_QUOTED_CHARS).to_string()
}

/// A message from the TOML parser, which may quote the file, escaped and cut.
pub(crate) fn escape_message(message: &str) -> String {
    escaped(message.trim_end())
        .at_most(MAX_MESSAGE_CHARS)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::{escape_message, position, quote};

    #[test]
    fn positions_count_lines_and_characters() {
        let text = "ab\néé = 1\n";
        assert_eq!((position(text, 0).line, position(text, 0).column), (1, 1));
        let at = text.find('=').unwrap_or_default();
        assert_eq!((position(text, at).line, position(text, at).column), (2, 4));
        assert_eq!(position(text, 10_000).line, 3);
    }
    #[test]
    fn quoted_values_and_parser_messages_are_escaped_and_cut() {
        assert_eq!(quote("a\u{1b}\"b"), r#""a\u{1b}\"b""#);
        assert_eq!(quote(&"x".repeat(65)), format!("\"{}…\"", "x".repeat(64)));
        assert_eq!(escape_message("a\u{202e}b \n"), r"a\u{202e}b");
        let cut = escape_message(&"x".repeat(301));
        assert_eq!(cut, format!("{}…", "x".repeat(300)));
    }
}

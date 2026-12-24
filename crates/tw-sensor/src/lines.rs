//! What a program writes, cut into lines, without ever holding a line of any size.

use tw_schema::RawText;

/// Longest line kept, in bytes: what a log event holds.
const MAX_LINE: usize = RawText::MAX_LEN;

/// How much is read at once.
pub(crate) const CHUNK: usize = 16 * 1024;

/// What came next.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// A line, without its end.
    Line(Vec<u8>),
    /// A line longer than [`MAX_LINE`], which was skipped.
    TooLong,
    /// Nothing for now.
    Nothing,
    /// The program closed its output.
    End,
}

/// Cuts a stream of bytes into lines, holding at most [`MAX_LINE`] and a chunk.
#[derive(Debug, Default)]
pub(crate) struct Lines {
    held: Vec<u8>,
    /// How many of the bytes held were searched already, and hold no end of line.
    searched: usize,
    /// Whether the start of the current line was thrown away.
    too_long: bool,
}

impl Lines {
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.held.extend_from_slice(bytes);
    }

    /// The next whole line. Empty ones are skipped.
    pub(crate) fn next(&mut self) -> Option<Next> {
        loop {
            let end = self.held[self.searched..]
                .iter()
                .position(|byte| *byte == b'\n');
            let Some(end) = end.map(|end| self.searched + end) else {
                self.searched = self.held.len();
                if self.held.len() > MAX_LINE {
                    self.held.clear();
                    self.searched = 0;
                    self.too_long = true;
                }
                return None;
            };
            let mut line: Vec<u8> = self.held.drain(..=end).collect();
            line.pop();
            self.searched = 0;
            if std::mem::take(&mut self.too_long) || line.len() > MAX_LINE {
                return Some(Next::TooLong);
            }
            if !line.is_empty() {
                return Some(Next::Line(line));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str) -> Option<Next> {
        Some(Next::Line(text.as_bytes().to_vec()))
    }

    #[test]
    fn lines_are_cut_wherever_the_chunks_fall() {
        let text = b"one\n\ntwo\nthree\nfour";
        for size in 1..=text.len() {
            let mut lines = Lines::default();
            let mut found = Vec::new();
            for chunk in text.chunks(size) {
                lines.push(chunk);
                while let Some(next) = lines.next() {
                    found.push(next);
                }
            }
            let expected: Vec<Next> = ["one", "two", "three"].map(|t| line(t).unwrap()).into();
            assert_eq!(found, expected, "chunks of {size}");
        }
    }

    #[test]
    fn a_line_too_long_is_skipped_without_being_held() {
        let mut lines = Lines::default();
        for _ in 0..100 {
            lines.push(&[b'a'; CHUNK]);
            assert_eq!(lines.next(), None);
            assert!(lines.held.len() <= MAX_LINE + CHUNK);
        }
        lines.push(b"a\nnext\n");
        assert_eq!(lines.next(), Some(Next::TooLong));
        assert_eq!(lines.next(), line("next"));
        assert_eq!(lines.next(), None);
    }

    #[test]
    fn the_longest_line_kept_is_exactly_the_limit() {
        for (len, kept) in [(MAX_LINE, true), (MAX_LINE + 1, false)] {
            let mut lines = Lines::default();
            let mut text = vec![b'a'; len];
            text.push(b'\n');
            lines.push(&text);
            assert_eq!(lines.next() != Some(Next::TooLong), kept, "{len}");
        }
    }
}

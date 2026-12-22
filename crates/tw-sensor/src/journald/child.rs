//! `journalctl` as a child process, read line by line without ever holding a line of any size.

use std::ffi::OsString;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use tw_schema::RawText;

/// Longest line kept, in bytes: what a log event holds. `journalctl` replaces a field longer than
/// 4 KiB by `null`, so a record never gets close.
const MAX_LINE: usize = RawText::MAX_LEN;

/// How much is read at once.
const CHUNK: usize = 16 * 1024;

/// How long a program that closed its output has to exit.
const EXIT_DEADLINE: Duration = Duration::from_secs(1);

/// What [`Reader::next`] found.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Next {
    /// A line, without its end.
    Line(Vec<u8>),
    /// A line longer than [`MAX_LINE`], which was skipped.
    TooLong,
    /// Nothing for now.
    Nothing,
    /// The program closed its output.
    End,
}

/// A running program and its output. Dropping it kills the program.
#[derive(Debug)]
pub(super) struct Reader {
    child: Child,
    output: ChildStdout,
    lines: Lines,
}

impl Reader {
    /// Runs `program`, a full path, with an empty environment: nothing in it can change what
    /// `journalctl` does. Its own errors go to this process's stderr.
    pub(super) fn spawn(
        program: &Path,
        args: impl IntoIterator<Item = OsString>,
    ) -> io::Result<Self> {
        let mut child = Command::new(program)
            // Without `--quiet`, `-- Boot … --` lines come between the records.
            .args(["--quiet", "--no-pager", "--output=json"])
            .args(args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        match child.stdout.take() {
            Some(output) => Ok(Self {
                child,
                output,
                lines: Lines::default(),
            }),
            None => {
                stop(&mut child);
                Err(io::Error::other("the program has no output"))
            }
        }
    }

    /// The next line, waiting for it at most `wait`.
    pub(super) fn next(&mut self, wait: Duration) -> io::Result<Next> {
        if let Some(line) = self.lines.next() {
            return Ok(line);
        }
        let mut fds = [PollFd::new(self.output.as_fd(), PollFlags::POLLIN)];
        let timeout = PollTimeout::try_from(wait).unwrap_or(PollTimeout::MAX);
        match poll(&mut fds, timeout) {
            Ok(0) | Err(Errno::EINTR) => return Ok(Next::Nothing),
            Ok(_) => {}
            Err(error) => return Err(error.into()),
        }
        let mut chunk = [0_u8; CHUNK];
        match self.output.read(&mut chunk) {
            // A last line without an end was cut: it is read again from the cursor.
            Ok(0) => Ok(Next::End),
            Ok(len) => {
                self.lines.push(&chunk[..len]);
                Ok(self.lines.next().unwrap_or(Next::Nothing))
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(Next::Nothing),
            Err(error) => Err(error),
        }
    }

    /// The exit status, once the output ended. A program that does not exit is killed.
    pub(super) fn finish(&mut self) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + EXIT_DEADLINE;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(5));
        }
        self.child.kill()?;
        self.child.wait()
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        stop(&mut self.child);
    }
}

fn stop(child: &mut Child) {
    // Fails only if it already exited.
    let _ = child.kill();
    let _ = child.wait();
}

/// Cuts a stream of bytes into lines, holding at most [`MAX_LINE`] and a chunk.
#[derive(Debug, Default)]
struct Lines {
    held: Vec<u8>,
    /// How many of the bytes held were searched already, and hold no end of line.
    searched: usize,
    /// Whether the start of the current line was thrown away.
    too_long: bool,
}

impl Lines {
    fn push(&mut self, bytes: &[u8]) {
        self.held.extend_from_slice(bytes);
    }

    /// The next whole line. Empty ones are skipped.
    fn next(&mut self) -> Option<Next> {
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

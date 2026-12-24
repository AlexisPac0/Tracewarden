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

use crate::lines::{CHUNK, Lines, Next};

/// How long a program that closed its output has to exit.
const EXIT_DEADLINE: Duration = Duration::from_secs(1);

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

//! Unix sockets on Windows, with what the ones of Linux do and these do not.
//!
//! On Linux, closing a socket ends the read that another thread waits in, and what had arrived can still be read. On Windows it does neither.
//! So the system is never asked to wait: a read, or a write, tries, sleeps a little, and looks whether the socket was closed.
//!
//! On Linux again, whoever writes to a socket that the other end closed is told at once. Here it is not, and what it wrote would be lost. So
//! the end that closes says it first, then reads for a moment what the other was still writing.

use std::io::{self, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// The first sleep, then the longest: a program that talks gets its answer at once, and one that is silent costs nothing.
const SLEEPS: (Duration, Duration) = (Duration::from_micros(200), Duration::from_millis(40));

/// How long the end that closes still reads: more than what `tw-sensor` takes to see it.
const LAST_WORDS: Duration = Duration::from_millis(250);

/// A connection. Clones share its settings, as on Linux.
#[derive(Debug)]
pub struct UnixStream {
    inner: uds_windows::UnixStream,
    shared: Arc<Shared>,
}

#[derive(Debug, Default)]
struct Shared {
    /// Whether the owner wants an error rather than a wait.
    is_nonblocking: AtomicBool,
    /// When this end was closed for reading.
    reading_over: Mutex<Option<Instant>>,
    is_writing_over: AtomicBool,
    limits: Mutex<Limits>,
}

/// How long a read and a write may wait.
#[derive(Debug, Clone, Copy, Default)]
struct Limits {
    read: Option<Duration>,
    write: Option<Duration>,
}

impl UnixStream {
    /// Connects to the socket at `path`.
    ///
    /// # Errors
    ///
    /// `NotFound` if there is none, `ConnectionRefused` if nobody listens on it, `PermissionDenied` if its access list says no.
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        uds_windows::UnixStream::connect(path)
            .map_err(|error| match std::fs::symlink_metadata(path) {
                // The system says that the address is wrong.
                Err(missing) if missing.kind() == ErrorKind::NotFound => missing,
                _ => error,
            })
            .and_then(Self::over)
    }

    fn over(inner: uds_windows::UnixStream) -> io::Result<Self> {
        inner.set_nonblocking(true)?;
        Ok(Self {
            inner,
            shared: Arc::default(),
        })
    }

    /// Two ends of one connection.
    ///
    /// # Errors
    ///
    /// Fails if the system refuses.
    pub fn pair() -> io::Result<(Self, Self)> {
        let (one, other) = uds_windows::UnixStream::pair()?;
        Ok((Self::over(one)?, Self::over(other)?))
    }

    /// Another handle on the same connection.
    ///
    /// # Errors
    ///
    /// Fails if the system refuses.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            inner: self.inner.try_clone()?,
            shared: Arc::clone(&self.shared),
        })
    }

    /// Whether to fail with `WouldBlock` rather than wait.
    ///
    /// # Errors
    ///
    /// Never, for now.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.shared
            .is_nonblocking
            .store(nonblocking, Ordering::SeqCst);
        Ok(())
    }

    /// How long a read may wait; `None` for as long as it takes.
    ///
    /// # Errors
    ///
    /// Fails for a duration of zero.
    pub fn set_read_timeout(&self, limit: Option<Duration>) -> io::Result<()> {
        self.set_limit(limit, |limits| &mut limits.read)
    }

    /// How long a write may wait; `None` for as long as it takes.
    ///
    /// # Errors
    ///
    /// Fails for a duration of zero.
    pub fn set_write_timeout(&self, limit: Option<Duration>) -> io::Result<()> {
        self.set_limit(limit, |limits| &mut limits.write)
    }

    fn set_limit(
        &self,
        limit: Option<Duration>,
        which: fn(&mut Limits) -> &mut Option<Duration>,
    ) -> io::Result<()> {
        if limit.is_some_and(|limit| limit.is_zero()) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut limits = self
            .shared
            .limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *which(&mut limits) = limit;
        Ok(())
    }

    fn limits(&self) -> Limits {
        // Valid at any time, even if a thread panicked while it held it.
        *self
            .shared
            .limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends one side, or both, for all the clones. What had arrived can still be read.
    ///
    /// # Errors
    ///
    /// Fails if the system refuses.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if how != Shutdown::Write {
            self.reading_over().get_or_insert_with(Instant::now);
        }
        if how != Shutdown::Read {
            self.shared.is_writing_over.store(true, Ordering::SeqCst);
            self.inner.shutdown(Shutdown::Write)?;
        }
        Ok(())
    }

    fn reading_over(&self) -> MutexGuard<'_, Option<Instant>> {
        self.shared
            .reading_over
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Tries until it is done, it is over, or `limit` has passed. `over` says what it is when the socket was closed here.
    fn wait(
        &self,
        limit: Option<Duration>,
        mut attempt: impl FnMut() -> io::Result<usize>,
        over: impl Fn() -> Option<io::Result<usize>>,
    ) -> io::Result<usize> {
        let since = Instant::now();
        let (mut sleep, longest) = SLEEPS;
        loop {
            // Asked before the attempt: what came before the close is read.
            let end = over();
            match attempt() {
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                done => return done,
            }
            if let Some(end) = end {
                return end;
            }
            if self.shared.is_nonblocking.load(Ordering::SeqCst) {
                return Err(ErrorKind::WouldBlock.into());
            }
            let left = limit.map(|limit| limit.saturating_sub(since.elapsed()));
            if left.is_some_and(|left| left.is_zero()) {
                return Err(ErrorKind::TimedOut.into());
            }
            thread::sleep(left.map_or(sleep, |left| left.min(sleep)));
            sleep = (sleep * 2).min(longest);
        }
    }
}

impl Read for &UnixStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.wait(
            self.limits().read,
            || (&self.inner).read(buffer),
            || {
                let is_over = self
                    .reading_over()
                    .is_some_and(|since| since.elapsed() >= LAST_WORDS);
                is_over.then_some(Ok(0))
            },
        )
    }
}

impl Write for &UnixStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.wait(
            self.limits().write,
            || (&self.inner).write(bytes),
            || {
                let is_over = self.shared.is_writing_over.load(Ordering::SeqCst);
                is_over.then(|| Err(ErrorKind::BrokenPipe.into()))
            },
        )
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for UnixStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buffer)
    }
}

impl Write for UnixStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (&*self).write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A socket that waits for connections.
#[derive(Debug)]
pub struct UnixListener(uds_windows::UnixListener);

impl UnixListener {
    /// Makes the socket at `path`, where there must be nothing.
    ///
    /// # Errors
    ///
    /// Fails if there is something, or if the system refuses.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
        uds_windows::UnixListener::bind(path).map(Self)
    }

    /// The next connection, and the address of who made it, which has no name.
    ///
    /// # Errors
    ///
    /// Fails if the system refuses, and with `WouldBlock` if it must not wait.
    pub fn accept(&self) -> io::Result<(UnixStream, uds_windows::SocketAddr)> {
        let (stream, address) = self.0.accept()?;
        Ok((UnixStream::over(stream)?, address))
    }

    /// Whether to fail with `WouldBlock` rather than wait for a connection.
    ///
    /// # Errors
    ///
    /// Fails if the system refuses.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.0.set_nonblocking(nonblocking)
    }
}

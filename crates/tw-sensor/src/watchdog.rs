//! A sign of life for systemd, which kills a service that gives none (`WatchdogSec`).
//!
//! Programs wait for this process when they open a secret (ADR 0022): frozen, it must not stay.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::{Duration, Instant};

/// Where to say it, and how often.
#[derive(Debug)]
pub struct Watchdog {
    socket: UnixDatagram,
    to: SocketAddr,
    every: Duration,
    last: Option<Instant>,
}

impl Watchdog {
    /// As systemd asks in the environment; `None` if it does not.
    ///
    /// # Errors
    ///
    /// Fails if it asks in a way that cannot be followed.
    pub fn from_env() -> io::Result<Option<Self>> {
        Self::new(
            std::env::var_os("NOTIFY_SOCKET"),
            std::env::var_os("WATCHDOG_USEC"),
        )
    }

    fn new(socket: Option<OsString>, micros: Option<OsString>) -> io::Result<Option<Self>> {
        let (Some(path), Some(micros)) = (socket, micros) else {
            return Ok(None);
        };
        let micros: Option<u64> = micros.to_str().and_then(|text| text.parse().ok());
        let micros = micros.filter(|micros| *micros > 0);
        let limit = micros.ok_or_else(|| io::Error::other("WATCHDOG_USEC is not a duration"))?;
        // A name that starts with `@` is not in the file system.
        let to = match path.as_bytes().strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(OsStr::new(&path))?,
        };
        Ok(Some(Self {
            socket: UnixDatagram::unbound()?,
            to,
            // Twice in the time given would do.
            every: Duration::from_micros(limit) / 4,
            last: None,
        }))
    }

    /// Says that the process is well, if it is time to. Call it often.
    pub fn alive(&mut self) {
        if self.last.is_some_and(|last| last.elapsed() < self.every) {
            return;
        }
        self.last = Some(Instant::now());
        // Should it fail for long, systemd starts the service again: nothing better can be done here.
        let _ = self.socket.send_to_addr(b"WATCHDOG=1", &self.to);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_is_given_at_once_and_then_from_time_to_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let systemd = UnixDatagram::bind(&path).unwrap();
        systemd.set_nonblocking(true).unwrap();
        let heard = || {
            let mut bytes = [0; 64];
            systemd.recv(&mut bytes).ok().map(|n| bytes[..n].to_vec())
        };
        let new = |micros: &str| Watchdog::new(Some(path.clone().into()), Some(micros.into()));
        let mut watchdog = new("80000").unwrap().unwrap();
        assert_eq!(heard(), None);
        watchdog.alive();
        assert_eq!(heard().unwrap(), b"WATCHDOG=1");
        std::thread::sleep(Duration::from_millis(25));
        watchdog.alive();
        assert!(heard().is_some());
        let mut slow = new("3600000000").unwrap().unwrap();
        slow.alive();
        slow.alive();
        assert!(heard().is_some());
        assert_eq!(heard(), None, "not twice in a row");
        for odd in ["0", "", "-1", "soon"] {
            assert!(new(odd).is_err(), "{odd}");
        }
        assert!(Watchdog::new(None, Some("1".into())).unwrap().is_none());
        assert!(Watchdog::new(Some("/x".into()), None).unwrap().is_none());
    }

    #[test]
    fn a_name_outside_the_file_system_is_followed() {
        let name = format!("tw-watchdog-test-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(&name).unwrap();
        let systemd = UnixDatagram::bind_addr(&address).unwrap();
        let watchdog = Watchdog::new(Some(format!("@{name}").into()), Some("1000".into()));
        watchdog.unwrap().unwrap().alive();
        let mut bytes = [0; 64];
        assert_eq!(systemd.recv(&mut bytes).unwrap(), 10);
    }
}

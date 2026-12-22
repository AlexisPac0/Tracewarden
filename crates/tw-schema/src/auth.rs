//! Authentication events (`tw.event/2`): a login, a `sudo` or an `su` attempt and its outcome.
//!
//! `tw-core` builds them from log records it parsed, never `tw-sensor`: log lines are
//! attacker-controlled, and parsing stays out of privileged processes (ADR 0011).

use std::net::IpAddr;

use crate::raw::is_cut_of;
use crate::{Keyword, RawText, ValidationError};

/// The programs believed when they report an authentication attempt (ADR 0014): `tw-sensor` asks
/// journald for their records only, and `tw-core` checks each record again.
///
/// Distributions put `sshd-session` and `sshd-auth`, which OpenSSH 9.8 and 10 split from `sshd`,
/// in different folders. A path missing here means attempts not seen; a path anyone can write
/// would mean attempts made up.
pub const AUTH_PROGRAMS: [&str; 13] = [
    "/usr/sbin/sshd",
    // Where /usr/sbin is merged into /usr/bin: Arch Linux, Fedora 42 and later.
    "/usr/bin/sshd",
    // Fedora, RHEL.
    "/usr/libexec/openssh/sshd-session",
    "/usr/libexec/openssh/sshd-auth",
    // Debian, Ubuntu.
    "/usr/lib/openssh/sshd-session",
    "/usr/lib/openssh/sshd-auth",
    // Arch Linux.
    "/usr/lib/ssh/sshd-session",
    "/usr/lib/ssh/sshd-auth",
    // OpenSSH's own default.
    "/usr/libexec/sshd-session",
    "/usr/libexec/sshd-auth",
    "/usr/bin/sudo",
    "/usr/bin/su",
    "/usr/bin/login",
];

/// Target of an `authentication` event: who tried to authenticate, to what, from where, and
/// whether it worked. The actor is the program that checked the credentials, such as `sshd`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthenticationTarget {
    /// The service that was asked, such as `sshd`, `sudo` or `login` (the PAM service name).
    pub service: Keyword,
    /// Whether the attempt succeeded.
    pub outcome: Outcome,
    /// The account named in the attempt. An attacker chooses it: it may not exist, may not be
    /// UTF-8, and may contain anything.
    pub user: UserName,
    /// The method tried, such as `password` or `publickey`, when the log says.
    pub method: Option<Keyword>,
    /// Where a remote attempt came from; `None` for a local one.
    pub source: Option<Remote>,
}

/// Whether an authentication attempt succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The credentials were accepted.
    Success,
    /// The credentials were refused.
    Failure,
}

/// The account named in an authentication attempt, as it was logged, cut explicitly past
/// [`UserName::MAX_LEN`] bytes.
///
/// Linux names are 32 characters at most, but sshd logs whatever a client sends
/// (`Invalid user …`). A longer name is cut, not refused, so an attacker cannot hide attempts
/// behind long names, and keeps its original length, like argv.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserName {
    name: RawText,
    original_bytes: Option<u64>,
}

impl UserName {
    /// Maximum length kept, in bytes.
    pub const MAX_LEN: usize = 1024;

    /// A name that was not cut.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::TooLong`] if `name` is longer than [`Self::MAX_LEN`] bytes;
    /// use [`Self::truncating`] for raw input of any size.
    pub fn new(name: impl Into<Vec<u8>>) -> Result<Self, ValidationError> {
        let name = name.into();
        if name.len() > Self::MAX_LEN {
            return Err(ValidationError::TooLong {
                field: "target.user",
                len: name.len(),
                max: Self::MAX_LEN,
            });
        }
        Ok(Self {
            name: RawText::new(name)?,
            original_bytes: None,
        })
    }

    /// A name from raw input of any size: at most [`Self::MAX_LEN`] bytes are kept, cut on a
    /// character boundary when the input is valid UTF-8 as a whole and on a byte otherwise, and
    /// the original length is kept when anything was cut.
    #[must_use]
    pub fn truncating(name: impl Into<Vec<u8>>) -> Self {
        let (name, original_bytes) = RawText::truncating_to(name, Self::MAX_LEN);
        Self {
            name,
            original_bytes,
        }
    }

    /// Rebuilds a name from its JSON form: at most [`Self::MAX_LEN`] bytes and, if it was cut,
    /// what [`Self::truncating`] leaves: an original length past the limit, and the name kept as
    /// long as the cut makes it.
    pub(crate) fn decoded(
        name: RawText,
        original_bytes: Option<u64>,
    ) -> Result<Self, ValidationError> {
        if name.len() > Self::MAX_LEN {
            return Err(ValidationError::TooLong {
                field: "target.user",
                len: name.len(),
                max: Self::MAX_LEN,
            });
        }
        if original_bytes.is_some_and(|original| !is_cut_of(&name, original, Self::MAX_LEN)) {
            return Err(ValidationError::InconsistentTruncation {
                field: "user",
                reason: "the name kept is not what a cut of `user_original_bytes` bytes leaves",
            });
        }
        Ok(Self {
            name,
            original_bytes,
        })
    }

    /// The name, or what was kept of it.
    #[must_use]
    pub fn name(&self) -> &RawText {
        &self.name
    }

    /// The length of the name before it was cut, in bytes; `None` if it was not cut.
    #[must_use]
    pub fn original_bytes(&self) -> Option<u64> {
        self.original_bytes
    }
}

/// The network end an attempt came from.
///
/// An IPv4 address mapped into IPv6 (`::ffff:203.0.113.7`) is stored as IPv4, so one host
/// always has one address and cannot split its count between two spellings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Remote {
    ip: IpAddr,
    port: Option<u16>,
}

impl Remote {
    /// The end at `ip`, and `port` when known.
    #[must_use]
    pub fn new(ip: IpAddr, port: Option<u16>) -> Self {
        Self {
            ip: ip.to_canonical(),
            port,
        }
    }

    /// The address, never an IPv4-mapped IPv6 one.
    #[must_use]
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// The port, when known.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.port
    }
}

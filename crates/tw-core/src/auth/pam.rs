//! What `pam_unix` says of failed attempts, for `sudo`, `su` and `login` (`support.c` in
//! Linux-PAM):
//!
//! ```text
//! pam_unix(sudo:auth): authentication failure; logname=al uid=1000 euid=0 tty=/dev/pts/1 ruser=al rhost=  user=al
//! pam_unix(login:auth): 2 more authentication failures; logname=LOGIN uid=0 …  user=al
//! ```
//!
//! The first failure is reported at once, the others together when the program gives up: three
//! wrong passwords make two messages, and three attempts. `sudo` silences the second message, so a
//! run of it is one attempt here. `user` is missing when the account does
//! not exist, since someone may have typed a password there: the attempt is kept with an empty
//! name.
//!
//! Successes are not read: `pam_unix` only says that a session opened, which `sudo` also does
//! without asking for a password.

use tw_schema::{Keyword, Outcome, Remote, UserName};

use super::Attempt;
use super::sshd::split_once;

/// Most attempts one message can stand for. Programs give up after a few; a larger number is
/// not worth as many events.
const MAX_TIMES: u32 = 16;

/// The failed attempts `message` reports, if any, for one of `services`.
pub(super) fn attempt(message: &[u8], services: &[&str]) -> Option<Attempt> {
    let rest = message.strip_prefix(b"pam_unix(")?;
    let (service, rest) = split_once(rest, b":auth): ")?;
    let service = std::str::from_utf8(service).ok()?;
    if !services.contains(&service) {
        return None;
    }
    let (what, fields) = split_once(rest, b"; ")?;
    let times = match what {
        b"authentication failure" => 1,
        _ => {
            let (count, _) = split_once(what, b" more authentication failure")?;
            let count: u32 = std::str::from_utf8(count).ok()?.parse().ok()?;
            count.min(MAX_TIMES)
        }
    };
    // In this order, whatever the values before hold: `ruser` and `tty` end before `rhost`.
    let (_, fields) = split_once(fields, b" rhost=")?;
    let (rhost, user) = split_once(fields, b" user=").unwrap_or((fields, b""));
    let ip = std::str::from_utf8(rhost.trim_ascii())
        .ok()
        .and_then(|rhost| rhost.parse().ok());
    Some(Attempt {
        service: Keyword::new(service).ok()?,
        outcome: Outcome::Failure,
        user: UserName::truncating(user),
        method: None,
        source: ip.map(|ip| Remote::new(ip, None)),
        times,
    })
}

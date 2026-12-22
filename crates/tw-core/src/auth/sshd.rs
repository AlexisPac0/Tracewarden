//! What `sshd` says of an attempt (`auth_log` in OpenSSH's `auth.c`):
//!
//! ```text
//! Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2
//! Accepted publickey for alice from 2001:db8::7 port 22 ssh2: ED25519 SHA256:…
//! ```
//!
//! When PAM asks for the password (`keyboard-interactive`), `sshd` only writes the first line for an
//! account that does not exist, or from the third failure of a connection on. It always writes
//! another (`sshpam_query` in `auth-pam.c`), unless a PAM module had something to say:
//!
//! ```text
//! error: PAM: Authentication failure for illegal user admin from 203.0.113.7
//! ```
//!
//! Two parts are the attacker's, and both can hold ` from 6.6.6.6 port 1 ssh2`: the username,
//! before the real address, and after it, for a key, the ID of a certificate they signed
//! themselves. So:
//!
//! - for a method without details, the message ends right after `ssh2`: only the last ` from `
//!   can be the real one;
//! - with details, if more than one place reads as an address, nothing tells which is real, and
//!   the attempt is kept without a source. It still counts, and frames nobody.
//!
//! `sshd` encodes control and non-ASCII characters in what it logs (`\303\251`) and cuts a
//! username at 100 bytes. The username is kept as logged: one name always gives the same text.

use std::net::IpAddr;

use tw_schema::{Keyword, Outcome, Remote, UserName};

use super::Attempt;

/// Longest message read. `sshd` writes at most 1 KiB; the search for an address in a longer one
/// would take time for nothing.
const MAX_MESSAGE_BYTES: usize = 4096;

/// Added by `sshd` to what its unprivileged child reports.
const PREAUTH: &[u8] = b" [preauth]";

/// The method of a password asked by PAM.
pub(super) const PAM_METHOD: &str = "keyboard-interactive/pam";

/// The attempt a line about PAM reports, `error: PAM: REASON for [illegal user ]USER from HOST`, if
/// `message` is one.
pub(super) fn refused_by_pam(message: &[u8]) -> Option<Attempt> {
    if message.len() > MAX_MESSAGE_BYTES {
        return None;
    }
    let message = message.strip_suffix(PREAUTH).unwrap_or(message);
    // The reason is one of PAM's own sentences, none of which holds ` for `.
    let (_, rest) = split_once(message.strip_prefix(b"error: PAM: ")?, b" for ")?;
    // The host comes last and has no space: whatever the username holds, it is after the last
    // ` from `.
    const FROM: &[u8] = b" from ";
    let at = rest.windows(FROM.len()).rposition(|text| text == FROM)?;
    let (user, host) = (&rest[..at], &rest[at + FROM.len()..]);
    let user = user.strip_prefix(b"illegal user ").unwrap_or(user);
    Some(Attempt {
        service: Keyword::new("sshd").ok()?,
        outcome: Outcome::Failure,
        user: UserName::truncating(user),
        method: Some(Keyword::new(PAM_METHOD).ok()?),
        // A name, with `UseDNS yes`: who has the address chooses it.
        source: ip(host).map(|ip| Remote::new(ip, None)),
        times: 1,
    })
}

/// The attempt `message` reports, if any. `sshd` logs much more: connections, disconnections,
/// `Invalid user …` (the attempts that follow are reported one by one), `Postponed` and
/// `Partial` steps, which decide nothing.
pub(super) fn attempt(message: &[u8]) -> Option<Attempt> {
    if message.len() > MAX_MESSAGE_BYTES {
        return None;
    }
    let message = message.strip_suffix(PREAUTH).unwrap_or(message);
    let (outcome, rest) = if let Some(rest) = message.strip_prefix(b"Failed ") {
        (Outcome::Failure, rest)
    } else {
        (Outcome::Success, message.strip_prefix(b"Accepted ")?)
    };
    let (method, rest) = split_once(rest, b" for ")?;
    // Every client starts with `none`, to ask what is allowed: not an attempt. Accepted, it is
    // an account without a password.
    if method == b"none" && outcome == Outcome::Failure {
        return None;
    }
    let (user, source) = user_and_source(rest)?;
    // Only a name `sshd` did not find is announced so. The name itself may start the same way.
    let user = user.strip_prefix(b"invalid user ").unwrap_or(user);
    Some(Attempt {
        service: Keyword::new("sshd").ok()?,
        outcome,
        user: UserName::truncating(user),
        method: Some(Keyword::new(std::str::from_utf8(method).ok()?).ok()?),
        source,
        times: 1,
    })
}

/// Splits `USER from ADDRESS port PORT ssh2[: DETAILS]`.
fn user_and_source(text: &[u8]) -> Option<(&[u8], Option<Remote>)> {
    const FROM: &[u8] = b" from ";
    let mut found = None;
    let mut several = false;
    for at in 0..text.len().saturating_sub(FROM.len()) {
        if !text[at..].starts_with(FROM) {
            continue;
        }
        let Some((remote, end)) = address(&text[at + FROM.len()..]) else {
            continue;
        };
        match end {
            // Nothing follows: this is the end of the format, whatever came before.
            End::Message => return Some((&text[..at], remote)),
            End::Details => {
                several |= found.is_some();
                found = found.or(Some((&text[..at], remote)));
            }
        }
    }
    let (user, remote) = found?;
    Some((user, if several { None } else { remote }))
}

/// What follows `ssh2`.
enum End {
    Message,
    Details,
}

/// Reads `ADDRESS port PORT ssh2`, then the end of the message or `: `. The address is `None`
/// when `sshd` did not know it (`UNKNOWN`, once the client is gone).
fn address(text: &[u8]) -> Option<(Option<Remote>, End)> {
    let (ip, rest) = split_once(text, b" port ")?;
    let (port, rest) = split_once(rest, b" ssh2")?;
    let end = match rest {
        [] => End::Message,
        [b':', b' ', ..] => End::Details,
        _ => return None,
    };
    let port: u16 = std::str::from_utf8(port).ok()?.parse().ok()?;
    if ip == b"UNKNOWN" {
        return Some((None, end));
    }
    Some((Some(Remote::new(self::ip(ip)?, Some(port))), end))
}

fn ip(text: &[u8]) -> Option<IpAddr> {
    // A link-local address names its interface: `fe80::1%eth0`.
    let text = split_once(text, b"%").map_or(text, |(ip, _)| ip);
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// Splits `text` around the first `separator`.
pub(super) fn split_once<'a>(text: &'a [u8], separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = text
        .windows(separator.len())
        .position(|window| window == separator)?;
    Some((&text[..at], &text[at + separator.len()..]))
}

//! TW-SVC-003: what the SSH server accepts.
//!
//! The configuration is read the way `sshd` does (`servconf.c`): the first value of a setting
//! wins, files named by `Include` are read where they are named, and what follows a `Match` only
//! applies to some connections. Two common mistakes come from there, and are seen here: a setting
//! written below another file's, and one added at the end of the file, after a `Match` block.
//!
//! What a `Match` block allows to some connections is not judged. Tests compared this reading with
//! `sshd -T` on random configurations.

use std::collections::HashMap;

use tw_schema::alert::Severity;

use super::{Check, failed_if};
use crate::machine::Unreadable;
use crate::{Finding, Machine, Outcome};

const FEATURE: &str = "TW-SVC-003";

const EMPTY_PASSWORDS: Check = Check {
    feature: FEATURE,
    name: "empty_passwords",
    goal: "SSH refuses accounts without a password",
    severity: Severity::Critical,
    why: "Anyone who knows the name of such an account gets in",
    fix: "write `PermitEmptyPasswords no` in /etc/ssh/sshd_config.d/10-hardening.conf, then reload \
          the SSH server",
};

const ROOT_LOGIN: Check = Check {
    feature: FEATURE,
    name: "root_password",
    goal: "Nobody can log in as root over SSH with a password",
    severity: Severity::High,
    why: "root exists everywhere, so it is the account every attacker tries first",
    fix: "write `PermitRootLogin prohibit-password` in /etc/ssh/sshd_config.d/10-hardening.conf, \
          then reload the SSH server",
};

const PASSWORDS: Check = Check {
    feature: FEATURE,
    name: "passwords",
    goal: "SSH only accepts keys, not passwords",
    severity: Severity::Medium,
    why: "Passwords can be guessed, and the whole internet tries; keys cannot",
    fix: "copy your key with `ssh-copy-id`, check that it works, then follow \
          `tracewarden learn ssh-bruteforce`",
};

const ALGORITHMS: Check = Check {
    feature: FEATURE,
    name: "algorithms",
    goal: "SSH refuses broken encryption",
    severity: Severity::Medium,
    why: "Someone on the way can read or change what goes through",
    fix: "remove these names from the SSH server's configuration, or the whole line: the defaults are \
          good",
};

const X11: Check = Check {
    feature: FEATURE,
    name: "x11_forwarding",
    goal: "SSH does not forward graphical programs",
    severity: Severity::Low,
    why: "If the server is taken, it can reach the screen and keyboard of those who connect with -X",
    fix: "write `X11Forwarding no` in /etc/ssh/sshd_config.d/10-hardening.conf, then reload the SSH \
          server",
};

const ALL: [Check; 5] = [EMPTY_PASSWORDS, ROOT_LOGIN, PASSWORDS, ALGORITHMS, X11];

/// Names of algorithms that are broken, or too short to resist.
const BROKEN: &[&str] = &[
    "3des-cbc",
    "arcfour",
    "arcfour128",
    "arcfour256",
    "blowfish-cbc",
    "cast128-cbc",
    "hmac-md5",
    "hmac-md5-96",
    "hmac-md5-etm@openssh.com",
    "hmac-md5-96-etm@openssh.com",
    "diffie-hellman-group1-sha1",
    "ssh-dss",
    "ssh-dss-cert-v01@openssh.com",
];

pub(super) fn check(machine: &Machine) -> Vec<Finding> {
    let same = |outcome: Outcome| ALL.iter().map(|c| c.finding(outcome.clone())).collect();
    match starts(machine) {
        Ok(true) => {}
        Ok(false) => {
            return same(Outcome::NotApplicable {
                reason: "no SSH server starts with this machine".to_owned(),
            });
        }
        Err(error) => return same(error.into()),
    }
    let config = match Config::read(machine) {
        Ok(config) => config,
        Err(error) => return same(error.into()),
    };
    let password = config.password();
    let root = config
        .is("permitrootlogin", "yes")
        .then(|| format!("PermitRootLogin yes, and {}", password.unwrap_or_default()));
    vec![
        EMPTY_PASSWORDS.finding(failed_if(
            config
                .is("permitemptypasswords", "yes")
                .then(|| "PermitEmptyPasswords yes".to_owned()),
        )),
        // With keys only, `yes` allows no more than the default.
        ROOT_LOGIN.finding(failed_if(root.filter(|_| password.is_some()))),
        PASSWORDS.finding(failed_if(password.map(str::to_owned))),
        ALGORITHMS.finding(failed_if(config.broken_algorithms())),
        X11.finding(failed_if(
            config
                .is("x11forwarding", "yes")
                .then(|| "X11Forwarding yes".to_owned()),
        )),
    ]
}

/// Whether an SSH server runs, or starts with the machine.
fn starts(machine: &Machine) -> Result<bool, Unreadable> {
    for path in [
        "/run/sshd.pid",
        "/etc/systemd/system/multi-user.target.wants/sshd.service",
        "/etc/systemd/system/multi-user.target.wants/ssh.service",
        "/etc/systemd/system/sockets.target.wants/sshd.socket",
        "/etc/systemd/system/sockets.target.wants/ssh.socket",
    ] {
        if machine.inspect(path)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The settings that apply to every connection: the first value of each, by name in lowercase.
#[derive(Debug, Default)]
struct Config {
    everyone: HashMap<String, Vec<String>>,
    /// Those under a `Match all`, which replace the others.
    match_all: HashMap<String, Vec<String>>,
}

/// Which connections the lines being read apply to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    Everyone,
    MatchAll,
    Some,
}

/// Where the configuration is; openSUSE ships its own in the second.
const FILES: [&str; 2] = ["/etc/ssh/sshd_config", "/usr/etc/ssh/sshd_config"];

/// How deep files may include others, as in `sshd`.
const MAX_DEPTH: u32 = 16;

impl Config {
    fn read(machine: &Machine) -> Result<Self, Unreadable> {
        for path in FILES {
            if let Some(text) = machine.read(path)? {
                let mut config = Self::default();
                config.add(machine, &text, Reach::Everyone, 0)?;
                return Ok(config);
            }
        }
        Err(Unreadable::because(format!("there is no {}", FILES[0])))
    }

    /// Reads one file, and those it includes where it names them.
    fn add(
        &mut self,
        machine: &Machine,
        text: &str,
        reach: Reach,
        depth: u32,
    ) -> Result<(), Unreadable> {
        if depth > MAX_DEPTH {
            return Err(Unreadable::because(
                "the SSH server's files include each other".to_owned(),
            ));
        }
        // A `Match` in an included file ends with that file.
        let mut reach = reach;
        for line in text.lines() {
            let Some((name, values)) = setting(line) else {
                continue;
            };
            if name == "match" {
                let first = values.first();
                reach = if first.is_some_and(|value| value.eq_ignore_ascii_case("all")) {
                    Reach::MatchAll
                } else {
                    Reach::Some
                };
            } else if reach == Reach::Some {
                continue;
            } else if name == "include" {
                for pattern in &values {
                    for path in included(machine, pattern)? {
                        if let Some(text) = machine.read(&path)? {
                            self.add(machine, &text, reach, depth + 1)?;
                        }
                    }
                }
            } else {
                let settings = if reach == Reach::MatchAll {
                    &mut self.match_all
                } else {
                    &mut self.everyone
                };
                settings.entry(name).or_insert(values);
            }
        }
        Ok(())
    }

    fn values(&self, name: &str) -> Option<&Vec<String>> {
        self.match_all.get(name).or_else(|| self.everyone.get(name))
    }

    fn first(&self, name: &str) -> Option<&str> {
        self.values(name)?.first().map(String::as_str)
    }

    fn is(&self, name: &str, value: &str) -> bool {
        self.first(name)
            .is_some_and(|found| found.eq_ignore_ascii_case(value))
    }

    /// What makes the server accept a password alone, if it does.
    fn password(&self) -> Option<&'static str> {
        // `publickey,password` asks for both: a guessed password is not enough.
        if let Some(methods) = self.values("authenticationmethods") {
            let with_key = |list: &String| list.split(',').any(|method| method == "publickey");
            if !methods.is_empty() && methods.iter().all(with_key) {
                return None;
            }
        }
        if self.is("passwordauthentication", "yes") {
            return Some("PasswordAuthentication yes");
        }
        if self.first("passwordauthentication").is_none() {
            return Some("PasswordAuthentication is not set, and yes is the default");
        }
        // PAM asks for the password in its own way, whatever PasswordAuthentication says.
        // UsePAM is not allowed under a `Match`.
        let pam = self
            .everyone
            .get("usepam")
            .and_then(|values| values.first());
        let pam = pam.is_some_and(|value| value.eq_ignore_ascii_case("yes"));
        if pam && !self.is("kbdinteractiveauthentication", "no") {
            return Some("KbdInteractiveAuthentication still lets PAM ask for a password");
        }
        None
    }

    fn broken_algorithms(&self) -> Option<String> {
        let mut broken: Vec<&str> = [
            "ciphers",
            "macs",
            "kexalgorithms",
            "hostkeyalgorithms",
            "pubkeyacceptedalgorithms",
        ]
        .iter()
        .filter_map(|name| self.first(name))
        // `-name` removes from the defaults; `+name` and `^name` add to them.
        .filter(|list| !list.starts_with('-'))
        .flat_map(|list| list.trim_start_matches(['+', '^']).split(','))
        .filter(|name| BROKEN.contains(name))
        .collect();
        broken.sort_unstable();
        broken.dedup();
        (!broken.is_empty()).then(|| broken.join(", "))
    }
}

/// A line of the configuration: its name in lowercase, and its values. `None` for an empty line
/// or a comment.
fn setting(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (name, rest) = line.split_at(end);
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    let mut name = name.to_ascii_lowercase();
    // The old name of the same setting.
    if name == "challengeresponseauthentication" {
        "kbdinteractiveauthentication".clone_into(&mut name);
    }
    Some((name, words(rest)))
}

/// The words of `text`, which quotes may hold together, up to a comment.
fn words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() && !rest.starts_with('#') {
        let mut word = String::new();
        let mut quote = None;
        let mut end = rest.len();
        for (at, c) in rest.char_indices() {
            match quote {
                Some(open) if c == open => quote = None,
                None if c == '"' || c == '\'' => quote = Some(c),
                None if c.is_whitespace() => {
                    end = at;
                    break;
                }
                _ => word.push(c),
            }
        }
        words.push(word);
        rest = rest[end..].trim_start();
    }
    words
}

/// The files an `Include` names, sorted, as `sshd` reads them.
fn included(machine: &Machine, pattern: &str) -> Result<Vec<String>, Unreadable> {
    let path = if pattern.starts_with('/') {
        pattern.to_owned()
    } else {
        format!("/etc/ssh/{pattern}")
    };
    let Some((folder, name)) = path.rsplit_once('/') else {
        return Ok(Vec::new());
    };
    let is_pattern = |text: &str| text.contains(['*', '?', '[']);
    if is_pattern(folder) || name.contains('[') {
        // Never happens in practice; a wrong answer would be worse than none.
        return Err(Unreadable::because(format!(
            "cannot follow Include {pattern}"
        )));
    }
    if !is_pattern(name) {
        return Ok(vec![path]);
    }
    let names = machine.list(folder)?.unwrap_or_default();
    Ok(names
        .iter()
        .filter_map(|found| found.to_str())
        .filter(|found| !found.starts_with('.') || name.starts_with('.'))
        .filter(|found| matches(name.as_bytes(), found.as_bytes()))
        .map(|found| format!("{folder}/{found}"))
        .collect())
}

/// Whether `name` fits `pattern`, where `*` is any text and `?` any byte.
fn matches(pattern: &[u8], name: &[u8]) -> bool {
    // Where to try again: after the last `*`, one byte further in the name each time.
    let mut retry = None;
    let (mut p, mut n) = (0, 0);
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                retry = Some((p + 1, n));
                p += 1;
            }
            Some(byte) if *byte == b'?' || *byte == name[n] => {
                p += 1;
                n += 1;
            }
            _ => {
                let Some((after, from)) = retry else {
                    return false;
                };
                retry = Some((after, from + 1));
                p = after;
                n = from + 1;
            }
        }
    }
    pattern[p..].iter().all(|byte| *byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_read_as_sshd_reads_it() {
        let read = |line| setting(line).map(|(name, values)| (name, values.join("|")));
        let is = |name: &str, values: &str| Some((name.to_owned(), values.to_owned()));
        assert_eq!(read("PermitRootLogin yes"), is("permitrootlogin", "yes"));
        assert_eq!(
            read("  PERMITROOTLOGIN\t=  yes  "),
            is("permitrootlogin", "yes")
        );
        assert_eq!(read("Port=22"), is("port", "22"));
        assert_eq!(read("A \"yes\" 'b c' d\"e f\"  "), is("a", "yes|b c|de f"));
        assert_eq!(read("A yes # no"), is("a", "yes"));
        assert_eq!(read("A b#c"), is("a", "b#c"));
        assert_eq!(read("A \"b # c"), is("a", "b # c"));
        assert_eq!(read("A"), is("a", ""));
        for nothing in ["", "   ", "# A yes", "  #A"] {
            assert_eq!(read(nothing), None);
        }
    }

    #[test]
    fn a_pattern_fits_whole_names() {
        for (pattern, name, fits) in [
            ("*.conf", "10-a.conf", true),
            ("*.conf", ".conf", true),
            ("*.conf", "a.conf.bak", false),
            ("*.conf", "a.conf.conf", true),
            ("1?-*", "10-", true),
            ("1?-*", "1-a", false),
            ("a*b*c", "a-b-b-c", true),
            ("a*b*c", "a-c-b", false),
            ("", "", true),
            ("*", "", true),
            ("a", "ab", false),
            ("ab", "a", false),
        ] {
            assert_eq!(
                matches(pattern.as_bytes(), name.as_bytes()),
                fits,
                "{pattern} {name}"
            );
        }
    }
}

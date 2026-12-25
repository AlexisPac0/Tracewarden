//! Who can come in: accounts, SSH keys, and the modules that check passwords (PAM).

use std::collections::BTreeSet;

use tw_schema::alert::Severity;

use super::shell::{self, shortened};
use super::{Key, Kind, Notes, Place};
use crate::checks::accounts::{Account, FIRST_USER, accounts};

const SECOND_ROOT: Kind = Kind {
    feature: "TW-IDN-003",
    check: "second_root",
    title: "Another account than root has the rights of root",
    severity: Severity::Critical,
    why: "It is the oldest way to come back after a break-in, and nobody looks at it",
    honest: "nearly never",
    next: "if nobody knows it, unplug the network and see `tracewarden learn already-inside`",
};

const SERVICE_PASSWORD: Kind = Kind {
    feature: "TW-IDN-005",
    check: "service_password",
    title: "The account of a service has a password",
    severity: Severity::High,
    why: "Nobody logs in as `mail` or `games`: someone who gives one a password has an account that nobody will look at",
    honest: "if you gave it one, to open a database for example",
    next: "`sudo passwd -l NAME` locks it. Then look at when it was used: `last NAME`",
};

const SERVICE_KEY: Kind = Kind {
    feature: "TW-IDN-004",
    check: "service_key",
    title: "The account of a service can be opened with an SSH key",
    severity: Severity::Medium,
    why: "A key put there opens the machine from afar, whatever the passwords become",
    honest: "a server of Git, or backups: they work this way",
    next: "if you do not know the key, remove its line, then look for how it came: `tracewarden learn ssh-keys`",
};

const OPEN: Kind = Kind {
    feature: "TW-IDN-009",
    check: "accepts_anything",
    title: "A login accepts any password",
    severity: Severity::Critical,
    why: "Someone who knows the trick becomes you, or root, by typing anything",
    honest: "a screen that logs in by itself, which you would know",
    next: "on Fedora `sudo authselect apply-changes` writes the login files again. Then treat the machine as open",
};

const RUNS: Kind = Kind {
    feature: "TW-IDN-009",
    check: "login_runs",
    title: "A login runs a program that no package installed",
    severity: Severity::High,
    why: "It can be given each password that is typed",
    honest: "if you set it, to be told of each login or to unlock a disk",
    next: "read the program that is named. If you do not know it, change your passwords from another device",
};

const MODULE_ELSEWHERE: Kind = Kind {
    feature: "TW-IDN-009",
    check: "module_elsewhere",
    title: "A login uses a module that is not with the others",
    severity: Severity::High,
    why: "A module sees each password that is typed, and says yes or no",
    honest: "a reader of fingerprints or of cards, installed by hand",
    next: "if you do not know it, change your passwords from another device",
};

const SSH_ELSEWHERE: Kind = Kind {
    feature: "TW-IDN-004",
    check: "keys_elsewhere",
    title: "SSH accepts keys from an unusual place",
    severity: Severity::Medium,
    why: "Keys kept elsewhere than in `~/.ssh` are not seen by who looks there",
    honest: "the machine of a company, whose keys are kept together",
    next: "open the file that is named and read the line",
};

/// Services whose login checks a person. In others, letting everyone in can be right: a login screen that opens by itself.
const CHECKED: &[&str] = &[
    "sudo",
    "sudo-i",
    "su",
    "su-l",
    "sshd",
    "login",
    "remote",
    "system-auth",
    "password-auth",
    "common-auth",
    "polkit-1",
    "gdm-password",
    "gdm-fingerprint",
    "sddm",
    "lightdm",
    "kde",
    "passwd",
    "other",
];

/// Modules that never refuse anyone by themselves.
const NEVER_REFUSE: &[&str] = &[
    "pam_permit.so",
    "pam_env.so",
    "pam_faildelay.so",
    "pam_warn.so",
    "pam_debug.so",
    "pam_echo.so",
    "pam_exec.so",
    "pam_group.so",
    "pam_gnome_keyring.so",
    "pam_kwallet5.so",
    "pam_mount.so",
    "pam_cap.so",
    "pam_umask.so",
];

/// Where modules are.
const MODULES: &[&str] = &["/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"];

pub(super) fn look(place: &Place<'_>, notes: &mut Notes) {
    let accounts = match accounts(place.machine) {
        Ok(accounts) => accounts,
        Err(error) => {
            notes.unknown(error.to_string());
            return;
        }
    };
    for account in &accounts {
        if account.uid == 0 && account.name != "root" {
            notes.sign(&SECOND_ROOT, account.name.clone());
        }
    }
    passwords(place, &accounts, notes);
    keys(place, &accounts, notes);
    pam(place, notes);
    sshd(place, notes);
}

fn is_a_service(account: &Account) -> bool {
    (1..FIRST_USER).contains(&account.uid)
}

fn passwords(place: &Place<'_>, accounts: &[Account], notes: &mut Notes) {
    let Some(shadow) = place.text("/etc/shadow", notes) else {
        return;
    };
    for line in shadow.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(password)) = (fields.next(), fields.next()) else {
            continue;
        };
        // `!` and `*` come before one that is locked.
        let opens = password.starts_with('$')
            || password.starts_with('_')
            || password.len() == 13 && !password.starts_with(['!', '*']);
        if opens
            && accounts
                .iter()
                .any(|account| account.name == name && is_a_service(account))
        {
            notes.sign(&SERVICE_PASSWORD, name.to_owned());
        }
    }
}

fn keys(place: &Place<'_>, accounts: &[Account], notes: &mut Notes) {
    let mut seen = BTreeSet::new();
    for account in accounts {
        for file in ["authorized_keys", "authorized_keys2"] {
            let path = format!("{}/.ssh/{file}", account.home.trim_end_matches('/'));
            if !path.starts_with('/') || !seen.insert(path.clone()) {
                continue;
            }
            let Some(text) = place.text(&path, notes) else {
                continue;
            };
            for line in text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
            {
                let key = key(line);
                if is_a_service(account) {
                    notes.sign(&SERVICE_KEY, format!("{path}: {key}"));
                }
                for odd in shell::odd(line, false) {
                    notes.sign(
                        super::startup::kind(odd.odd),
                        format!("{path}: {}", odd.text),
                    );
                }
                notes.done.keys.push(Key {
                    place: path.clone(),
                    key,
                });
            }
        }
    }
}

/// `ssh-ed25519 …Vx3k al@laptop` for a line of `authorized_keys`, without its options.
fn key(line: &str) -> String {
    let words: Vec<&str> = line.split_whitespace().collect();
    let is_kind = |word: &&str| {
        word.starts_with("ssh-") || word.starts_with("ecdsa-") || word.starts_with("sk-")
    };
    let Some(at) = words.iter().position(is_kind) else {
        return shortened(line);
    };
    let kind = words.get(at).copied().unwrap_or_default();
    let body = words.get(at + 1).copied().unwrap_or_default();
    let end = body
        .char_indices()
        .rev()
        .nth(7)
        .map_or(body, |(start, _)| &body[start..]);
    let comment = words.get(at + 2..).unwrap_or_default().join(" ");
    shortened(format!("{kind} …{end} {comment}").trim_end())
}

/// A line of `/etc/pam.d`: `auth sufficient pam_x.so arg`.
struct Line<'a> {
    kind: &'a str,
    control: &'a str,
    module: &'a str,
    args: &'a str,
}

fn line(text: &str) -> Option<Line<'_>> {
    let text = text.trim();
    if text.starts_with('#') {
        return None;
    }
    let (kind, rest) = text.split_once(char::is_whitespace)?;
    let rest = rest.trim_start();
    let (control, rest) = if rest.starts_with('[') {
        rest.split_at(rest.find(']')? + 1)
    } else {
        rest.split_once(char::is_whitespace)?
    };
    let rest = rest.trim_start();
    let (module, args) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    Some(Line {
        kind: kind.trim_start_matches('-'),
        control,
        module,
        args: args.trim_start(),
    })
}

fn pam(place: &Place<'_>, notes: &mut Notes) {
    for name in place.names("/etc/pam.d", notes) {
        let path = format!("/etc/pam.d/{name}");
        let Some(text) = place.text(&path, notes) else {
            continue;
        };
        let text = text.replace("\\\n", " ");
        // `@include common-auth` checks someone.
        let mut refuses = false;
        let mut auth = 0;
        let mut opens = None;
        for text in text.lines() {
            if text.trim_start().starts_with("@include") {
                refuses = true;
                continue;
            }
            let Some(line) = line(text) else {
                continue;
            };
            let module = line.module.rsplit('/').next().unwrap_or(line.module);
            let is_an_include = matches!(line.control, "include" | "substack");
            if line.kind == "auth" {
                auth += 1;
                refuses |= is_an_include || !NEVER_REFUSE.contains(&module);
                let ends_there = line.control == "sufficient"
                    || line.control.contains("success=done")
                    || line.control.contains("default=done");
                if module == "pam_permit.so" && ends_there {
                    opens = Some(text.trim());
                }
            }
            if module == "pam_exec.so" {
                let program = line
                    .args
                    .split_whitespace()
                    .find(|arg| arg.starts_with('/'));
                if program.is_some_and(|program| !place.is_owned(program)) {
                    notes.sign(&RUNS, format!("{path}: {}", shortened(text.trim())));
                }
            }
            if !is_an_include
                && line.module.starts_with('/')
                && !MODULES.iter().any(|folder| line.module.starts_with(folder))
            {
                notes.sign(
                    &MODULE_ELSEWHERE,
                    format!("{path}: {}", shortened(text.trim())),
                );
            }
        }
        if !CHECKED.contains(&&*name) {
            continue;
        }
        if let Some(text) = opens {
            notes.sign(&OPEN, format!("{path}: {}", shortened(text)));
        } else if auth > 0 && !refuses {
            notes.sign(&OPEN, format!("{path}: nothing in it checks a password"));
        }
    }
}

fn sshd(place: &Place<'_>, notes: &mut Notes) {
    let mut paths = vec!["/etc/ssh/sshd_config".to_owned()];
    let parts = place.names("/etc/ssh/sshd_config.d", notes).into_iter();
    paths.extend(parts.map(|name| format!("/etc/ssh/sshd_config.d/{name}")));
    for path in paths {
        let Some(text) = place.text(&path, notes) else {
            continue;
        };
        for text in text.lines().map(str::trim) {
            let mut words = text
                .split(|c: char| c.is_whitespace() || c == '=')
                .filter(|word| !word.is_empty());
            let setting = words.next().unwrap_or_default().to_ascii_lowercase();
            let is_usual = |file: &str| {
                let file = file
                    .trim_matches('"')
                    .trim_start_matches("%h/")
                    .trim_start_matches("~/");
                matches!(
                    file,
                    ".ssh/authorized_keys" | ".ssh/authorized_keys2" | "none"
                ) || file.starts_with("/etc/ssh/authorized_keys")
            };
            let is_odd = match &*setting {
                "authorizedkeysfile" => !words.all(is_usual),
                "authorizedkeyscommand" | "authorizedprincipalscommand" => words
                    .next()
                    .is_some_and(|program| program != "none" && !place.is_owned(program)),
                "trustedusercakeys" => words.next() != Some("none"),
                _ => false,
            };
            if is_odd {
                notes.sign(&SSH_ELSEWHERE, format!("{path}: {}", shortened(text)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_shown_by_its_end_and_its_comment() {
        let body = "AAAAC3NzaC1lZDI1NTE5AAAAIJ0123456789abcdefghijklmnopqrstuvwxyzABCDEF";
        assert_eq!(
            key(&format!("ssh-ed25519 {body} al@laptop")),
            "ssh-ed25519 …yzABCDEF al@laptop"
        );
        assert_eq!(
            key(&format!("command=\"/x y\",no-pty ssh-rsa {body}")),
            "ssh-rsa …yzABCDEF"
        );
        assert_eq!(key("ssh-rsa é"), "ssh-rsa …é");
        assert_eq!(key("odd"), "odd");
    }

    #[test]
    fn a_line_of_pam_is_cut() {
        let read = line("-auth  [success=1 default=ignore]\tpam_unix.so nullok  x").unwrap();
        assert_eq!(
            (read.kind, read.control, read.module, read.args),
            (
                "auth",
                "[success=1 default=ignore]",
                "pam_unix.so",
                "nullok  x"
            )
        );
        for text in [
            "",
            "# auth required x.so",
            "auth",
            "auth [x",
            "auth required",
        ] {
            assert!(line(text).is_none(), "{text}");
        }
    }
}

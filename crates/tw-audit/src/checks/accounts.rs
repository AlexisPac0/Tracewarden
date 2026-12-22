//! TW-IDN-003 and TW-IDN-005: the accounts of the machine, from `/etc/passwd` and `/etc/shadow`.

use tw_schema::alert::Severity;

use super::{Check, failed_if, some_of};
use crate::machine::Unreadable;
use crate::{Finding, Machine, Outcome};

const ONLY_ROOT: Check = Check {
    feature: "TW-IDN-003",
    name: "uid_zero",
    goal: "root is the only account with the rights of root",
    severity: Severity::Critical,
    why: "A second one is the oldest way to come back after a break-in, and nobody looks at it",
    // Not `userdel -f`: it removes the home folder too, which is often /root.
    fix: "find out who made it; if nobody knows, treat the machine as compromised. Otherwise remove \
          its line with `sudo vipw`, then with `sudo vipw -s`",
};

const EMPTY_PASSWORDS: Check = Check {
    feature: "TW-IDN-005",
    name: "empty_passwords",
    goal: "Every account has a password or is locked",
    severity: Severity::Critical,
    why: "Anyone at the keyboard, or any program with `su`, becomes this user",
    fix: "`sudo passwd NAME` to set one, or `sudo passwd -l NAME` to lock the account",
};

const WEAK_HASHES: Check = Check {
    feature: "TW-IDN-005",
    name: "weak_hashes",
    goal: "Passwords are stored with a modern hash",
    severity: Severity::Medium,
    why: "If /etc/shadow leaks, an old hash gives most passwords back in minutes",
    fix: "set the password again with `sudo passwd NAME`: it is then stored with today's hash",
};

const SHELLS: Check = Check {
    feature: "TW-IDN-005",
    name: "service_shells",
    goal: "Accounts of services cannot open a session",
    severity: Severity::Low,
    why: "An attacker who gets into the service gets a comfortable place to work from",
    fix: "`sudo usermod -s /usr/sbin/nologin NAME`, unless its documentation asks for a shell",
};

/// An account of `/etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Account {
    pub(super) name: String,
    pub(super) uid: u32,
    pub(super) home: String,
    password: String,
    shell: String,
}

/// Uids below this one are for services, on every common distribution.
pub(super) const FIRST_USER: u32 = 1000;

/// The account `nobody`, and those systemd makes up while a service runs.
const NOBODY: u32 = 65534;

impl Account {
    /// Whether it is a person's, or root's.
    pub(super) fn is_a_person(&self) -> bool {
        self.uid == 0 || (self.uid >= FIRST_USER && self.uid != NOBODY)
    }
}

/// The accounts in `/etc/passwd`. Lines the system would not understand are left out.
pub(super) fn accounts(machine: &Machine) -> Result<Vec<Account>, Unreadable> {
    let text = machine
        .read("/etc/passwd")?
        .ok_or_else(|| Unreadable::because("there is no /etc/passwd".to_owned()))?;
    let account = |line: &str| {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, password, uid, _gid, _about, home, shell] = fields[..] else {
            return None;
        };
        Some(Account {
            name: name.to_owned(),
            password: password.to_owned(),
            uid: uid.parse().ok()?,
            home: home.to_owned(),
            shell: shell.trim().to_owned(),
        })
    };
    Ok(text.lines().filter_map(account).collect())
}

pub(super) fn check(machine: &Machine) -> Vec<Finding> {
    let accounts = match accounts(machine) {
        Ok(accounts) => accounts,
        Err(error) => {
            let outcome = Outcome::from(error);
            return [ONLY_ROOT, EMPTY_PASSWORDS, WEAK_HASHES, SHELLS]
                .iter()
                .map(|check| check.finding(outcome.clone()))
                .collect();
        }
    };
    let named = |is: &dyn Fn(&Account) -> bool| {
        some_of(accounts.iter().filter(|a| is(a)).map(|a| a.name.clone()))
    };
    let mut findings = vec![
        ONLY_ROOT.finding(failed_if(named(&|account| {
            account.uid == 0 && account.name != "root"
        }))),
        SHELLS.finding(failed_if(named(&|account| {
            (1..FIRST_USER).contains(&account.uid) && opens_a_session(&account.shell)
        }))),
    ];
    // Without a shadow file, /etc/passwd holds the passwords.
    let in_passwd = || {
        accounts
            .iter()
            .map(|a| (a.name.clone(), a.password.clone()))
    };
    let passwords: Result<Vec<(String, String)>, Unreadable> =
        machine.read("/etc/shadow").map(|shadow| {
            let shadow = shadow.unwrap_or_default();
            let in_shadow = shadow.lines().filter_map(|line| {
                let mut fields = line.split(':');
                Some((fields.next()?.to_owned(), fields.next()?.to_owned()))
            });
            in_shadow.chain(in_passwd()).collect()
        });
    match passwords {
        Ok(passwords) => {
            let named = |is: fn(&str) -> bool| {
                let found = passwords.iter().filter(|(_, password)| is(password));
                failed_if(some_of(found.map(|(name, _)| name.clone())))
            };
            findings.push(EMPTY_PASSWORDS.finding(named(str::is_empty)));
            findings.push(WEAK_HASHES.finding(named(is_weak)));
        }
        Err(error) => {
            let outcome = Outcome::from(error);
            findings.push(EMPTY_PASSWORDS.finding(outcome.clone()));
            findings.push(WEAK_HASHES.finding(outcome));
        }
    }
    findings
}

/// Whether a password field holds an old hash: DES, or MD5 (`$1$`).
fn is_weak(field: &str) -> bool {
    // Locked, with or without the hash it had, or no password at all.
    let hash = field.trim_start_matches('!');
    if hash.is_empty() || hash.starts_with('*') {
        return false;
    }
    // `x` in /etc/passwd: the password is in /etc/shadow.
    if hash == "x" {
        return false;
    }
    // SHA-256, SHA-512, yescrypt, gost-yescrypt, scrypt, bcrypt.
    let modern = ["$5$", "$6$", "$y$", "$gy$", "$7$", "$2a$", "$2b$", "$2y$"];
    !modern.iter().any(|prefix| hash.starts_with(prefix))
}

fn opens_a_session(shell: &str) -> bool {
    // An empty field means /bin/sh.
    let name = shell.rsplit('/').next().unwrap_or_default();
    let shells = [
        "", "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "tmux", "screen",
    ];
    shells.contains(&name)
}

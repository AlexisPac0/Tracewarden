//! TW-FIL-003: files and folders that others can read or change, and should not.
//!
//! Only their owner and mode are looked at: no file is opened, and links are not followed. What a
//! user put in their own folder cannot trick an audit run by root.

use std::fs::Metadata;
use std::os::unix::fs::MetadataExt as _;

use tw_schema::alert::Severity;

use super::accounts::accounts;
use super::{Check, failed_if, some_of};
use crate::machine::Unreadable;
use crate::{Finding, Machine, Outcome};

const FEATURE: &str = "TW-FIL-003";

const TRUSTED: Check = Check {
    feature: FEATURE,
    name: "trusted_files",
    goal: "Only root can change the files that decide who is root",
    severity: Severity::Critical,
    why: "Whoever can write one of them is root whenever they like",
    fix: "`sudo chown root FILE` and `sudo chmod go-w FILE`, then check what it holds",
};

const FOLDERS: Check = Check {
    feature: FEATURE,
    name: "program_folders",
    goal: "Only root can add programs for everyone",
    severity: Severity::Critical,
    why: "Someone can replace a program that root runs",
    fix: "`sudo chown root FOLDER` and `sudo chmod o-w FOLDER`, then look for files that do not \
          belong there",
};

const SECRETS: Check = Check {
    feature: FEATURE,
    name: "secret_files",
    goal: "Only root can read the passwords and keys of the machine",
    severity: Severity::High,
    why: "Any user can try passwords against /etc/shadow at leisure, or pass for this machine",
    fix: "`sudo chmod o-rwx FILE`; if it is a key or /etc/shadow, change what it protects",
};

const TEMPORARY: Check = Check {
    feature: FEATURE,
    name: "temporary_folders",
    goal: "In shared folders, nobody can remove the files of others",
    severity: Severity::High,
    why: "A user can swap a file that a program of root is about to use",
    fix: "`sudo chmod +t FOLDER`",
};

const USER_KEYS: Check = Check {
    feature: FEATURE,
    name: "user_keys",
    goal: "The SSH keys of users are theirs alone",
    severity: Severity::High,
    why: "Another user of this machine can copy the key and log in wherever it opens, or add their own",
    fix: "`chmod 700 ~/.ssh` and `chmod 600 FILE`; make a new key if someone else could read this one",
};

const ALL: [Check; 5] = [TRUSTED, FOLDERS, SECRETS, TEMPORARY, USER_KEYS];

/// Files whose content makes someone root, and folders of such files.
const TRUSTED_FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/crontab",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/profile",
    "/etc/ssh/sshd_config",
];
const TRUSTED_FOLDERS: &[&str] = &[
    "/etc/sudoers.d",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/pam.d",
    "/etc/ld.so.conf.d",
    "/etc/profile.d",
    "/etc/ssh/sshd_config.d",
];

const PROGRAM_FOLDERS: &[&str] = &[
    "/",
    "/etc",
    "/etc/systemd/system",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/sbin",
];

const SECRET_FILES: &[&str] = &[
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/sudoers",
];

const SHARED_FOLDERS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

const OTHERS_READ: u32 = 0o004;
const OTHERS_WRITE: u32 = 0o002;
const GROUP_WRITE: u32 = 0o020;
const STICKY: u32 = 0o1000;

/// What looking at some files gave.
#[derive(Default)]
struct Look {
    /// Whether any of them was there.
    any: bool,
    /// Each fault, with the path.
    faults: Vec<String>,
}

type Looked = Result<Look, Unreadable>;

pub(super) fn check(machine: &Machine) -> Vec<Finding> {
    let looks: [fn(&Machine) -> Looked; 5] = [trusted, folders, secrets, temporary, user_keys];
    let one = |(check, look): (&Check, &fn(&Machine) -> Looked)| {
        check.finding(match look(machine) {
            Ok(Look { any: false, .. }) => Outcome::NotApplicable {
                reason: "none of these files is here".to_owned(),
            },
            Ok(look) => failed_if(some_of(look.faults)),
            Err(error) => Outcome::from(error),
        })
    };
    ALL.iter().zip(&looks).map(one).collect()
}

impl Look {
    /// Looks at those of `paths` that are there and are not links; `bad` says what is wrong with
    /// one.
    fn at<S: AsRef<str>>(
        &mut self,
        machine: &Machine,
        paths: impl IntoIterator<Item = S>,
        bad: impl Fn(&Metadata) -> Option<&'static str>,
    ) -> Result<(), Unreadable> {
        for path in paths {
            let path = path.as_ref();
            // The mode of a link means nothing.
            let Some(meta) = machine.inspect(path)?.filter(|meta| !meta.is_symlink()) else {
                continue;
            };
            self.any = true;
            if let Some(reason) = bad(&meta) {
                self.faults.push(format!("{path} {reason}"));
            }
        }
        Ok(())
    }
}

/// See [`Look::at`].
fn look<S: AsRef<str>>(
    machine: &Machine,
    paths: impl IntoIterator<Item = S>,
    bad: impl Fn(&Metadata) -> Option<&'static str>,
) -> Looked {
    let mut look = Look::default();
    look.at(machine, paths, bad)?;
    Ok(look)
}

/// `folder/name` for each name in `folder`; none if there is no such folder.
fn inside(machine: &Machine, folder: &str) -> Result<Vec<String>, Unreadable> {
    let names = machine.list(folder)?.unwrap_or_default();
    let path = |name: &std::ffi::OsString| format!("{folder}/{}", name.to_string_lossy());
    Ok(names.iter().map(path).collect())
}

fn trusted(machine: &Machine) -> Looked {
    let mut paths: Vec<String> = TRUSTED_FILES.iter().map(|&path| path.to_owned()).collect();
    for folder in TRUSTED_FOLDERS {
        paths.push((*folder).to_owned());
        paths.extend(inside(machine, folder)?);
    }
    let root = machine.root_uid();
    look(machine, paths, |meta| {
        if meta.uid() != root {
            Some("does not belong to root")
        } else if meta.mode() & (OTHERS_WRITE | GROUP_WRITE) != 0 {
            Some("can be changed by others")
        } else {
            None
        }
    })
}

fn folders(machine: &Machine) -> Looked {
    let root = machine.root_uid();
    look(machine, PROGRAM_FOLDERS, |meta| {
        if meta.uid() != root {
            Some("does not belong to root")
        // Not the group: Debian gives /usr/local to the group `staff`, which is empty.
        } else if meta.mode() & OTHERS_WRITE != 0 {
            Some("can be changed by anyone")
        } else {
            None
        }
    })
}

fn secrets(machine: &Machine) -> Looked {
    let mut paths: Vec<String> = SECRET_FILES.iter().map(|&path| path.to_owned()).collect();
    let is_key = |path: &String| path.contains("/ssh_host_") && path.ends_with("_key");
    paths.extend(inside(machine, "/etc/ssh")?.into_iter().filter(is_key));
    look(machine, paths, |meta| {
        (meta.mode() & OTHERS_READ != 0).then_some("can be read by anyone")
    })
}

fn temporary(machine: &Machine) -> Looked {
    look(machine, SHARED_FOLDERS, |meta| {
        let open = meta.mode() & OTHERS_WRITE != 0 && meta.mode() & STICKY == 0;
        open.then_some("lets anyone remove any file")
    })
}

fn user_keys(machine: &Machine) -> Looked {
    let mut look = Look::default();
    for account in accounts(machine)? {
        // A home at `/` or none: no keys of its own.
        if !account.is_a_person() || account.home.len() < 2 {
            continue;
        }
        let folder = format!("{}/.ssh", account.home.trim_end_matches('/'));
        let (mut private, mut others) = (Vec::new(), vec![folder.clone()]);
        for path in inside(machine, &folder)? {
            let name = path.rsplit('/').next().unwrap_or_default();
            // Told by its name: the file is not opened.
            if name.starts_with("id_") && !name.contains('.') {
                private.push(path);
            } else if name.starts_with("authorized_keys") {
                others.push(path);
            }
        }
        look.at(machine, private, |meta| {
            (meta.mode() & 0o077 != 0).then_some("is a private key open to others")
        })?;
        look.at(machine, others, |meta| {
            (meta.mode() & (OTHERS_WRITE | GROUP_WRITE) != 0).then_some("can be changed by others")
        })?;
    }
    Ok(look)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_root_must_own_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("etc")).unwrap();
        std::fs::write(dir.path().join("etc/passwd"), "").unwrap();
        let machine = Machine::at(dir.path()).with_another_root();
        assert_eq!(
            trusted(&machine).unwrap().faults,
            ["/etc/passwd does not belong to root"]
        );
        assert_eq!(
            folders(&machine).unwrap().faults,
            ["/ does not belong to root", "/etc does not belong to root"]
        );
    }
}

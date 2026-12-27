//! Who uses the devices on Windows: it writes it in the registry of each user, to show it in its settings.
//!
//! A program that films as the user can also write there that it does not. It has to know that it is watched.

use std::collections::BTreeSet;
use std::io;
use std::time::Instant;

use tw_os::registry::Hive;
use tw_schema::Secret;

use super::judge::Newcomers;
use super::{Heard, Judge, JudgeError, Now, User};

/// Where Windows writes who used what, in the part of a user.
const STORE: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

/// Where the programs of the Microsoft Store are.
const FROM_STORE: &str = r"C:\Program Files\WindowsApps";

/// Looks at who uses them, in the sessions that this user can see: its own, or all for an administrator.
///
/// # Errors
///
/// Fails if it cannot be said who is expected.
pub fn now() -> Result<Now, JudgeError> {
    Ok(Now {
        users: users(&Judge::installed()?),
        pipewire: None,
    })
}

fn users(judge: &Judge) -> BTreeSet<User> {
    let mut found = BTreeSet::new();
    for sid in Hive::Users.keys("").ok().flatten().unwrap_or_default() {
        for (kind, name) in [
            (Secret::Camera, "webcam"),
            (Secret::Microphone, "microphone"),
        ] {
            // Another user's session is closed to us: nothing to say of it.
            let programs = in_use(&format!(r"{sid}\{STORE}\{name}")).unwrap_or_default();
            found.extend(programs.into_iter().map(|program| User {
                device: kind.as_str(),
                expected: judge.expects(kind, &program, None),
                program,
                // Windows does not say which one.
                script: None,
                pid: None,
                through_pipewire: false,
                by_its_word: false,
            }));
        }
    }
    found
}

/// The programs in `key` that started to use the device and did not stop.
fn in_use(key: &str) -> io::Result<Vec<String>> {
    /// Where those that are not from the Store are, by their path with `#` for `\`.
    const OTHERS: &str = "NonPackaged";
    let mut found = Vec::new();
    for name in Hive::Users.keys(key)?.unwrap_or_default() {
        if name != OTHERS && uses(&format!(r"{key}\{name}"))? {
            found.push(format!(r"{FROM_STORE}\{name}"));
        }
    }
    let others = format!(r"{key}\{OTHERS}");
    for name in Hive::Users.keys(&others)?.unwrap_or_default() {
        if uses(&format!(r"{others}\{name}"))? {
            found.push(name.replace('#', r"\"));
        }
    }
    Ok(found)
}

/// The end is 0 as long as it lasts.
fn uses(key: &str) -> io::Result<bool> {
    let started = Hive::Users.number(key, "LastUsedTimeStart")?;
    let stopped = Hive::Users.number(key, "LastUsedTimeStop")?;
    Ok(started.is_some_and(|time| time != 0) && stopped == Some(0))
}

/// Tells when a program that is not expected starts to film or to listen.
#[derive(Debug)]
pub struct Follower {
    judge: Judge,
    newcomers: Newcomers,
}

impl Follower {
    /// A follower that asks `judge` who is expected.
    #[must_use]
    pub fn new(judge: Judge) -> Self {
        Self {
            judge,
            newcomers: Newcomers::default(),
        }
    }

    /// Who started since the last call.
    pub fn heard(&mut self) -> Vec<Heard> {
        let users = users(&self.judge);
        self.newcomers
            .among(users, &self.judge, Instant::now())
            .into_iter()
            .map(Heard::Spotted)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::*;

    const RULES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/devices");

    fn write(key: &str, start: u64, stop: u64) {
        for (name, value) in [("LastUsedTimeStart", start), ("LastUsedTimeStop", stop)] {
            let done = Command::new(r"C:\Windows\System32\reg.exe")
                .args([
                    "add",
                    key,
                    "/v",
                    name,
                    "/t",
                    "REG_QWORD",
                    "/d",
                    &value.to_string(),
                    "/f",
                ])
                .output()
                .unwrap();
            assert!(done.status.success(), "{done:?}");
        }
    }

    #[test]
    fn a_program_is_told_from_its_start_to_its_end() {
        let judge = Judge::load(Path::new(RULES), Path::new(r"C:\no\config.toml")).unwrap();
        let mut follower = Follower::new(judge);
        let mut heard = || -> Vec<String> {
            let heard = follower.heard().into_iter();
            heard
                .filter_map(|heard| match heard {
                    Heard::Spotted(spotted) => Some(spotted.user.program),
                    Heard::Deaf(_) => None,
                })
                .filter(|program| program.contains("tw-test"))
                .collect()
        };
        assert!(heard().is_empty());
        let store = format!(r"HKCU\{STORE}\webcam");
        let spy = format!(r"{store}\NonPackaged\C:#Users#al#tw-test-spy.exe");
        let store_app = format!(r"{store}\tw-test_8wekyb3d8bbwe");
        let stopped = format!(r"{store}\NonPackaged\C:#tw-test-stopped.exe");
        let expected = format!(r"{store}\NonPackaged\C:#Program Files#Mozilla Firefox#tw-test.exe");
        write(&spy, 5, 0);
        write(&store_app, 5, 0);
        write(&stopped, 5, 6);
        write(&expected, 5, 0);
        assert_eq!(
            heard(),
            [
                r"C:\Program Files\WindowsApps\tw-test_8wekyb3d8bbwe",
                r"C:\Users\al\tw-test-spy.exe"
            ]
        );
        assert!(heard().is_empty(), "told once");
        for key in [&spy, &store_app, &stopped, &expected] {
            let _ = Command::new(r"C:\Windows\System32\reg.exe")
                .args(["delete", key, "/f"])
                .output();
        }
    }
}

//! Who is expected to film or to listen, and who is new.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tw_engine::allow::Allowed;
use tw_engine::{Rule, RuleError};
use tw_os::places;
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Secret, Source, Target,
    Timestamp,
};

use super::{Spotted, User};
use crate::status::escape;

/// How long the same program is not told again for the same device: as `tw-sensor` does.
const QUIET: Duration = Duration::from_secs(600);

/// Says who is expected: the rule, and what the owner allows.
#[derive(Debug)]
pub struct Judge {
    rule: Rule,
    allowed: Allowed,
    host: Hostname,
}

/// Why it cannot be said who is expected.
#[derive(Debug)]
#[non_exhaustive]
pub enum JudgeError {
    /// A file could not be read.
    Read(PathBuf, io::Error),
    /// The rule is not valid.
    Rule(RuleError),
    /// The configuration is not valid.
    Config(PathBuf, String),
}

impl fmt::Display for JudgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(path, error) => write!(f, "cannot read {}: {error}", path.display()),
            Self::Rule(error) => write!(f, "{error}"),
            Self::Config(path, error) => write!(f, "{}: {}", path.display(), escape(error)),
        }
    }
}

impl std::error::Error for JudgeError {}

impl Judge {
    /// With the rule and the configuration installed on this machine.
    ///
    /// # Errors
    ///
    /// As [`Self::load`].
    pub fn installed() -> Result<Self, JudgeError> {
        let rule = Path::new(places::RULES).join("devices/TW-PHY-006.toml");
        Self::load(&rule, Path::new(places::CONFIG))
    }

    /// Reads the rule, and the configuration if there is one.
    ///
    /// # Errors
    ///
    /// Fails if one of them cannot be read or is not valid.
    pub fn load(rule: &Path, config: &Path) -> Result<Self, JudgeError> {
        let text = fs::read(rule).map_err(|error| JudgeError::Read(rule.to_owned(), error))?;
        let rule = Rule::from_toml(rule, &text).map_err(JudgeError::Rule)?;
        let allowed = match fs::read_to_string(config) {
            Ok(text) => Allowed::in_config(&text)
                .map_err(|error| JudgeError::Config(config.to_owned(), error))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Allowed::default(),
            Err(error) => return Err(JudgeError::Read(config.to_owned(), error)),
        };
        let host = Hostname::new("localhost")
            .map_err(|error| JudgeError::Config(config.to_owned(), error.to_string()))?;
        Ok(Self {
            rule,
            allowed,
            host,
        })
    }

    /// Whether `program` is expected to use this kind of device. One whose path cannot be written is not.
    pub(super) fn expects(&self, kind: Secret, program: &str) -> bool {
        self.event(kind, program)
            .is_some_and(|event| self.allowed.allows(&event) || !self.rule.matches(&event))
    }

    /// The event `tw-sensor` would have sent. It goes nowhere.
    fn event(&self, kind: Secret, program: &str) -> Option<Event> {
        Some(Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: Source::new("pipewire").ok()?,
            action: Action::new("open").ok()?,
            body: Body::Act {
                actor: Process {
                    pid: 0,
                    ppid: None,
                    uid: tw_os::user_id(),
                    exe: FilePath::new(in_any_home(program)).ok()?,
                },
                target: Target::File(FileTarget {
                    path: FilePath::new("/dev").ok()?,
                    secret: Some(kind),
                    scrambled: false,
                }),
            },
            container: None,
            caused_by: None,
        })
    }
}

/// The path with which rules name a program of Windows installed for one user: that of the user that every new one is copied from.
fn in_any_home(program: &str) -> Cow<'_, str> {
    const HOMES: &str = r"C:\Users\";
    let of_someone = program
        .get(..HOMES.len())
        .filter(|start| start.eq_ignore_ascii_case(HOMES))
        .and_then(|_| program[HOMES.len()..].split_once('\\'));
    match of_someone {
        // Anyone can write there.
        Some((name, rest)) if !name.eq_ignore_ascii_case("Public") => {
            Cow::Owned(format!(r"{HOMES}Default\{rest}"))
        }
        _ => Cow::Borrowed(program),
    }
}

/// Tells who is new.
#[derive(Debug, Default)]
pub(super) struct Newcomers {
    /// Those that use a device now.
    present: BTreeSet<User>,
    /// When each was told: its device and its program.
    told: HashMap<(&'static str, String), Instant>,
}

impl Newcomers {
    /// Those of `users` that were not there the last time, and are not expected.
    pub(super) fn among(
        &mut self,
        users: BTreeSet<User>,
        judge: &Judge,
        now: Instant,
    ) -> Vec<Spotted> {
        self.told
            .retain(|_, last| now.duration_since(*last) < QUIET);
        let mut spotted = Vec::new();
        for user in users.difference(&self.present) {
            let key = (user.device, user.program.clone());
            if user.expected || self.told.contains_key(&key) {
                continue;
            }
            self.told.insert(key, now);
            spotted.push(Spotted {
                time: Timestamp::now(),
                feature: judge.rule.id().as_str().to_owned(),
                severity: judge.rule.severity(),
                title: judge.rule.title().to_owned(),
                user: user.clone(),
            });
        }
        self.present = users;
        spotted
    }
}

#[cfg(test)]
mod tests {
    use super::in_any_home;

    #[test]
    fn a_program_of_someone_is_named_as_if_it_were_of_anyone() {
        for (program, named) in [
            (
                r"C:\Users\al\AppData\Local\Discord\app-1\Discord.exe",
                r"C:\Users\Default\AppData\Local\Discord\app-1\Discord.exe",
            ),
            (r"c:\users\al\x.exe", r"C:\Users\Default\x.exe"),
            (r"C:\Users\Public\x.exe", r"C:\Users\Public\x.exe"),
            (r"C:\Users\x.exe", r"C:\Users\x.exe"),
            (r"C:\Program Files\x.exe", r"C:\Program Files\x.exe"),
            ("/home/al/x", "/home/al/x"),
            ("C:\\Usersé", "C:\\Usersé"),
        ] {
            assert_eq!(in_any_home(program), named);
        }
    }
}

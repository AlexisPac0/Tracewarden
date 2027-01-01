//! Who is expected to film, to listen or to record the screen, and who is new.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tw_engine::allow::Allowed;
use tw_engine::approve::{self, Asked, Verdict};
use tw_engine::{Rule, RuleError};
use tw_os::{approvals, places, seal};
use tw_schema::approval::Seal;
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Secret, Source, Target,
    Timestamp,
};

use super::{Spotted, User};
use crate::status::escape;

/// How long the same program is not told again for the same device: as `tw-sensor` does.
const QUIET: Duration = Duration::from_secs(600);

/// Says who is expected: the rules, and what the owner allows.
#[derive(Debug)]
pub struct Judge {
    /// On the webcam and the microphone.
    devices: Rule,
    /// On the screen.
    screen: Rule,
    allowed: Allowed,
    /// The file of what the owner said is normal, next to the configuration.
    approvals: PathBuf,
    host: Hostname,
}

/// Why it cannot be said who is expected.
#[derive(Debug)]
#[non_exhaustive]
pub enum JudgeError {
    /// A file could not be read.
    Read(PathBuf, io::Error),
    /// A rule is not valid.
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
    /// With the rules and the configuration installed on this machine.
    ///
    /// # Errors
    ///
    /// As [`Self::load`].
    pub fn installed() -> Result<Self, JudgeError> {
        let rules = Path::new(places::RULES).join("devices");
        Self::load(&rules, Path::new(places::CONFIG))
    }

    /// Reads TW-PHY-006 and TW-PHY-016 in the folder `rules`, and the configuration if there is one.
    ///
    /// # Errors
    ///
    /// Fails if one of them cannot be read or is not valid.
    pub fn load(rules: &Path, config: &Path) -> Result<Self, JudgeError> {
        let rule = |name: &str| {
            let path = rules.join(name);
            let text = fs::read(&path).map_err(|error| JudgeError::Read(path.clone(), error))?;
            Rule::from_toml(&path, &text).map_err(JudgeError::Rule)
        };
        let allowed = match fs::read_to_string(config) {
            Ok(text) => Allowed::in_config(&text)
                .map_err(|error| JudgeError::Config(config.to_owned(), error))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Allowed::default(),
            Err(error) => return Err(JudgeError::Read(config.to_owned(), error)),
        };
        let host = Hostname::new("localhost")
            .map_err(|error| JudgeError::Config(config.to_owned(), error.to_string()))?;
        Ok(Self {
            devices: rule("TW-PHY-006.toml")?,
            screen: rule("TW-PHY-016.toml")?,
            allowed,
            approvals: config.with_file_name("approvals.json"),
            host,
        })
    }

    /// Whether `program`, that runs `script` if it is an interpreter, is expected to use this kind of device. One whose path cannot be written is not.
    pub(super) fn expects(&self, kind: Secret, program: &str, script: Option<&str>) -> bool {
        let rule = self.rule_on(kind.as_str());
        self.event(kind, program, script).is_some_and(|event| {
            self.allowed.allows(&event) || !rule.matches(&event) || self.is_approved(event)
        })
    }

    /// Whether the owner said that this is normal. The list is read each time: few programs come this far.
    fn is_approved(&self, mut event: Event) -> bool {
        let Ok(approvals) = approvals::load(&self.approvals) else {
            return false;
        };
        let Some(asked) = Asked::by(&event) else {
            return false;
        };
        let is_named =
            |path: &&FilePath| **path == asked.program || Some(*path) == asked.script.as_ref();
        let sealed = |path: &FilePath| {
            Some(Seal {
                path: path.clone(),
                sha256: seal::of(Path::new(path.as_str())).ok()?,
            })
        };
        event.seals = approvals
            .sealed()
            .filter(is_named)
            .filter_map(sealed)
            .collect();
        approve::judge(&approvals, &event) == Verdict::Normal
    }

    /// The rule on a kind of device, by its name.
    fn rule_on(&self, device: &str) -> &Rule {
        if device == Secret::Screen.as_str() {
            &self.screen
        } else {
            &self.devices
        }
    }

    /// The event `tw-sensor` would have sent. It goes nowhere.
    fn event(&self, kind: Secret, program: &str, script: Option<&str>) -> Option<Event> {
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
                    exe: FilePath::new(program).ok()?,
                },
                target: Target::File(FileTarget {
                    path: FilePath::new("/dev").ok()?,
                    secret: Some(kind),
                    scrambled: false,
                    script: script.map(FilePath::new).transpose().ok()?,
                    assistant: None,
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        })
    }
}

/// Tells who is new.
#[derive(Debug, Default)]
pub(super) struct Newcomers {
    /// Those that use a device now.
    present: BTreeSet<User>,
    /// When each was told: its device, its program and its script.
    told: HashMap<(&'static str, String, Option<String>), Instant>,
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
            let key = (user.device, user.program.clone(), user.script.clone());
            if user.expected || self.told.contains_key(&key) {
                continue;
            }
            self.told.insert(key, now);
            let rule = judge.rule_on(user.device);
            spotted.push(Spotted {
                time: Timestamp::now(),
                feature: rule.id().as_str().to_owned(),
                severity: rule.severity(),
                title: rule.title().to_owned(),
                user: user.clone(),
            });
        }
        self.present = users;
        spotted
    }
}

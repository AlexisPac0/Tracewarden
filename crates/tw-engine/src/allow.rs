//! The programs the owner allows, besides those the rules know: `[secrets]`, `[tokens]`, `[encryption]`, `[capture]`,
//! `[input]`, `[programs]` and `[mining]` of `/etc/tracewarden/config.toml` (ADR 0022, ADR 0028, ADR 0029, ADR 0023, ADR 0048, ADR 0027, ADR 0058); and in `[control]`, the tools
//! that may control this machine (ADR 0052).

use std::path::{Path, PathBuf};

use crate::condition;
use serde::Deserialize;
use tw_schema::{Body, Event, FilePath, Secret, Target};

/// `[secrets]`, `[tokens]`, `[encryption]`, `[capture]`, `[input]`, `[programs]` or `[mining]`: programs that the owner allows, besides those the rules know.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct AllowSection {
    /// Programs, or folders of programs. Whoever can write there does the same unseen.
    pub allow: Vec<PathBuf>,
}

/// What the owner allows. A list for each right: a program for video calls has no reason to read passwords.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Allowed {
    /// Who may open passwords, private keys and tokens.
    pub secrets: AllowSection,
    /// Who may open the tokens of a developer, and nothing else.
    pub tokens: AllowSection,
    /// Who may turn files to noise.
    pub encryption: AllowSection,
    /// Who may open the webcam and the microphone, and record the screen.
    pub capture: AllowSection,
    /// Who may listen to the keyboard, and read all that is copied.
    pub input: AllowSection,
    /// Who may start from a temporary folder or from memory, start a shell, or start what does; and go to the Internet from an odd place.
    pub programs: AllowSection,
    /// Who may mine cryptocurrency, and keep the processor busy for long.
    pub mining: AllowSection,
    /// Which tools may let someone elsewhere control this machine.
    pub control: ToolsSection,
}

/// `[control]`: the tools that the owner allows, by their names. What else is there is for `tw-core`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ToolsSection {
    /// Their names, as alerts say them.
    pub allow: Vec<String>,
}

impl Allowed {
    /// The lists in the text of `/etc/tracewarden/config.toml`, whatever else is there.
    ///
    /// # Errors
    ///
    /// Fails if it is not TOML, or if a list is not valid.
    pub fn in_config(text: &str) -> Result<Self, String> {
        let allowed: Self = toml::from_str(text).map_err(|error| error.message().to_owned())?;
        allowed.validate()?;
        Ok(allowed)
    }

    /// Checks that each list names places.
    ///
    /// # Errors
    ///
    /// Fails on a relative path, and on `/`, which would allow everyone.
    pub fn validate(&self) -> Result<(), &'static str> {
        let is_place = |path: &PathBuf| path.is_absolute() && path.file_name().is_some();
        if !self.secrets.allow.iter().all(is_place) {
            return Err("secrets.allow must be absolute paths to programs or their folders");
        }
        if !self.tokens.allow.iter().all(is_place) {
            return Err("tokens.allow must be absolute paths to programs or their folders");
        }
        if !self.encryption.allow.iter().all(is_place) {
            return Err("encryption.allow must be absolute paths to programs or their folders");
        }
        if !self.capture.allow.iter().all(is_place) {
            return Err("capture.allow must be absolute paths to programs or their folders");
        }
        if !self.input.allow.iter().all(is_place) {
            return Err("input.allow must be absolute paths to programs or their folders");
        }
        if !self.programs.allow.iter().all(is_place) {
            return Err("programs.allow must be absolute paths to programs or their folders");
        }
        if !self.mining.allow.iter().all(is_place) {
            return Err("mining.allow must be absolute paths to programs or their folders");
        }
        Ok(())
    }

    /// Whether the owner allows this: no rule sees it then. It is in the journal all the same.
    #[must_use]
    pub fn allows(&self, event: &Event) -> bool {
        let Body::Act { actor, target } = &event.body else {
            return false;
        };
        match target {
            Target::File(file) if file.scrambled => self.encryption.has(&actor.exe),
            Target::File(file) => match file.secret {
                None => false,
                Some(Secret::Camera | Secret::Microphone | Secret::Screen) => {
                    self.capture.has(&actor.exe)
                }
                Some(Secret::Keyboard | Secret::Clipboard) => self.input.has(&actor.exe),
                Some(
                    Secret::PackageToken | Secret::GitToken | Secret::ServerKey | Secret::AiToken,
                ) => self.tokens.has(&actor.exe) || self.secrets.has(&actor.exe),
                Some(_) => self.secrets.has(&actor.exe),
            },
            // Where programs may start from anywhere, a miner may not.
            Target::Process(target) if target.start.work.is_some() => {
                self.mining.has(&target.exe)
                    || target
                        .start
                        .script
                        .as_ref()
                        .is_some_and(|script| self.mining.has(script))
            }
            // Nobody has a good reason to become root this way, or to give a shell to another machine.
            Target::Process(target) => {
                !target.start.gained_root
                    && target.start.remote.is_none()
                    && (self.programs.has(&actor.exe) || self.programs.has(&target.exe))
            }
            Target::Connection(connection) => {
                self.programs.has(&actor.exe) || self.programs.has(&connection.program)
            }
            // Whoever writes a skill would have each of its changes told.
            Target::Skill(skill) => self.programs.has(&skill.path),
            Target::Package(package) => self.programs.has(&package.path),
            Target::Control(control) => {
                let mut names = self.control.allow.iter();
                names.any(|name| tw_os::control::is_a(&control.tool, name))
            }
            _ => false,
        }
    }
}

impl AllowSection {
    fn has(&self, program: &FilePath) -> bool {
        self.allow.iter().any(|allowed| match allowed.to_str() {
            // Capitals do not count on Windows, and `*` is any user.
            Some(allowed) => condition::holds(allowed, program.as_str()),
            None => Path::new(program.as_str()).starts_with(allowed),
        })
    }
}

// With paths of Linux.
#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lists_are_read_whatever_else_the_file_says() {
        let text = "[api]\ngroup = \"x\"\n[later]\nx = 1\n[capture]\nallow = [\"/opt/zoom\"]\n";
        let allowed = Allowed::in_config(text).unwrap();
        assert_eq!(allowed.capture.allow, [PathBuf::from("/opt/zoom")]);
        assert!(allowed.secrets.allow.is_empty());
        assert_eq!(Allowed::in_config("").unwrap(), Allowed::default());
        assert_eq!(
            Allowed::in_config("[programs]\nallow = [\"/home/a/Apps\"]")
                .unwrap()
                .programs
                .allow,
            [PathBuf::from("/home/a/Apps")]
        );
        for bad in [
            "[capture]\nallow = [\"/\"]",
            "[secrets]\nallow = [\"zoom\"]",
            "[capture]\nalow = []",
            "[capture",
        ] {
            assert!(Allowed::in_config(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_program_the_owner_allows_may_start_others_but_never_become_root_or_give_a_shell() {
        let start = |actor: &str, exe: &str, more: &str| {
            let json = format!(
                r#"{{"schema":"tw.event/2","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S","time":"2026-12-05T15:51:02Z","host":"pc",
                "source":"ebpf.exec","category":"process","action":"exec","actor":{{"pid":2,"ppid":1,"uid":1000,"exe":"{actor}"}},
                "target":{{"exe":"{exe}","argv":[]{more}}},"container":null,"caused_by":null}}"#
            );
            Event::from_json(json.as_bytes()).unwrap()
        };
        let allowed = Allowed::in_config("[programs]\nallow = [\"/home/a/Apps\"]").unwrap();
        let app = "/home/a/Apps/x.AppImage";
        assert!(allowed.allows(&start(app, "/tmp/.mount_x/AppRun", "")));
        assert!(allowed.allows(&start("/usr/bin/bash", app, "")));
        assert!(!allowed.allows(&start("/home/a/Apps2/x", "/tmp/x", "")));
        assert!(!allowed.allows(&start(app, "/tmp/x", r#","gained_root":true"#)));
        assert!(!allowed.allows(&start(
            app,
            "/usr/bin/bash",
            r#","remote_ip":"203.0.113.7""#
        )));
    }

    #[test]
    fn the_skills_that_the_owner_writes_are_left_alone() {
        let skill = |path: &str| {
            let json = format!(
                r#"{{"schema":"tw.event/6","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S","time":"2027-01-01T22:51:02Z","host":"pc",
                "source":"tw-core.skills","category":"skill","action":"arrive","actor":{{"pid":2,"ppid":1,"uid":1000,"exe":"/usr/bin/node"}},
                "target":{{"path":"{path}","trap":"carried_program","file":"{path}/x"}},"container":null,"caused_by":null}}"#
            );
            Event::from_json(json.as_bytes()).unwrap()
        };
        let mine = Allowed::in_config("[programs]\nallow = [\"/home/a/my-skills\"]").unwrap();
        assert!(mine.allows(&skill("/home/a/my-skills/audit")));
        assert!(!mine.allows(&skill("/home/a/.claude/skills/audit")));
    }

    #[test]
    fn a_program_that_may_start_from_anywhere_may_not_mine() {
        let mines = |exe: &str| {
            let json = format!(
                r#"{{"schema":"tw.event/4","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S","time":"2026-12-30T01:51:02Z","host":"pc",
                "source":"ebpf.exec","category":"process","action":"exec","actor":{{"pid":2,"ppid":1,"uid":1000,"exe":"/usr/bin/bash"}},
                "target":{{"exe":"{exe}","argv":[],"work":"mining_command"}},"container":null,"caused_by":null}}"#
            );
            Event::from_json(json.as_bytes()).unwrap()
        };
        let programs = Allowed::in_config("[programs]\nallow = [\"/home/a/Apps\"]").unwrap();
        assert!(!programs.allows(&mines("/home/a/Apps/x")));
        let mining = Allowed::in_config("[mining]\nallow = [\"/home/a/Apps/x\"]").unwrap();
        assert!(mining.allows(&mines("/home/a/Apps/x")));
        assert!(!mining.allows(&mines("/home/a/Apps/y")));
        assert!(Allowed::in_config("[mining]\nallow = [\"/\"]").is_err());
    }

    #[test]
    fn a_program_the_owner_allows_may_go_to_the_internet() {
        let goes = |exe: &str, program: &str| {
            let json = format!(
                r#"{{"schema":"tw.event/2","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S","time":"2026-12-05T15:51:02Z","host":"pc",
                "source":"ebpf.connect","category":"connection","action":"connect","actor":{{"pid":2,"ppid":1,"uid":1000,"exe":"{exe}"}},
                "target":{{"protocol":"tcp","program":"{program}","remote_ip":"203.0.113.7","remote_port":443}},"container":null,"caused_by":null}}"#
            );
            Event::from_json(json.as_bytes()).unwrap()
        };
        let allowed = Allowed::in_config("[programs]\nallow = [\"/home/a/.cache/uv\"]").unwrap();
        let python = "/usr/bin/python3";
        assert!(allowed.allows(&goes(python, "/home/a/.cache/uv/x/bin/tool")));
        assert!(allowed.allows(&goes("/home/a/.cache/uv/x/tool", "/home/a/y.py")));
        assert!(!allowed.allows(&goes(python, "/home/a/.cache/uvx/tool")));
        assert!(!allowed.allows(&goes(python, python)));
    }
}

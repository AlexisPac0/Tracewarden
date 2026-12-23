//! The programs the owner allows, besides those the rules know: `[secrets]` and `[capture]` of
//! `/etc/tracewarden/config.toml` (ADR 0022, ADR 0023).

use std::path::{Path, PathBuf};

use serde::Deserialize;
use tw_schema::{Body, Event, Secret, Target};

/// `[secrets]` and `[capture]`: programs that the owner allows, besides those the rules know.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct AllowSection {
    /// Programs, or folders of programs. Whoever can write there does the same unseen.
    pub allow: Vec<PathBuf>,
}

/// What the owner allows. Two lists: a program for video calls has no reason to read passwords.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Allowed {
    /// Who may open passwords and private keys.
    pub secrets: AllowSection,
    /// Who may open the webcam and the microphone.
    pub capture: AllowSection,
}

impl Allowed {
    /// The two lists of a configuration already read.
    #[must_use]
    pub const fn new(secrets: AllowSection, capture: AllowSection) -> Self {
        Self { secrets, capture }
    }

    /// The two lists in the text of `/etc/tracewarden/config.toml`, whatever else is there.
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
        if !self.capture.allow.iter().all(is_place) {
            return Err("capture.allow must be absolute paths to programs or their folders");
        }
        Ok(())
    }

    /// Whether the owner allows this opening: no rule sees it then. It is in the journal all the same.
    #[must_use]
    pub fn allows(&self, event: &Event) -> bool {
        let Body::Act {
            actor,
            target: Target::File(file),
        } = &event.body
        else {
            return false;
        };
        let section = match file.secret {
            None => return false,
            Some(Secret::Camera | Secret::Microphone) => &self.capture,
            Some(_) => &self.secrets,
        };
        let program = Path::new(actor.exe.as_ref() as &str);
        section
            .allow
            .iter()
            .any(|allowed| program.starts_with(allowed))
    }
}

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
        for bad in [
            "[capture]\nallow = [\"/\"]",
            "[secrets]\nallow = [\"zoom\"]",
            "[capture]\nalow = []",
            "[capture",
        ] {
            assert!(Allowed::in_config(bad).is_err(), "{bad}");
        }
    }
}

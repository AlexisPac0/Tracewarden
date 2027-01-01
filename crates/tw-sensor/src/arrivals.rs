//! What matters as soon as it is written, whatever is in it: the skills of coding assistants (ADR 0067) and the packages of npm and of Python (ADR 0070). The sources
//! that watch the homes give their names here.

use std::path::{Path, PathBuf};

use tw_schema::{FilePath, Process};

use crate::{packages, skills};

/// The sources that look at what arrived.
#[derive(Debug, Clone, Default)]
pub struct Arrivals {
    /// Looks at skills.
    pub skills: Option<skills::Teller>,
    /// Looks at packages.
    pub packages: Option<packages::Teller>,
}

impl Arrivals {
    /// Whether one of them wants to know that the file at `path` was written. Asked for each file.
    pub(crate) fn want(&self, path: &Path) -> bool {
        self.skills.is_some() && skills::Teller::wants(path)
            || self.packages.is_some() && packages::Teller::wants(path)
    }

    /// The file at `path` was written by `actor`, which runs `script`.
    pub(crate) fn tell(&self, path: PathBuf, actor: Process, script: Option<FilePath>) {
        match (&self.skills, &self.packages) {
            (Some(skills), _) if skills::Teller::wants(&path) => {
                skills.arrives(path, actor, script)
            }
            (_, Some(packages)) => packages.arrives(path, actor, script),
            _ => {}
        }
    }
}

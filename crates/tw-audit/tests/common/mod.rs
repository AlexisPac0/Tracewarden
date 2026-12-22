//! Machines made of a few files, for the tests of the checks.

use std::fs;
use std::path::PathBuf;

use tw_audit::{Finding, Machine, Outcome, Report};

/// A machine under construction: an empty one passes, fails and knows nothing.
pub struct Files {
    dir: tempfile::TempDir,
}

#[allow(dead_code, reason = "each test file uses some of it")]
impl Files {
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    pub fn path(&self, path: &str) -> PathBuf {
        self.dir.path().join(path.trim_start_matches('/'))
    }

    /// Writes the file at `path`, an absolute path on the machine, with its folders.
    pub fn write(&self, path: &str, text: &str) -> &Self {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
        self
    }

    /// Sets the mode of the file or folder at `path`.
    pub fn mode(&self, path: &str, mode: u32) -> &Self {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(self.path(path), fs::Permissions::from_mode(mode)).unwrap();
        self
    }

    pub fn audit(&self) -> Report {
        tw_audit::audit(&Machine::at(self.dir.path()))
    }

    /// The finding of one check.
    pub fn finding(&self, feature: &str, check: &str) -> Finding {
        let mut findings = self.audit().findings;
        findings.retain(|finding| finding.feature == feature && finding.check == check);
        assert_eq!(findings.len(), 1, "{feature} {check}");
        findings.remove(0)
    }

    pub fn outcome(&self, feature: &str, check: &str) -> Outcome {
        self.finding(feature, check).outcome
    }

    /// What a check that must fail found.
    pub fn found(&self, feature: &str, check: &str) -> String {
        match self.outcome(feature, check) {
            Outcome::Failed { found } => found,
            other => panic!("{feature} {check} did not fail: {other:?}"),
        }
    }
}

//! On-demand security checks behind `tracewarden audit` (TW-AUD-001, ADR 0016).
//!
//! A check looks at one thing that should be true of a machine, and returns a [`Finding`]: whether
//! it is, what was found, why it matters and how to fix it. The findings add up to a [`Score`] out
//! of 100.
//!
//! **Checks only read files**, under a root that tests replace ([`Machine`]). They run no command,
//! open no connection and change nothing, so an audit is safe to run as root at any time. What
//! they cannot read is [`Outcome::Unknown`], never a guess.
//!
//! [`hunt()`] looks for something else, under the same rules: signs that someone is already inside (ADR 0041).
//!
//! That is Linux. On Windows (`windows`) they read the registry, and run `netstat` and `tasklist`, which only read too.

mod check;
mod hunt;
pub mod installed;
mod open_port;
mod projects;
mod score;
mod services;

#[cfg(unix)]
mod checks;
#[cfg(unix)]
mod machine;
#[cfg(unix)]
mod packages;
#[cfg(unix)]
mod ports;
#[cfg(unix)]
mod tree;
#[cfg(any(windows, test))]
mod windows;

use serde::Serialize;
use tw_schema::alert::Severity;

pub use hunt::{At, Begin, Beginnings, Hunted, Key, Maker, Sign, Start, begins, hunt};
#[cfg(unix)]
pub use machine::Machine;
pub use open_port::{OpenPort, Program};
#[cfg(unix)]
pub use packages::{Change, Comparison, Difference, PackagesError, compare_packages};
#[cfg(unix)]
pub use ports::open_ports;
pub use projects::{Found, Odd, Project, Projects, Tool, Unread, When, Why, projects};
pub use score::Score;
pub use tw_schema::Protocol;
#[cfg(windows)]
pub use windows::{Machine, open_ports};

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Outcome {
    /// The machine is as it should be.
    Passed,
    /// It is not.
    Failed {
        /// What was found instead. It can hold text from the machine's files: escape it before
        /// printing.
        found: String,
    },
    /// The check makes no sense here: no such service, no such kernel feature.
    NotApplicable {
        /// Why.
        reason: String,
    },
    /// The check could not be made, usually for lack of rights.
    Unknown {
        /// Why.
        reason: String,
    },
}

/// One check and its result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// The feature of the catalogue it belongs to, such as `TW-KRN-001`.
    pub feature: &'static str,
    /// Its name, unique in the feature, such as `kptr_restrict`.
    pub check: &'static str,
    /// What should be true, as a sentence.
    pub goal: &'static str,
    /// How serious it is when it is not.
    pub severity: Severity,
    /// What was found.
    #[serde(flatten)]
    pub outcome: Outcome,
    /// What an attacker gains when it is not true.
    pub why: &'static str,
    /// How to make it true.
    pub fix: String,
}

impl Finding {
    /// Whether there is something to fix.
    #[must_use]
    pub fn failed(&self) -> bool {
        matches!(self.outcome, Outcome::Failed { .. })
    }
}

/// The result of an audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The score; `None` if no check could be made.
    pub score: Option<Score>,
    /// Every check, what is to fix first and the most serious first.
    pub findings: Vec<Finding>,
}

/// Makes every check on `machine`.
#[must_use]
pub fn audit(machine: &Machine) -> Report {
    #[cfg(unix)]
    let mut findings = checks::all(machine);
    #[cfg(windows)]
    let mut findings = windows::all(machine);
    // Stable: checks of the same severity stay grouped by feature.
    findings.sort_by_key(|finding| {
        let rank = match finding.outcome {
            Outcome::Failed { .. } => 0,
            Outcome::Unknown { .. } => 1,
            Outcome::Passed => 2,
            Outcome::NotApplicable { .. } => 3,
        };
        (rank, std::cmp::Reverse(finding.severity))
    });
    Report {
        score: Score::of(&findings),
        findings,
    }
}

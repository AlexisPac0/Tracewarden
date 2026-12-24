//! What the checks of both systems are made of.

use tw_schema::alert::Severity;

use crate::{Finding, Outcome};

/// What a check says whatever it finds (see [`Finding`]).
#[derive(Clone, Copy)]
pub(crate) struct Check {
    pub(crate) feature: &'static str,
    pub(crate) name: &'static str,
    pub(crate) goal: &'static str,
    pub(crate) severity: Severity,
    pub(crate) why: &'static str,
    pub(crate) fix: &'static str,
}

impl Check {
    pub(crate) fn finding(&self, outcome: Outcome) -> Finding {
        Finding {
            feature: self.feature,
            check: self.name,
            goal: self.goal,
            severity: self.severity,
            outcome,
            why: self.why,
            fix: self.fix.to_owned(),
        }
    }
}

/// Most things named in what a check found.
const MAX_NAMED: usize = 5;

/// The first of `found`, and how many more there are; `None` if there is nothing.
pub(crate) fn some_of(found: impl IntoIterator<Item = String>) -> Option<String> {
    let mut names: Vec<String> = found.into_iter().collect();
    if names.is_empty() {
        return None;
    }
    let more = names.len().saturating_sub(MAX_NAMED);
    names.truncate(MAX_NAMED);
    let mut text = names.join(", ");
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    Some(text)
}

/// Failed if something was found.
pub(crate) fn failed_if(found: Option<String>) -> Outcome {
    match found {
        Some(found) => Outcome::Failed { found },
        None => Outcome::Passed,
    }
}

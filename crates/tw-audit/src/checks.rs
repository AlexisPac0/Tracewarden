//! Every check, one module per feature of the catalogue.

mod accounts;
mod files;
mod kernel;
mod network;
mod protections;
mod ssh;

use tw_schema::alert::Severity;

use crate::{Finding, Machine, Outcome};

/// Makes every check, in a fixed order.
pub(crate) fn all(machine: &Machine) -> Vec<Finding> {
    [
        kernel::check,
        ssh::check,
        accounts::check,
        files::check,
        network::check,
        protections::check,
    ]
    .iter()
    .flat_map(|check| check(machine))
    .collect()
}

/// What a check says whatever it finds (see [`Finding`]).
#[derive(Clone, Copy)]
struct Check {
    feature: &'static str,
    name: &'static str,
    goal: &'static str,
    severity: Severity,
    why: &'static str,
    fix: &'static str,
}

impl Check {
    fn finding(&self, outcome: Outcome) -> Finding {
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
fn some_of(found: impl IntoIterator<Item = String>) -> Option<String> {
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
fn failed_if(found: Option<String>) -> Outcome {
    match found {
        Some(found) => Outcome::Failed { found },
        None => Outcome::Passed,
    }
}

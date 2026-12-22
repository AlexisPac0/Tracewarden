//! Every check, one module per feature of the catalogue.

mod kernel;
mod ssh;

use tw_schema::alert::Severity;

use crate::{Finding, Machine, Outcome};

/// Makes every check, in a fixed order.
pub(crate) fn all(machine: &Machine) -> Vec<Finding> {
    [kernel::check, ssh::check]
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

/// Failed if something was found.
fn failed_if(found: Option<String>) -> Outcome {
    match found {
        Some(found) => Outcome::Failed { found },
        None => Outcome::Passed,
    }
}

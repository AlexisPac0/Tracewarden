//! The score out of 100 (ADR 0016).

use serde::Serialize;
use tw_schema::alert::Severity;

use crate::{Finding, Outcome};

/// A score out of 100: the share of the checks that passed, each counting for its severity, with a
/// ceiling when something serious failed.
///
/// The ceiling is what makes it honest: twenty small checks that pass must not hide a second root
/// account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Score {
    /// From 0 to 100.
    pub value: u8,
    /// Whether some checks could not be made: the real score may be lower.
    pub partial: bool,
}

/// How much a check counts.
fn weight(severity: Severity) -> u32 {
    match severity {
        // Worth knowing, not worth points.
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 3,
        Severity::High => 6,
        Severity::Critical => 10,
    }
}

/// The best score of a machine where a check of this severity failed.
fn ceiling(severity: Severity) -> u32 {
    match severity {
        Severity::Critical => 30,
        Severity::High => 60,
        Severity::Medium => 90,
        Severity::Low => 99,
        Severity::Info => 100,
    }
}

impl Score {
    /// The score of `findings`; `None` if none of them counts.
    pub(crate) fn of(findings: &[Finding]) -> Option<Self> {
        let (mut passed, mut total, mut best) = (0_u32, 0_u32, 100_u32);
        let mut partial = false;
        for finding in findings {
            let weight = weight(finding.severity);
            match finding.outcome {
                Outcome::Passed => {
                    passed += weight;
                    total += weight;
                }
                Outcome::Failed { .. } => {
                    total += weight;
                    best = best.min(ceiling(finding.severity));
                }
                Outcome::Unknown { .. } => partial = true,
                Outcome::NotApplicable { .. } => {}
            }
        }
        // Rounded down: 100 means that everything passed.
        let share = (100 * passed).checked_div(total)?;
        Some(Self {
            value: u8::try_from(share.min(best)).unwrap_or(100),
            partial,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Severity::{Critical, High, Info, Low, Medium};

    fn finding(severity: Severity, outcome: Outcome) -> Finding {
        Finding {
            feature: "TW-AUD-001",
            check: "test",
            goal: "",
            severity,
            outcome,
            why: "",
            fix: String::new(),
        }
    }

    fn score(passed: &[Severity], failed: &[Severity]) -> Option<u8> {
        let ok = passed.iter().map(|s| finding(*s, Outcome::Passed));
        let bad = failed.iter().map(|s| {
            let found = String::new();
            finding(*s, Outcome::Failed { found })
        });
        Score::of(&ok.chain(bad).collect::<Vec<_>>()).map(|score| score.value)
    }

    #[test]
    fn it_is_the_share_of_what_passed_weighed_by_severity() {
        assert_eq!(score(&[Low, High, Critical], &[]), Some(100));
        assert_eq!(score(&[], &[Low, High]), Some(0));
        // 6 of 6 + 6: half.
        assert_eq!(score(&[High], &[High]), Some(50));
        // 3 of 4, then 1 of 4.
        assert_eq!(score(&[Medium], &[Low]), Some(75));
        assert_eq!(score(&[Low], &[Medium]), Some(25));
        // Two thirds.
        assert_eq!(score(&[Low, Low], &[Low]), Some(66));
        // 200 of 201 rounds down: 100 is for a machine with nothing to fix.
        assert_eq!(score(&[Critical; 20], &[Low]), Some(99));
    }

    #[test]
    fn something_serious_sets_a_ceiling_whatever_passed() {
        assert_eq!(score(&[Critical; 90], &[Critical]), Some(30));
        assert_eq!(score(&[Critical; 90], &[High]), Some(60));
        assert_eq!(score(&[Critical; 90], &[Medium]), Some(90));
        assert_eq!(score(&[Critical; 90], &[Low, High, Medium]), Some(60));
        assert_eq!(score(&[Low], &[Info]), Some(100), "only told");
    }

    #[test]
    fn what_is_unknown_does_not_count_but_is_said() {
        let unknown = finding(
            Critical,
            Outcome::Unknown {
                reason: String::new(),
            },
        );
        let not_here = finding(
            Critical,
            Outcome::NotApplicable {
                reason: String::new(),
            },
        );
        let passed = finding(Low, Outcome::Passed);
        let of = |findings: &[&Finding]| {
            Score::of(&findings.iter().map(|f| (*f).clone()).collect::<Vec<_>>())
        };
        let score = |value, partial| Some(Score { value, partial });
        assert_eq!(of(&[&passed, &unknown]), score(100, true));
        assert_eq!(of(&[&passed, &not_here]), score(100, false));
        assert_eq!(of(&[&unknown, &not_here]), None);
        assert_eq!(of(&[]), None);
    }
}

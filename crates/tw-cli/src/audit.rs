//! `tracewarden audit` (TW-AUD-001): makes every check of `tw-audit` and shows what to fix.
//!
//! What a check found can hold text of the machine's files, which others may have written: it is
//! escaped like everything the command line prints.

use std::fmt::{self, Write as _};

use tw_audit::{Finding, Outcome, Report};

use crate::status;

/// The report as indented JSON, ending with a newline.
#[must_use]
pub fn render_json(report: &Report) -> String {
    status::to_json(report)
}

/// The score, then what to fix, the most serious first, then what could not be checked. With
/// `all`, also what passed and what does not apply. Ends with a newline.
#[must_use]
pub fn render_text(report: &Report, all: bool) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, report, all);
    out
}

fn write_text(out: &mut String, report: &Report, all: bool) -> fmt::Result {
    let count = |is: fn(&Outcome) -> bool| {
        let findings = report.findings.iter();
        findings.filter(|finding| is(&finding.outcome)).count()
    };
    let passed = count(|o| matches!(o, Outcome::Passed));
    let failed = count(|o| matches!(o, Outcome::Failed { .. }));
    let unknown = count(|o| matches!(o, Outcome::Unknown { .. }));
    match report.score {
        Some(score) if score.partial => write!(out, "score {}/100 at most", score.value)?,
        Some(score) => write!(out, "score {}/100", score.value)?,
        None => write!(out, "no score")?,
    }
    writeln!(
        out,
        ": {passed} passed, {failed} to fix, {unknown} not checked"
    )?;
    // What passed is one line each, together; the others are set apart.
    let mut in_list = false;
    for finding in &report.findings {
        let shown = all
            || matches!(
                finding.outcome,
                Outcome::Failed { .. } | Outcome::Unknown { .. }
            );
        if !shown {
            continue;
        }
        let passed = finding.outcome == Outcome::Passed;
        if !(passed && in_list) {
            writeln!(out)?;
        }
        in_list = passed;
        match &finding.outcome {
            Outcome::Failed { found } => {
                write_line(out, finding.severity.as_str(), finding)?;
                writeln!(out, "          found  {}", status::escape(found))?;
                writeln!(out, "          why    {}", finding.why)?;
                writeln!(out, "          fix    {}", status::escape(&finding.fix))?;
            }
            Outcome::Unknown { reason } => {
                write_line(out, "?", finding)?;
                writeln!(out, "          {}", status::escape(reason))?;
            }
            Outcome::Passed => write_line(out, "ok", finding)?,
            Outcome::NotApplicable { reason } => {
                write_line(out, "-", finding)?;
                writeln!(out, "          {}", status::escape(reason))?;
            }
            // An outcome added later: named, if nothing else.
            _ => write_line(out, "!", finding)?,
        }
    }
    Ok(())
}

/// The first line of a finding: `medium    Users cannot … (TW-KRN-001)`.
fn write_line(out: &mut String, mark: &str, finding: &Finding) -> fmt::Result {
    writeln!(out, "{mark:<10}{} ({})", finding.goal, finding.feature)
}

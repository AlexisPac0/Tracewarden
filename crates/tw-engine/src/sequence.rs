//! The `[sequence]` table of a two-step rule: a run of events, then a final one, for one key
//! within a window (ADR 0012).

use std::time::Duration;

use serde::Deserialize;
use toml::Spanned;
use tw_schema::Category;

use crate::condition::{Condition, RawCondition, compile_list};
use crate::count::{Count, MAX_AT_LEAST, fields, parse_within};
use crate::error::{Refusal, quote};
use crate::field::Field;
use crate::meta::Severity;
use crate::rule::MAX_CONDITIONS;

/// Most `[[sequence.raise]]` blocks.
pub const MAX_RAISES: usize = 4;

/// `[sequence]` as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSequence {
    by: Spanned<Vec<Spanned<String>>>,
    within: Spanned<String>,
    collect: Option<Spanned<Vec<Spanned<String>>>>,
    step: Spanned<Vec<RawStep>>,
    raise: Option<Spanned<Vec<RawRaise>>>,
}

impl RawSequence {
    /// The conditions of all its steps.
    pub(crate) fn conditions(&self) -> impl Iterator<Item = &Spanned<RawCondition>> {
        let steps = self.step.get_ref().iter();
        steps.flat_map(|step| step.matches.get_ref())
    }
}

/// `[[sequence.step]]` as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStep {
    at_least: Option<Spanned<i64>>,
    #[serde(rename = "match")]
    matches: Spanned<Vec<Spanned<RawCondition>>>,
}

/// `[[sequence.raise]]` as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRaise {
    same: Spanned<Vec<Spanned<String>>>,
    severity: Spanned<Severity>,
}

/// A checked `[sequence]` table: a run of `at_least` events of one key, then a final event,
/// all within `within`.
#[derive(Debug, Clone)]
pub struct Sequence {
    /// The run's key, `at_least`, window and collected fields, kept as a count window is.
    pub(crate) run: Count,
    /// The conditions of the first step.
    pub(crate) first: Vec<Condition>,
    /// The conditions of the final step.
    pub(crate) last: Vec<Condition>,
    pub(crate) raises: Vec<Raise>,
}

/// A checked `[[sequence.raise]]` block.
#[derive(Debug, Clone)]
pub(crate) struct Raise {
    /// Each field of `same`, with its place in `collect`.
    pub(crate) same: Vec<(Field, usize)>,
    pub(crate) severity: Severity,
}

impl Sequence {
    /// Checks `raw` for a rule reading `category` events, of `severity`, whose `[[match]]` and
    /// `[[except]]` blocks hold `used` conditions.
    pub(crate) fn from_raw(
        category: Category,
        severity: Severity,
        used: usize,
        raw: &Spanned<RawSequence>,
    ) -> Result<Self, Refusal> {
        let sequence = raw.get_ref();
        let [first, last] = sequence.step.get_ref().as_slice() else {
            let message = format!(
                "`sequence` has exactly 2 steps in this build (a run, then a final event), \
                 found {}",
                sequence.step.get_ref().len()
            );
            return Err((Some(sequence.step.span().start), message));
        };
        let Some(at_least) = &first.at_least else {
            let message = "the first step needs `at_least`, 1 to 100".to_owned();
            return Err((Some(first.matches.span().start), message));
        };
        let at_least = u32::try_from(*at_least.get_ref())
            .ok()
            .filter(|n| (1..=MAX_AT_LEAST).contains(n))
            .ok_or_else(|| {
                let message = format!(
                    "`at_least` is 1 to {MAX_AT_LEAST}, found {}",
                    at_least.get_ref()
                );
                (Some(at_least.span().start), message)
            })?;
        if let Some(extra) = &last.at_least {
            let message =
                "the last step is one event: `at_least` is only for the first step".to_owned();
            return Err((Some(extra.span().start), message));
        }
        let total = used + first.matches.get_ref().len() + last.matches.get_ref().len();
        if total > MAX_CONDITIONS {
            let message = format!("{total} conditions, the maximum is {MAX_CONDITIONS}");
            return Err((None, message));
        }
        let step = |number: usize, step: &RawStep| {
            if step.matches.get_ref().is_empty() {
                let message = format!("step {number} needs at least one condition in `match`");
                return Err((Some(step.matches.span().start), message));
            }
            let label = format!("step {number} match");
            compile_list(category, &label, step.matches.get_ref())
        };
        let (first, last) = (step(1, first)?, step(2, last)?);
        let collect = match &sequence.collect {
            Some(list) => fields(category, "collect", list)?,
            None => Vec::new(),
        };
        let run = Count {
            by: fields(category, "by", &sequence.by)?,
            at_least,
            within: parse_within(sequence.within.get_ref())
                .map_err(|message| (Some(sequence.within.span().start), message))?,
            distinct: None,
            collect,
        };
        let raises = match &sequence.raise {
            Some(blocks) => raises(category, severity, &run.collect, blocks)?,
            None => Vec::new(),
        };
        Ok(Self {
            run,
            first,
            last,
            raises,
        })
    }

    /// The fields whose values make a key, as named in the rule.
    pub fn by(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.run.by()
    }

    /// How many first-step events of one key the final event needs.
    #[must_use]
    pub fn at_least(&self) -> u32 {
        self.run.at_least()
    }

    /// How close in time the run and the final event must be.
    #[must_use]
    pub fn within(&self) -> Duration {
        self.run.within()
    }

    /// The fields whose values from the run a firing lists, as named in the rule.
    pub fn collect(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.run.collect()
    }
}

/// The `raise` blocks: 1 to [`MAX_RAISES`], each naming collected fields in `same` and a
/// severity above the rule's.
fn raises(
    category: Category,
    severity: Severity,
    collect: &[Field],
    blocks: &Spanned<Vec<RawRaise>>,
) -> Result<Vec<Raise>, Refusal> {
    let count = blocks.get_ref().len();
    if count == 0 || count > MAX_RAISES {
        let message = format!("`raise` has 1 to {MAX_RAISES} blocks, found {count}");
        return Err((Some(blocks.span().start), message));
    }
    blocks
        .get_ref()
        .iter()
        .map(|block| {
            let same = fields(category, "same", &block.same)?
                .into_iter()
                .zip(block.same.get_ref())
                .map(
                    |(field, name)| match collect.iter().position(|c| *c == field) {
                        Some(at) => Ok((field, at)),
                        None => Err((
                            Some(name.span().start),
                            format!(
                                "`same`: {} must also be in `collect`, where the run's values are \
                             kept",
                                quote(name.get_ref())
                            ),
                        )),
                    },
                )
                .collect::<Result<Vec<_>, _>>()?;
            let raised = *block.severity.get_ref();
            if raised <= severity {
                let message = format!(
                    "a `raise` severity is higher than the rule's ({severity}), found {raised}"
                );
                return Err((Some(block.severity.span().start), message));
            }
            Ok(Raise {
                same,
                severity: raised,
            })
        })
        .collect()
}

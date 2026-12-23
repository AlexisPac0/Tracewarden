//! The `[count]` table of a windowed rule: fire when `at_least` events of one key fall within
//! `within` of each other (ADR 0012).

use std::time::Duration;

use serde::Deserialize;
use toml::Spanned;
use tw_schema::Category;

use crate::error::{Refusal, quote};
use crate::field::{Field, Kind};

/// Fewest events a count rule waits for: one would be a plain rule.
pub const MIN_AT_LEAST: u32 = 2;

/// Most events a count rule waits for; a key keeps this many event times.
pub const MAX_AT_LEAST: u32 = 100;

/// Longest window.
pub const MAX_WITHIN: Duration = Duration::from_secs(24 * 3600);

/// Most fields in `by` or `collect`.
pub const MAX_KEY_FIELDS: usize = 4;

/// `[count]` as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawCount {
    by: Spanned<Vec<Spanned<String>>>,
    at_least: Spanned<i64>,
    within: Spanned<String>,
    distinct: Option<Spanned<String>>,
    collect: Option<Spanned<Vec<Spanned<String>>>>,
}

/// A checked `[count]` table.
#[derive(Debug, Clone)]
pub struct Count {
    pub(crate) by: Vec<Field>,
    pub(crate) at_least: u32,
    pub(crate) within: Duration,
    /// Counts the values of this field rather than the events.
    pub(crate) distinct: Option<Field>,
    pub(crate) collect: Vec<Field>,
}

impl Count {
    /// Checks `raw` for a rule reading `category` events.
    pub(crate) fn from_raw(category: Category, raw: &RawCount) -> Result<Self, Refusal> {
        let by = fields(category, "by", &raw.by)?;
        let at_least = u32::try_from(*raw.at_least.get_ref())
            .ok()
            .filter(|n| (MIN_AT_LEAST..=MAX_AT_LEAST).contains(n))
            .ok_or_else(|| {
                let message = format!(
                    "`at_least` is {MIN_AT_LEAST} to {MAX_AT_LEAST}, found {}",
                    raw.at_least.get_ref()
                );
                (Some(raw.at_least.span().start), message)
            })?;
        let within = parse_within(raw.within.get_ref())
            .map_err(|message| (Some(raw.within.span().start), message))?;
        let collect = match &raw.collect {
            Some(list) => fields(category, "collect", list)?,
            None => Vec::new(),
        };
        let distinct = match &raw.distinct {
            Some(name) => {
                let field = checked(category, "distinct", name)?;
                if by.contains(&field) {
                    let message = format!(
                        "`distinct`: {} has one value for each key, as it is in `by`",
                        quote(name.get_ref())
                    );
                    return Err((Some(name.span().start), message));
                }
                Some(field)
            }
            None => None,
        };
        Ok(Self {
            by,
            at_least,
            within,
            distinct,
            collect,
        })
    }

    /// The fields whose values make a key, as named in the rule.
    pub fn by(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.by.iter().map(|field| field.name())
    }

    /// How many events of one key make the rule fire.
    #[must_use]
    pub fn at_least(&self) -> u32 {
        self.at_least
    }

    /// How close in time those events must be.
    #[must_use]
    pub fn within(&self) -> Duration {
        self.within
    }

    /// The field whose values are counted rather than the events, as named in the rule.
    #[must_use]
    pub fn distinct(&self) -> Option<&'static str> {
        self.distinct.map(|field| field.name())
    }

    /// The fields whose values a firing lists, as named in the rule.
    pub fn collect(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.collect.iter().map(|field| field.name())
    }
}

/// The fields of `by`, `collect` or `about`: 1 to [`MAX_KEY_FIELDS`], distinct, each existing in
/// `category` events.
pub(crate) fn fields(
    category: Category,
    key: &str,
    list: &Spanned<Vec<Spanned<String>>>,
) -> Result<Vec<Field>, Refusal> {
    let names = list.get_ref();
    if names.is_empty() || names.len() > MAX_KEY_FIELDS {
        let message = format!(
            "`{key}` lists 1 to {MAX_KEY_FIELDS} fields, found {}",
            names.len()
        );
        return Err((Some(list.span().start), message));
    }
    let mut fields = Vec::new();
    for name in names {
        let field = checked(category, key, name)?;
        if fields.contains(&field) {
            let message = format!("`{key}` names {} twice", quote(name.get_ref()));
            return Err((Some(name.span().start), message));
        }
        fields.push(field);
    }
    Ok(fields)
}

/// The field `name`, given for `key`: it exists in `category` events and has values.
fn checked(category: Category, key: &str, name: &Spanned<String>) -> Result<Field, Refusal> {
    let at = Some(name.span().start);
    let quoted = quote(name.get_ref());
    let known = Field::names_in(category);
    let field = Field::from_name(name.get_ref()).ok_or_else(|| {
        let message =
            format!("`{key}`: {quoted} does not exist; fields of {category} events: {known}");
        (at, message)
    })?;
    if !field.exists_in(category) {
        let message =
            format!("`{key}`: {category} events do not have {quoted}; their fields: {known}");
        return Err((at, message));
    }
    if let Kind::Flag = field.kind() {
        let message = format!("`{key}`: {quoted} is there or not, and says nothing by its value");
        return Err((at, message));
    }
    Ok(field)
}

/// A window such as `2m`: a whole number of seconds, minutes or hours, from 1s to
/// [`MAX_WITHIN`].
pub(crate) fn parse_within(text: &str) -> Result<Duration, String> {
    let shape = || {
        format!(
            "`within` is <n>s, <n>m or <n>h, such as \"2m\", found {}",
            quote(text)
        )
    };
    let (number, seconds_per_unit) = match text.chars().next_back() {
        Some('s') => (&text[..text.len() - 1], 1),
        Some('m') => (&text[..text.len() - 1], 60),
        Some('h') => (&text[..text.len() - 1], 3600),
        _ => return Err(shape()),
    };
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(shape());
    }
    let range = || format!("`within` is 1s to 24h, found {}", quote(text));
    let seconds = number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(seconds_per_unit))
        .ok_or_else(range)?;
    let within = Duration::from_secs(seconds);
    if within.is_zero() || within > MAX_WITHIN {
        return Err(range());
    }
    Ok(within)
}

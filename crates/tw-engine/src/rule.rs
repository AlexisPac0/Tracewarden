//! A rule file in format `tw.rule/1`, decoded strictly (ADR 0012).
//!
//! Decoding reads the file twice: first only its `format`, so a file written for another
//! version fails with an error naming that version, then the whole file, where any unknown key
//! is an error. The TOML parser itself refuses duplicate keys and nesting deeper than 80.

use std::ops::Range;
use std::path::Path;

use serde::Deserialize;
use serde::de::IgnoredAny;
use toml::Spanned;
use tw_schema::Category;

use crate::error::{RuleError, escape_message, quote};
use crate::meta::{LearnTopic, RuleId, Severity, Technique, check_description, check_title};

/// The rule format this build reads.
pub const RULE_FORMAT: &str = "tw.rule/1";

/// Largest rule file, in bytes, checked before parsing.
pub const MAX_RULE_FILE_BYTES: usize = 64 * 1024;

/// Most conditions in one rule, `match` and `except` together.
pub const MAX_CONDITIONS: usize = 32;

/// Most items in one `in` or `cidr` list.
pub const MAX_LIST_ITEMS: usize = 1024;

/// A detection rule, checked when it was decoded.
#[derive(Debug, Clone)]
pub struct Rule {
    id: RuleId,
    title: String,
    description: Option<String>,
    severity: Severity,
    attack: Vec<Technique>,
    learn: LearnTopic,
    category: Category,
}

/// Only the version, read before the rest of the file.
#[derive(Deserialize)]
struct Header {
    format: Option<Spanned<toml::Value>>,
}

/// The file as written, before its values are checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    #[serde(rename = "format")]
    _format: IgnoredAny,
    id: Spanned<String>,
    title: Spanned<String>,
    description: Option<Spanned<String>>,
    severity: Severity,
    attack: Spanned<Vec<Spanned<String>>>,
    learn: Spanned<String>,
    category: Spanned<String>,
    #[serde(rename = "match")]
    matches: Vec<Spanned<RawCondition>>,
    #[serde(default, rename = "except")]
    excepts: Vec<Spanned<RawCondition>>,
    // Reserved for windowed and sequence rules (TW-ENG-005), refused until then.
    count: Option<Spanned<IgnoredAny>>,
    sequence: Option<Spanned<IgnoredAny>>,
}

/// One `[[match]]` or `[[except]]` block: a field and exactly one operator.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCondition {
    field: Spanned<String>,
    equals: Option<IgnoredAny>,
    #[serde(rename = "in")]
    one_of: Option<Vec<IgnoredAny>>,
    prefix: Option<IgnoredAny>,
    cidr: Option<Vec<IgnoredAny>>,
    present: Option<IgnoredAny>,
}

/// Why a value was refused, and where it starts in the file.
type Refusal = (Option<usize>, String);

impl Rule {
    /// Decodes the rule file `file`, whose content is `bytes`. The file name must be the rule's
    /// ID followed by `.toml`.
    ///
    /// # Errors
    ///
    /// Fails if the file is larger than [`MAX_RULE_FILE_BYTES`], is not UTF-8 or not TOML,
    /// declares another format than [`RULE_FORMAT`], has an unknown or missing key, or holds a
    /// value the format refuses. The error names the file and, when it can, the line.
    pub fn from_toml(file: &Path, bytes: &[u8]) -> Result<Self, RuleError> {
        if bytes.len() > MAX_RULE_FILE_BYTES {
            let message = format!(
                "the file is {} bytes, the maximum is {MAX_RULE_FILE_BYTES}",
                bytes.len()
            );
            return Err(RuleError::new(file, "", None, message));
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            let message = "the file is not UTF-8".to_owned();
            return Err(RuleError::new(file, "", None, message));
        };
        let fail = |(offset, message): Refusal| RuleError::new(file, text, offset, message);
        check_format(text).map_err(fail)?;
        let raw: RawRule = toml::from_str(text).map_err(|error| fail(toml_refusal(&error)))?;
        let id =
            RuleId::new(raw.id.get_ref()).map_err(|message| fail((start(&raw.id), message)))?;
        let in_rule = |(offset, message): Refusal| fail((offset, format!("{id}: {message}")));
        let expected = format!("{id}.toml");
        if file.file_name().and_then(|name| name.to_str()) != Some(expected.as_str()) {
            let message = format!(
                "`id` {id} does not match the file name: a rule file is named after its ID \
                 ({expected})"
            );
            return Err(in_rule((start(&raw.id), message)));
        }
        Self::from_raw(id.clone(), raw).map_err(in_rule)
    }

    fn from_raw(id: RuleId, raw: RawRule) -> Result<Self, Refusal> {
        for (key, table) in [("count", &raw.count), ("sequence", &raw.sequence)] {
            if let Some(table) = table {
                let message = format!(
                    "`{key}` needs windowed and sequence rules (TW-ENG-005), which this build \
                     does not have yet"
                );
                return Err((start(table), message));
            }
        }
        check_title(raw.title.get_ref()).map_err(|message| (start(&raw.title), message))?;
        let description = match raw.description {
            Some(description) => {
                check_description(description.get_ref()).map_err(|m| (start(&description), m))?;
                Some(description.into_inner())
            }
            None => None,
        };
        let attack = techniques(&raw.attack)?;
        let learn =
            LearnTopic::new(raw.learn.get_ref()).map_err(|message| (start(&raw.learn), message))?;
        let category = category(&raw.category)?;
        check_conditions(&raw.matches, &raw.excepts)?;
        Ok(Self {
            id,
            title: raw.title.into_inner(),
            description,
            severity: raw.severity,
            attack,
            learn,
            category,
        })
    }

    /// The rule's catalogue ID.
    #[must_use]
    pub fn id(&self) -> &RuleId {
        &self.id
    }

    /// A one-line summary, shown in alerts.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// A longer explanation, if the rule has one.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// How serious a match is.
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// The ATT&CK techniques the rule detects; never empty.
    #[must_use]
    pub fn attack(&self) -> &[Technique] {
        &self.attack
    }

    /// The learning sheet that explains the attack.
    #[must_use]
    pub fn learn(&self) -> &LearnTopic {
        &self.learn
    }

    /// The category of the events the rule reads.
    #[must_use]
    pub fn category(&self) -> Category {
        self.category
    }
}

/// Checks the declared version before anything else is read.
fn check_format(text: &str) -> Result<(), Refusal> {
    let header: Header = toml::from_str(text).map_err(|error| toml_refusal(&error))?;
    let Some(format) = header.format else {
        let message =
            format!("missing `format`: a rule file starts with format = \"{RULE_FORMAT}\"");
        return Err((None, message));
    };
    match format.get_ref() {
        toml::Value::String(found) if found == RULE_FORMAT => Ok(()),
        toml::Value::String(found) => Err((
            start(&format),
            format!(
                "`format` is {}, this build reads only \"{RULE_FORMAT}\"",
                quote(found)
            ),
        )),
        _ => Err((
            start(&format),
            format!("`format` must be the string \"{RULE_FORMAT}\""),
        )),
    }
}

/// The techniques of `attack`: one to [`Technique::MAX_PER_RULE`].
fn techniques(attack: &Spanned<Vec<Spanned<String>>>) -> Result<Vec<Technique>, Refusal> {
    if attack.get_ref().is_empty() {
        return Err((
            start(attack),
            "`attack` needs at least one technique".to_owned(),
        ));
    }
    if attack.get_ref().len() > Technique::MAX_PER_RULE {
        let message = format!(
            "`attack` lists {} techniques, the maximum is {}",
            attack.get_ref().len(),
            Technique::MAX_PER_RULE
        );
        return Err((start(attack), message));
    }
    attack
        .get_ref()
        .iter()
        .map(|technique| {
            Technique::new(technique.get_ref()).map_err(|message| (start(technique), message))
        })
        .collect()
}

/// The category a rule reads. Never `log`: rules see the events parsed from log records, not
/// the records themselves (ADR 0011).
fn category(word: &Spanned<String>) -> Result<Category, Refusal> {
    match word.get_ref().as_str() {
        "process" => Ok(Category::Process),
        "file" => Ok(Category::File),
        "authentication" => Ok(Category::Authentication),
        "log" => Err((
            start(word),
            "category `log` is refused: rules never read log records, only the events parsed \
             from them (ADR 0011)"
                .to_owned(),
        )),
        other => Err((
            start(word),
            format!(
                "unknown `category` {}: one of process, file, authentication",
                quote(other)
            ),
        )),
    }
}

/// Checks the shape of the conditions: at least one `match`, at most [`MAX_CONDITIONS`], one
/// operator each, and lists that are neither empty nor longer than [`MAX_LIST_ITEMS`].
fn check_conditions(
    matches: &[Spanned<RawCondition>],
    excepts: &[Spanned<RawCondition>],
) -> Result<(), Refusal> {
    if matches.is_empty() {
        return Err((None, "a rule needs at least one [[match]]".to_owned()));
    }
    let total = matches.len() + excepts.len();
    if total > MAX_CONDITIONS {
        let message = format!("{total} conditions, the maximum is {MAX_CONDITIONS}");
        return Err((None, message));
    }
    let matches = matches
        .iter()
        .enumerate()
        .map(|(index, c)| ("match", index + 1, c));
    let excepts = excepts
        .iter()
        .enumerate()
        .map(|(index, c)| ("except", index + 1, c));
    for (block, number, condition) in matches.chain(excepts) {
        let at = |message: String| {
            let field = quote(condition.get_ref().field.get_ref());
            (
                start(condition),
                format!("{block} #{number} ({field}): {message}"),
            )
        };
        let raw = condition.get_ref();
        let operators = [
            raw.equals.is_some(),
            raw.one_of.is_some(),
            raw.prefix.is_some(),
            raw.cidr.is_some(),
            raw.present.is_some(),
        ];
        if operators.iter().filter(|&&set| set).count() != 1 {
            return Err(at(
                "give exactly one of equals, in, prefix, cidr or present".to_owned(),
            ));
        }
        for (operator, list) in [("in", &raw.one_of), ("cidr", &raw.cidr)] {
            match list {
                Some(list) if list.is_empty() => {
                    return Err(at(format!("`{operator}` is empty")));
                }
                Some(list) if list.len() > MAX_LIST_ITEMS => {
                    return Err(at(format!(
                        "`{operator}` has {} items, the maximum is {MAX_LIST_ITEMS}",
                        list.len()
                    )));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// A refusal from the TOML parser, at the place it points to.
fn toml_refusal(error: &toml::de::Error) -> Refusal {
    (
        error.span().map(|span| span.start),
        escape_message(error.message()),
    )
}

/// Where a decoded value starts in the file.
fn start<T>(value: &Spanned<T>) -> Option<usize> {
    let Range { start, .. } = value.span();
    Some(start)
}

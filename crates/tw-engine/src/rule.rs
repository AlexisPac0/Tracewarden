//! A rule file in format `tw.rule/1`, decoded strictly (ADR 0012), in `tw.rule/2`, which adds `[after]` to it (ADR 0047), in `tw.rule/3`, which adds `folder` and
//! `extension` (ADR 0057), or in `tw.rule/4`, which adds `instead_of` (ADR 0069).
//!
//! Decoding reads the file twice: first only its `format`, so a file written for another
//! version fails with an error naming that version, then the whole file, where any unknown key
//! is an error. The TOML parser itself refuses duplicate keys and nesting deeper than 80.

use std::ops::Range;
use std::path::Path;

use serde::Deserialize;
use serde::de::IgnoredAny;
use toml::Spanned;
use tw_schema::{Category, Event};

use crate::after::{After, RawAfter, others};
use crate::condition::{Condition, RawCondition, compile_all};
use crate::count::{Count, RawCount, fields};
use crate::error::{Refusal, RuleError, escape_message, quote};
use crate::field::Field;
use crate::field::SENSOR_SOURCE_PREFIX;
use crate::meta::{LearnTopic, RuleId, Severity, Technique, check_description, check_title};
use crate::sequence::{RawSequence, Sequence};

/// The rule formats this build reads. Each has everything of the one before: the second adds `[after]`, the third the operators `folder` and `extension`, the
/// fourth `instead_of`. The first is frozen since 0.1.0, the second since 0.2.1, the third since 0.3.0.
pub const RULE_FORMATS: [&str; 4] = ["tw.rule/1", "tw.rule/2", "tw.rule/3", "tw.rule/4"];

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
    /// The one of the file: a profile or the owner can choose another.
    written: Severity,
    attack: Vec<Technique>,
    learn: LearnTopic,
    category: Category,
    matches: Vec<Condition>,
    excepts: Vec<Condition>,
    /// Without `count` or `sequence`: the fields that say what an alert is about.
    about: Vec<Field>,
    count: Option<Count>,
    sequence: Option<Sequence>,
    after: Option<After>,
    /// The rules in whose place it is told.
    instead_of: Vec<RuleId>,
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
    about: Option<Spanned<Vec<Spanned<String>>>>,
    count: Option<RawCount>,
    sequence: Option<Spanned<RawSequence>>,
    after: Option<Spanned<RawAfter>>,
    instead_of: Option<Spanned<Vec<Spanned<String>>>>,
}

impl Rule {
    /// Decodes the rule file `file`, whose content is `bytes`. The file name must be the rule's
    /// ID followed by `.toml`.
    ///
    /// # Errors
    ///
    /// Fails if the file is larger than [`MAX_RULE_FILE_BYTES`], is not UTF-8 or not TOML,
    /// declares another format than [`RULE_FORMATS`], has an unknown or missing key, or holds a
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
        let format = check_format(text).map_err(fail)?;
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
        if let (Some(table), true) = (&raw.after, format == RULE_FORMATS[0]) {
            let message = format!("`after` takes format = \"{}\"", RULE_FORMATS[1]);
            return Err(in_rule((start(table), message)));
        }
        if let (Some(list), true) = (&raw.instead_of, format != RULE_FORMATS[3]) {
            let message = format!("`instead_of` takes format = \"{}\"", RULE_FORMATS[3]);
            return Err(in_rule((start(list), message)));
        }
        if RULE_FORMATS[..2].contains(&format) {
            let steps = raw
                .sequence
                .iter()
                .flat_map(|table| table.get_ref().conditions());
            let mut all = raw.matches.iter().chain(&raw.excepts).chain(steps);
            let new = all.find_map(|one| Some((start(one), one.get_ref().of_the_third()?)));
            if let Some((offset, operator)) = new {
                let message = format!("`{operator}` takes format = \"{}\"", RULE_FORMATS[2]);
                return Err(in_rule((offset, message)));
            }
        }
        Self::from_raw(id.clone(), raw).map_err(in_rule)
    }

    fn from_raw(id: RuleId, raw: RawRule) -> Result<Self, Refusal> {
        if let (Some(_), Some(table)) = (&raw.count, &raw.sequence) {
            let message = "a rule has `count` or `sequence`, not both".to_owned();
            return Err((start(table), message));
        }
        if let (Some(table), true) = (&raw.after, raw.count.is_some() || raw.sequence.is_some()) {
            let message = "`after` is for a rule without `count` or `sequence`".to_owned();
            return Err((start(table), message));
        }
        let is_alone = raw.count.is_none() && raw.sequence.is_none() && raw.after.is_none();
        if let (Some(list), false) = (&raw.instead_of, is_alone) {
            let message =
                "`instead_of` is for a rule without `count`, `sequence` or `after`".to_owned();
            return Err((start(list), message));
        }
        if let (Some(about), true) = (&raw.about, raw.count.is_some() || raw.sequence.is_some()) {
            let message = "`about` is for a rule on single events: with `count` or `sequence`, \
                           `by` says what an alert is about"
                .to_owned();
            return Err((start(about), message));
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
        let (matches, excepts) = compile_all(category, &raw.matches, &raw.excepts)?;
        let about = match &raw.about {
            Some(list) => fields(category, "about", list)?,
            None => Vec::new(),
        };
        let count = match &raw.count {
            Some(count) => Some(Count::from_raw(category, count)?),
            None => None,
        };
        let used = raw.matches.len() + raw.excepts.len();
        let sequence = match &raw.sequence {
            Some(table) => Some(Sequence::from_raw(category, raw.severity, used, table)?),
            None => None,
        };
        let after = match &raw.after {
            Some(table) => Some(After::from_raw(&id, category, table)?),
            None => None,
        };
        let instead_of = match &raw.instead_of {
            Some(list) => others(&id, "instead_of", list)?,
            None => Vec::new(),
        };
        Ok(Self {
            id,
            title: raw.title.into_inner(),
            description,
            severity: raw.severity,
            written: raw.severity,
            attack,
            learn,
            category,
            matches,
            excepts,
            about,
            count,
            sequence,
            after,
            instead_of,
        })
    }

    /// The fields whose values an alert on a single event names.
    pub(crate) fn about(&self) -> &[Field] {
        &self.about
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

    /// How serious its file says that a match is: a profile or the owner may have chosen another (ADR 0043).
    #[must_use]
    pub fn written_severity(&self) -> Severity {
        self.written
    }

    /// Chooses how serious a match is, here.
    pub(crate) fn set_severity(&mut self, severity: Severity) {
        self.severity = severity;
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

    /// The window of a count rule: it fires on several events of one key, not on each match.
    /// `None` for a rule that fires on every event it matches.
    #[must_use]
    pub fn count(&self) -> Option<&Count> {
        self.count.as_ref()
    }

    /// The two steps of a sequence rule: it fires on a final event after a run of others from
    /// the same key. `None` for a rule that is not a sequence.
    #[must_use]
    pub fn sequence(&self) -> Option<&Sequence> {
        self.sequence.as_ref()
    }

    /// The rules that this one follows: it fires when a program on which one of them fired does what it looks for. `None` for a rule that stands alone.
    #[must_use]
    pub fn after(&self) -> Option<&After> {
        self.after.as_ref()
    }

    /// The rules in whose place this one is told: it reads the events on which one of them fires, and no other. Empty for a rule that stands alone.
    #[must_use]
    pub fn instead_of(&self) -> &[RuleId] {
        &self.instead_of
    }

    /// Whether `event` matches: it has the rule's category, every `[[match]]` condition holds
    /// and no `[[except]]` condition excludes it. Events the sensor sends about itself (a `source`
    /// starting with `tw-sensor.`, such as the heartbeat) never match. A count or sequence rule
    /// takes a matching event into account; whether it fires depends on the others.
    #[must_use]
    pub fn matches(&self, event: &Event) -> bool {
        event.category() == self.category
            && !event.source.as_ref().starts_with(SENSOR_SOURCE_PREFIX)
            && self.matches.iter().all(|condition| condition.holds(event))
            && !self
                .excepts
                .iter()
                .any(|condition| condition.excludes(event))
    }
}

/// The declared version, checked before anything else is read.
fn check_format(text: &str) -> Result<&'static str, Refusal> {
    let [first, .., latest] = RULE_FORMATS;
    let header: Header = toml::from_str(text).map_err(|error| toml_refusal(&error))?;
    let Some(format) = header.format else {
        let message = format!("missing `format`: a rule file starts with format = \"{first}\"");
        return Err((None, message));
    };
    let toml::Value::String(found) = format.get_ref() else {
        let message = format!("`format` must be one of the strings \"{first}\" to \"{latest}\"");
        return Err((start(&format), message));
    };
    let known = RULE_FORMATS.into_iter().find(|known| known == found);
    known.ok_or_else(|| {
        let message = format!(
            "`format` is {}, this build reads only \"{first}\" to \"{latest}\"",
            quote(found)
        );
        (start(&format), message)
    })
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
        "file_change" => Ok(Category::FileChange),
        "web_request" => Ok(Category::WebRequest),
        "device" => Ok(Category::Device),
        "port" => Ok(Category::Port),
        "connection" => Ok(Category::Connection),
        "control" => Ok(Category::Control),
        "skill" => Ok(Category::Skill),
        "package" => Ok(Category::Package),
        "extension" => Ok(Category::Extension),
        "system" => Ok(Category::System),
        "log" => Err((
            start(word),
            "category `log` is refused: rules never read log records, only the events parsed \
             from them (ADR 0011)"
                .to_owned(),
        )),
        other => Err((
            start(word),
            format!(
                "unknown `category` {}: one of process, file, authentication, \
                 file_change, web_request, device, port, connection, control, skill, package, extension, system",
                quote(other)
            ),
        )),
    }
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

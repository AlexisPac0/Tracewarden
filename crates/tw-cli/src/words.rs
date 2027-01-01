//! What is said of an alert to someone who does not read logs (ADR 0044).
//!
//! `words/` has it in each language, for the application too. A notification has three parts: a title, what happened, and what to do.
//!
//! An alert holds text that an attacker chose, such as the name of a program. None of it goes in the title. Below it, it has no character that
//! cannot be seen, and it is between quotes as soon as it could pass for a sentence. What is replaced or cut here is whole in the application.

mod place;

use std::collections::BTreeMap;

use serde::Deserialize;
use tw_api::{AlertStatus, AskedStatus, ShownValue};
use tw_schema::ToolName;
use tw_schema::alert::Value;
use tw_schema::escape::is_printable;
use tw_schema::stopping::Threat;

use crate::capture::Spotted;
use crate::language::Language;
use crate::packages::Bad;
use crate::status;

/// Most characters of a value, and most values of one field.
const MAX_CHARS: usize = 80;
const MAX_VALUES: usize = 3;
const MAX_PACKAGES: usize = 3;

/// What `tw-sensor` writes for a program that ended before it could be looked at.
const UNKNOWN_PROGRAM: &str = "unknown";

/// The words, in one language.
#[derive(Debug, Deserialize)]
pub struct Words {
    alerts: BTreeMap<String, Said>,
    /// The titles in this language, by the one in English: for a feature that has several.
    #[serde(default)]
    others: BTreeMap<String, String>,
    pub(crate) approve: Approve,
    network: Network,
    pub(crate) notice: Notice,
    pub(crate) story: Tale,
    clean: Clean,
    stopping: Choosing,
    /// The home of whoever reads, in which a file is theirs.
    #[serde(skip)]
    home: String,
}

/// What is said of the alerts of a feature. The application reads more of it.
#[derive(Debug, Deserialize)]
struct Said {
    /// In another language than English, in which the rule has it.
    title: Option<String>,
    /// More precise ones, by what the alert is about.
    #[serde(default)]
    titles: BTreeMap<String, String>,
    /// What happened. A part that names a value that the alert does not have is left out.
    facts: Vec<String>,
    /// What to say when nothing is left of it.
    otherwise: Option<String>,
    /// What to do.
    tip: String,
}

/// What is said of what is about to be approved (ADR 0049).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approve {
    pub(crate) question: String,
    /// What each right gives, after "may".
    pub(crate) rights: BTreeMap<String, String>,
    pub(crate) run_by: String,
    pub(crate) then: String,
    pub(crate) until: String,
    pub(crate) updates: String,
    /// The whole question about a tool that lets someone elsewhere control this machine (ADR 0052).
    pub(crate) control: String,
}

/// What is asked in a window about the network (ADR 0051).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    /// Before it is given back.
    give_back: String,
    /// Before a program that was shut out goes there again: one that read passwords, and one that its owner had stopped (ADR 0061).
    let_in: String,
    let_in_named: String,
}

/// What is asked in a window about what is stopped for real (ADR 0066).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Choosing {
    on: String,
    simulate: String,
    /// The programs that each threat is about.
    who: BTreeMap<String, String>,
}

/// The rest.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Notice {
    actions: BTreeMap<String, String>,
    unknown_program: String,
    again: String,
    and_more: String,
    others: String,
    quotes: [String; 2],
    by_its_word: String,
    held_back: String,
    more: String,
    more_one: String,
    package: String,
    packages: String,
    pub(crate) more_body: String,
    pub(crate) silent: String,
    pub(crate) silent_body: String,
    pub(crate) refused: String,
    pub(crate) refused_body: String,
    pub(crate) back: String,
    pub(crate) open: String,
}

/// What is said of what happened around an alert (ADR 0062).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tale {
    /// What people open programs from.
    pub(crate) openers: BTreeMap<String, String>,
    /// What a program does, by its kind, then by what it is about; `_` for any other.
    steps: BTreeMap<String, BTreeMap<String, String>>,
}

impl Tale {
    /// What is said of `what`, about `which`.
    pub(crate) fn step(&self, what: &str, which: &str) -> String {
        let words = self
            .steps
            .get(what)
            .and_then(|kinds| kinds.get(which).or_else(|| kinds.get("_")));
        match words {
            Some(words) => words.replace("{which}", which),
            // From a tw-core newer than this.
            None => format!("{what} {which}").trim().to_owned(),
        }
    }
}

/// What is asked in a window about what starts a program again (ADR 0063). The places are already escaped.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Clean {
    /// Before it is set aside.
    aside: String,
    /// Before it is put back.
    back: String,
}

/// The two parts of a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// Its first line.
    pub title: String,
    /// The rest.
    pub body: String,
}

impl Words {
    /// The words in `language`, for the one whose home is `home`; empty if it is not known.
    ///
    /// # Errors
    ///
    /// If the file of this language is not valid. The tests check that it is.
    pub fn new(language: Language, home: &str) -> Result<Self, serde_json::Error> {
        let text = match language {
            Language::English => include_str!("../../../words/en.json"),
            Language::French => include_str!("../../../words/fr.json"),
        };
        let words: Self = serde_json::from_str(text)?;
        Ok(Self {
            home: home.trim_end_matches(['/', '\\']).to_owned(),
            ..words
        })
    }

    /// Asks whether to give the network back.
    #[must_use]
    pub fn give_back(&self) -> String {
        self.network.give_back.clone()
    }

    /// Asks whether to let `program` go to the network again, that its owner had stopped if it was `named`.
    #[must_use]
    pub fn let_in(&self, program: &str, named: bool) -> String {
        let words = if named {
            &self.network.let_in_named
        } else {
            &self.network.let_in
        };
        words.replace("{program}", &status::escape(program))
    }

    /// Asks whether to set `places` aside.
    #[must_use]
    pub fn set_aside(&self, places: &[&str]) -> String {
        self.clean.aside.replace("{places}", &places.join("\n"))
    }

    /// Asks whether to put back what was at `place`.
    #[must_use]
    pub fn put_back(&self, place: &str) -> String {
        self.clean.back.replace("{place}", place)
    }

    /// Asks whether to stop `threats` for real from now on, or only to say it.
    #[must_use]
    pub fn stopping(&self, threats: &[Threat], is_real: bool) -> String {
        let said = &self.stopping;
        let who = threats.iter().map(|threat| {
            let name = threat.as_str();
            said.who.get(name).map_or(name, String::as_str)
        });
        let who = who.collect::<Vec<_>>().join("\n");
        let question = if is_real { &said.on } else { &said.simulate };
        question.replace("{who}", &who)
    }

    /// The words for this session.
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn of_this_session() -> Result<Self, serde_json::Error> {
        let home = std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
        Self::new(
            Language::of_this_session(),
            home.as_deref().unwrap_or_default(),
        )
    }

    /// What to say of `alert`.
    #[must_use]
    pub fn alert(&self, alert: &AlertStatus) -> Told {
        self.alerts(alert, 0)
    }

    /// What to say of `alert`, and of `others` of the same kind that came with it.
    #[must_use]
    pub fn alerts(&self, alert: &AlertStatus, others: u64) -> Told {
        let and_more = (others > 0).then(|| with_count(&self.notice.and_more, others));
        let Some(said) = self.alerts.get(&alert.feature) else {
            // From a newer `tw-core`: better in its own words than not at all.
            let mut facts = vec![status::alert_detail(alert)];
            facts.extend(and_more);
            return Told {
                title: self.other_title(&alert.title),
                body: facts.join(", "),
            };
        };
        let title = self
            .precise_title(said, |field| text_of(alert, field))
            .or_else(|| said.title.clone())
            .unwrap_or_else(|| self.other_title(&alert.title));
        let body = match alert.count {
            // It stands for others that were not shown.
            Some(count) if !alert.note.is_empty() => with_count(&self.notice.held_back, count),
            _ => {
                let fill = |fact: &String| self.fill(fact, alert);
                let mut facts: Vec<String> = said.facts.iter().filter_map(fill).collect();
                if facts.is_empty() {
                    facts.extend(said.otherwise.as_ref().and_then(fill));
                }
                facts.extend(alert.repeat.then(|| self.notice.again.clone()));
                facts.extend(and_more);
                lines(&facts, &said.tip)
            }
        };
        Told { title, body }
    }

    /// What to say of a program that this session saw filming or listening.
    #[must_use]
    pub fn spotted(&self, spotted: &Spotted) -> Told {
        let user = &spotted.user;
        let mut facts = vec![match &user.script {
            Some(script) => format!("{} ({})", self.path(script), self.program(&user.program)),
            None => self.path(&user.program),
        }];
        if user.by_its_word {
            facts.push(self.notice.by_its_word.clone());
        }
        let said = self.alerts.get(&spotted.feature);
        let device = |field: &str| (field == "target.secret").then_some(user.device);
        Told {
            title: said
                .and_then(|said| self.precise_title(said, |field| device(field).map(str::to_owned)))
                .unwrap_or_else(|| self.other_title(&spotted.title)),
            body: lines(&facts, said.map_or("", |said| &said.tip)),
        }
    }

    /// What to say of packages that are now known as malicious.
    #[must_use]
    pub fn packages(&self, bad: &[Bad]) -> Told {
        let shown = bad.iter().take(MAX_PACKAGES).map(|bad| {
            let package = &bad.package;
            let name = self.safe(&format!("{} {}", package.name, package.version));
            format!("{name} ({})", self.path(&package.folder))
        });
        let mut facts: Vec<String> = shown.collect();
        let more = bad.len().saturating_sub(MAX_PACKAGES);
        if more > 0 {
            facts.push(with_count(&self.notice.and_more, more as u64));
        }
        let count = bad.len() as u64;
        Told {
            title: if count == 1 {
                self.notice.package.clone()
            } else {
                with_count(&self.notice.packages, count)
            },
            body: lines(
                &facts,
                self.alerts.get("TW-SUP-001").map_or("", |said| &said.tip),
            ),
        }
    }

    /// The title that says that `count` alerts were not shown one by one.
    #[must_use]
    pub fn more(&self, count: u64) -> String {
        match count {
            1 => self.notice.more_one.clone(),
            _ => with_count(&self.notice.more, count),
        }
    }

    fn other_title(&self, english: &str) -> String {
        let known = self.others.get(english).cloned();
        known.unwrap_or_else(|| status::escape(english))
    }

    /// A title that says more than the one of the rule. Only words of ours go in it.
    fn precise_title(&self, said: &Said, text: impl Fn(&str) -> Option<String>) -> Option<String> {
        let of_value = ["target.what", "target.secret", "target.trap"]
            .into_iter()
            .find_map(|field| said.titles.get(&text(field)?));
        if let Some(title) = of_value {
            return Some(title.clone());
        }
        // Its name is one of our list.
        let tool = text("target.tool").and_then(|tool| ToolName::new(tool).ok());
        if let Some((tool, title)) = tool.zip(said.titles.get("tool")) {
            let is_ours = tw_os::control::names().any(|name| tw_os::control::is_a(&tool, name));
            return is_ours.then(|| title.replace("{name}", tool.as_str()));
        }
        let place = place::of(&text("target.path")?, &self.home)?;
        let title = said.titles.get(place.kind)?;
        Some(title.replace("{name}", place.name))
    }

    /// `fact` with the values of `alert` in it; `None` if one is not there.
    fn fill(&self, fact: &str, alert: &AlertStatus) -> Option<String> {
        let mut out = String::new();
        let mut rest = fact;
        while let Some((before, after)) = rest.split_once('{') {
            let (what, after) = after.split_once('}')?;
            out.push_str(before);
            out.push_str(&self.value(what, alert)?);
            rest = after;
        }
        out.push_str(rest);
        Some(out)
    }

    /// What `{what}` stands for: `count`, `action`, or a field and how to show it, such as `path:target.path`.
    fn value(&self, what: &str, alert: &AlertStatus) -> Option<String> {
        match what.split_once(':') {
            None if what == "count" => alert.count.map(|count| count.to_string()),
            None if what == "action" => {
                let action = text_of(alert, "action")?;
                self.notice.actions.get(&action).cloned()
            }
            None => None,
            Some((form, field)) => {
                let mut shown: Vec<String> = Vec::new();
                for part in values(alert, field) {
                    let one = match alert
                        .asked
                        .as_ref()
                        .and_then(|asked| script_of(asked, part))
                    {
                        // Python says nothing of what is done.
                        Some((script, program)) if form == "path" => {
                            format!("{} ({})", self.path(script), self.program(program))
                        }
                        Some((script, program)) => {
                            format!("{} ({})", self.program(script), self.program(program))
                        }
                        None => self.one(form, part)?,
                    };
                    if !shown.contains(&one) {
                        shown.push(one);
                    }
                }
                let more = shown.len() > MAX_VALUES;
                shown.truncate(MAX_VALUES);
                let mut text = shown.join(", ");
                if more {
                    text = format!("{text} {}", self.notice.others);
                }
                (!text.is_empty()).then_some(text)
            }
        }
    }

    /// One value, shown as `form` asks.
    fn one(&self, form: &str, part: &ShownValue) -> Option<String> {
        let text = match &part.value {
            Value::Absent => return None,
            Value::Integer(number) => return Some(number.to_string()),
            Value::Ip(ip) => return Some(ip.to_string()),
            Value::Ipv6Network(network) => return Some(format!("{network}/64")),
            Value::Text(text) => String::from_utf8_lossy(text.as_bytes()).into_owned(),
        };
        // Its end is missing, and an ellipsis says it.
        let text = if part.cut { text + "…" } else { text };
        Some(match form {
            "program" => self.program(&text),
            "path" => self.path(&text),
            "site" => self.safe(&start_of(site_of(&text)?)),
            _ => self.safe(&start_of(&text)),
        })
    }

    /// The name of a program, without its folder.
    fn program(&self, path: &str) -> String {
        if path == UNKNOWN_PROGRAM {
            return self.notice.unknown_program.clone();
        }
        let name = path.rsplit(['/', '\\']).next();
        self.safe(&start_of(name.unwrap_or(path)))
    }

    /// A path, with `~` for the home of whoever reads.
    fn path(&self, path: &str) -> String {
        if path == UNKNOWN_PROGRAM {
            return self.notice.unknown_program.clone();
        }
        let short = match place::inside(path, &self.home) {
            Some(inside) => format!("~{inside}"),
            None => path.to_owned(),
        };
        self.safe(&end_of(&short))
    }

    /// `text` where nothing is invisible, and between quotes unless it is one word.
    fn safe(&self, text: &str) -> String {
        let is_quote = |c: char| matches!(c, '"' | '“' | '”' | '«' | '»');
        let plain = |c: char| c.is_alphanumeric() || "._-/\\:~+@%#=&?*…".contains(c);
        let seen: String = text
            .chars()
            .map(|c| match c {
                c if !is_printable(c) => '\u{fffd}',
                c if is_quote(c) => '\'',
                c => c,
            })
            .collect();
        if !seen.is_empty() && seen.chars().all(plain) {
            seen
        } else {
            let [open, close] = &self.notice.quotes;
            format!("{open}{seen}{close}")
        }
    }
}

/// The name of the site in an address; `None` if nobody wrote the address.
fn site_of(address: &str) -> Option<&str> {
    let (_, rest) = address.split_once("://")?;
    rest.split('/').next()
}

/// The values of `field` in `alert`: of its key, or of what it collected.
fn values<'a>(alert: &'a AlertStatus, field: &'a str) -> impl Iterator<Item = &'a ShownValue> {
    let all = alert.key.iter().chain(&alert.values);
    all.filter(move |part| part.field == field)
}

/// The script that the program in `part` runs, and this program, if the alert says so.
fn script_of<'a>(asked: &'a AskedStatus, part: &ShownValue) -> Option<(&'a str, &'a str)> {
    let program = asked.program.as_str();
    let is_it = matches!(&part.value, Value::Text(text) if text.as_bytes() == program.as_bytes());
    let is_a_program = matches!(&*part.field, "actor.exe" | "target.exe");
    let script = asked.script.as_ref()?.as_str();
    (is_it && is_a_program).then_some((script, program))
}

/// The text of `field`, whole.
fn text_of(alert: &AlertStatus, field: &str) -> Option<String> {
    values(alert, field).find_map(|part| match &part.value {
        Value::Text(text) if !part.cut => String::from_utf8(text.as_bytes().to_vec()).ok(),
        _ => None,
    })
}

fn with_count(text: &str, count: u64) -> String {
    text.replace("{count}", &count.to_string())
}

/// What happened on one line, and what to do on the next. GNOME puts them on the same one: each ends with a full stop.
fn lines(facts: &[String], tip: &str) -> String {
    let facts = facts.join(", ");
    match (facts.is_empty(), tip.is_empty()) {
        (true, _) => tip.to_owned(),
        (_, true) => facts,
        _ => format!("{facts}.\n{tip}"),
    }
}

/// The first characters of `text`.
fn start_of(text: &str) -> String {
    match text.char_indices().nth(MAX_CHARS) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// The last characters of `text`: the name of a file comes last.
fn end_of(text: &str) -> String {
    let from = text.chars().count().saturating_sub(MAX_CHARS);
    match text.char_indices().nth(from) {
        Some((start, _)) if from > 0 => format!("…{}", &text[start..]),
        _ => text.to_owned(),
    }
}

#[cfg(test)]
mod tests;

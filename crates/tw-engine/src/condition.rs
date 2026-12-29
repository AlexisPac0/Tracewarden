//! Conditions: one field and one operator, checked against the event schema when the rule is
//! loaded, then tested on events.
//!
//! A condition on a field the event does not have is false, whatever the operator (except
//! `present = false`). In `[[match]]` the rule then does not fire; in `[[except]]` the event is
//! not excluded: an absent value never silences a detection. For the same reason, an
//! `[[except]]` on a field the attacker chooses must name exact values, never a `prefix`, and no
//! `[[except]]` takes a `suffix`, a `folder` or an `extension`.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use toml::Spanned;
use tw_schema::{Category, Event};

use crate::cidr::Cidr;
use crate::error::{Refusal, quote};
use crate::field::{Field, Kind, PrefixUse, Value};
use crate::rule::{MAX_CONDITIONS, MAX_LIST_ITEMS};

/// One `[[match]]` or `[[except]]` block as written: a field and exactly one operator.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawCondition {
    field: Spanned<String>,
    equals: Option<Scalar>,
    #[serde(rename = "in")]
    one_of: Option<Vec<Scalar>>,
    prefix: Option<Texts>,
    suffix: Option<Texts>,
    under: Option<Texts>,
    folder: Option<Texts>,
    extension: Option<Texts>,
    cidr: Option<Vec<String>>,
    present: Option<bool>,
}

impl RawCondition {
    /// The operator of `tw.rule/3` that it uses, if it does.
    pub(crate) fn of_the_third(&self) -> Option<&'static str> {
        let folder = self.folder.as_ref().map(|_| "folder");
        folder.or(self.extension.as_ref().map(|_| "extension"))
    }
}

/// A value to compare with: text or a whole number.
pub(crate) enum Scalar {
    Integer(i64),
    Text(String),
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ScalarVisitor;
        impl Visitor<'_> for ScalarVisitor {
            type Value = Scalar;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or an integer")
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Scalar, E> {
                Ok(Scalar::Integer(value))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Scalar, E> {
                Ok(Scalar::Text(value.to_owned()))
            }
        }
        deserializer.deserialize_any(ScalarVisitor)
    }
}

/// One text, or a list where any of them will do.
pub(crate) struct Texts(Vec<String>);

impl<'de> Deserialize<'de> for Texts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextsVisitor;
        impl<'de> Visitor<'de> for TextsVisitor {
            type Value = Texts;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or a list of strings")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Texts, E> {
                Ok(Texts(vec![value.to_owned()]))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Texts, A::Error> {
                let mut texts = Vec::new();
                while let Some(text) = list.next_element()? {
                    texts.push(text);
                }
                Ok(Texts(texts))
            }
        }
        deserializer.deserialize_any(TextsVisitor)
    }
}

/// A condition checked against the schema: what to read, and how to test it.
#[derive(Debug, Clone)]
pub(crate) struct Condition {
    field: Field,
    test: Test,
}

#[derive(Debug, Clone)]
enum Test {
    /// `equals` or `in` on text: the bytes are one of these.
    Bytes(HashSet<Vec<u8>>),
    /// `equals` or `in` on a number.
    Integers(HashSet<u64>),
    /// `equals` or `in` on an address.
    Ips(HashSet<IpAddr>),
    /// The bytes start with one of these.
    Prefix(Vec<Vec<u8>>),
    /// The path ends with one of these.
    Suffix(Vec<Vec<u8>>),
    /// The path is one of these, or in it.
    Under(Vec<Vec<u8>>),
    /// The file is right in a folder that has one of these names, wherever it is.
    Folder(Vec<Vec<u8>>),
    /// The name of the file ends with a dot, then one of these.
    Extension(Vec<Vec<u8>>),
    /// The address is in one of these blocks.
    Cidr(Vec<Cidr>),
    /// The field is there (`true`) or not (`false`).
    Present(bool),
}

impl Condition {
    /// Whether the condition holds for `event`; false when the field is absent, unless the
    /// condition is `present = false`.
    pub(crate) fn holds(&self, event: &Event) -> bool {
        match (&self.test, self.field.value(event)) {
            (Test::Present(wanted), value) => value.is_some() == *wanted,
            (Test::Bytes(set), Some(Value::Bytes(bytes))) => {
                self.is_so(bytes, |bytes| set.contains(bytes))
            }
            (Test::Bytes(set), Some(Value::Id(id))) => set.contains(id.to_string().as_bytes()),
            (Test::Integers(set), Some(Value::Integer(number))) => set.contains(&number),
            (Test::Ips(set), Some(Value::Ip(ip))) => set.contains(&ip),
            (Test::Prefix(starts), Some(Value::Bytes(bytes))) => self.is_so(bytes, |bytes| {
                starts.iter().any(|start| bytes.starts_with(start))
            }),
            (Test::Suffix(ends), Some(Value::Bytes(bytes))) => {
                self.is_so(bytes, |bytes| ends.iter().any(|end| bytes.ends_with(end)))
            }
            (Test::Under(places), Some(Value::Bytes(path))) => self.is_so(path, |path| {
                places.iter().any(|place| is_under(path, place))
            }),
            (Test::Folder(names), Some(Value::Bytes(path))) => folder_of(path)
                .is_some_and(|folder| names.iter().any(|name| is_name(path, folder, name))),
            (Test::Extension(names), Some(Value::Bytes(path))) => {
                let end = file_of(path).rsplitn(2, |byte| *byte == b'.');
                let end = end.collect::<Vec<_>>();
                matches!(&end[..], [end, name] if !name.is_empty() && names.iter().any(|one| end.eq_ignore_ascii_case(one)))
            }
            (Test::Cidr(blocks), Some(Value::Ip(ip))) => blocks.iter().any(|b| b.contains(ip)),
            _ => false,
        }
    }

    /// Whether `test` holds for the value as it is compared: Windows does not tell `C:\Windows` from `c:\windows`, so neither does a rule, and
    /// a rule can name what is in the home of anyone.
    fn is_so(&self, value: &[u8], test: impl Fn(&[u8]) -> bool) -> bool {
        if self.field.prefix_use() != PrefixUse::Path {
            return test(value);
        }
        let folded = fold(value);
        test(&folded) || of_anyone(&folded).is_some_and(|path| test(&path))
    }

    /// Whether the condition, as an `[[except]]` block, excludes `event`: it holds, and it does
    /// not rest on the start of a path that is not canonical. `/usr/bin/../../tmp/x` starts
    /// with `/usr/bin/` but is not in it, so an exception never trusts such a path (ADR 0012).
    pub(crate) fn excludes(&self, event: &Event) -> bool {
        if let (Test::Prefix(_) | Test::Under(_), PrefixUse::Path, Some(Value::Bytes(path))) =
            (&self.test, self.field.prefix_use(), self.field.value(event))
        {
            if !is_canonical_path(path) {
                return false;
            }
        }
        self.holds(event)
    }
}

/// Whether `path` is one of Windows: a letter, then `:\`.
fn is_of_windows(path: &[u8]) -> bool {
    matches!(path, [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
}

/// A path in lower case if it is one of Windows, and as it is otherwise. Only ASCII letters change: a rule names folders of the system.
fn fold(path: &[u8]) -> Cow<'_, [u8]> {
    if is_of_windows(path) {
        Cow::Owned(path.to_ascii_lowercase())
    } else {
        Cow::Borrowed(path)
    }
}

/// Where Windows keeps the homes, whatever the disk, in lower case.
const HOMES: &[u8] = b":\\users\\";

/// Where Linux keeps them. Fedora Silverblue and its family have the second, that the first leads to.
const HOMES_OF_LINUX: [&[u8]; 2] = [b"/home/", b"/var/home/"];

/// What stands for any user in a path of a rule: `/home/*/.config`, `C:\Users\*\AppData`.
const ANYONE: &[u8] = b"*";

/// `path`, in lower case on Windows, with `*` for the name of the user; `None` if it is not in a home. The folder that all share on Windows is not
/// one.
fn of_anyone(path: &[u8]) -> Option<Vec<u8>> {
    if let Some(rest) = HOMES_OF_LINUX
        .iter()
        .find_map(|homes| path.strip_prefix(*homes))
    {
        let end = rest.iter().position(|byte| *byte == b'/')?;
        return Some([HOMES_OF_LINUX[0], ANYONE, &rest[end..]].concat());
    }
    let (disk, rest) = path.split_first()?;
    let rest = rest.strip_prefix(HOMES)?;
    let end = rest.iter().position(|byte| *byte == b'\\')?;
    let (name, rest) = rest.split_at(end);
    (name != b"public").then(|| [&[*disk], HOMES, ANYONE, rest].concat())
}

/// Refuses a `*` anywhere else in a path: it would match nothing, or only a file with this odd name.
fn check_anyone(path: &str) -> Result<(), String> {
    let folded = fold(path.as_bytes());
    if !folded.contains(&b'*') {
        return Ok(());
    }
    let is_user = of_anyone(&folded).is_some_and(|same| same == folded.as_ref());
    if is_user && folded.iter().filter(|byte| **byte == b'*').count() == 1 {
        return Ok(());
    }
    Err(never(
        path,
        "`*` only stands for a user, as in \"/home/*/.config\" or 'C:\\Users\\*\\AppData'",
    ))
}

/// What separates the folders of `path`.
fn separator(path: &[u8]) -> u8 {
    if is_of_windows(path) { b'\\' } else { b'/' }
}

/// Whether `path` is `place` or in it: `/etc/cron.d` holds `/etc/cron.d/x`, not `/etc/cron.daily`.
fn is_under(path: &[u8], place: &[u8]) -> bool {
    let rest = path.strip_prefix(place);
    rest.is_some_and(|rest| rest.first().is_none_or(|first| *first == separator(place)))
}

/// The parts of `path`, from the last. One that is not whole may be of Windows, where nothing says from which folder it was typed: both separators count.
fn parts(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let is_of_unix = path.starts_with(b"/");
    path.rsplit(move |byte| *byte == b'/' || (*byte == b'\\' && !is_of_unix))
}

/// The name of the file at `path`.
fn file_of(path: &[u8]) -> &[u8] {
    parts(path).next().unwrap_or(path)
}

/// The name of the folder that the file at `path` is right in: `.vscode` for `/home/al/game/.vscode/setup.mjs`.
fn folder_of(path: &[u8]) -> Option<&[u8]> {
    parts(path).nth(1).filter(|name| !name.is_empty())
}

/// Whether the folder called `found` in `path` is `name`. Windows does not tell `.GitHub` from `.github`.
fn is_name(path: &[u8], found: &[u8], name: &[u8]) -> bool {
    if path.starts_with(b"/") {
        found == name
    } else {
        found.eq_ignore_ascii_case(name)
    }
}

/// Whether `path` is `place` or in it, as `under` says it.
pub(crate) fn holds(place: &str, path: &str) -> bool {
    let place = fold(place.as_bytes());
    let end = separator(&place);
    let place = place.strip_suffix(&[end]).unwrap_or(&place);
    let path = fold(path.as_bytes());
    is_canonical_path(&path)
        && (is_under(&path, place) || of_anyone(&path).is_some_and(|path| is_under(&path, place)))
}

/// Whether `path` is absolute with no empty, `.` or `..` component, so its text says where it
/// is. Symlinks cannot be seen here: sensors must resolve them.
///
/// On Windows it starts with a letter, and holds no `/`, which Windows takes for a `\` too, nor a `~`, which shortens a name:
/// `C:\PROGRA~1`.
fn is_canonical_path(path: &[u8]) -> bool {
    let rest = if is_of_windows(path) {
        let rest = &path[3..];
        (!rest.iter().any(|byte| matches!(byte, b'/' | b'~'))).then_some(rest)
    } else {
        path.strip_prefix(b"/")
    };
    rest.is_some_and(|rest| {
        rest.split(|&byte| byte == separator(path))
            .all(|component| !matches!(component, b"" | b"." | b".."))
    })
}

/// Checks the `[[match]]` and `[[except]]` blocks of a rule reading `category` events: at least
/// one `match`, at most [`MAX_CONDITIONS`] in all, one operator each, lists neither empty nor
/// longer than [`MAX_LIST_ITEMS`], and every field, operator and value valid for the schema.
pub(crate) fn compile_all(
    category: Category,
    matches: &[Spanned<RawCondition>],
    excepts: &[Spanned<RawCondition>],
) -> Result<(Vec<Condition>, Vec<Condition>), Refusal> {
    if matches.is_empty() {
        return Err((None, "a rule needs at least one [[match]]".to_owned()));
    }
    let total = matches.len() + excepts.len();
    if total > MAX_CONDITIONS {
        let message = format!("{total} conditions, the maximum is {MAX_CONDITIONS}");
        return Err((None, message));
    }
    Ok((
        compile_block(category, Block::Match, "match", matches)?,
        compile_block(category, Block::Except, "except", excepts)?,
    ))
}

/// Compiles the conditions of a sequence step, which hold as `[[match]]` blocks do; errors
/// name them `label` and their number.
pub(crate) fn compile_list(
    category: Category,
    label: &str,
    list: &[Spanned<RawCondition>],
) -> Result<Vec<Condition>, Refusal> {
    compile_block(category, Block::Match, label, list)
}

/// Compiles the conditions of one kind of block; errors name them `label` and their number.
fn compile_block(
    category: Category,
    block: Block,
    label: &str,
    list: &[Spanned<RawCondition>],
) -> Result<Vec<Condition>, Refusal> {
    list.iter()
        .enumerate()
        .map(|(index, condition)| {
            compile(category, block, condition.get_ref()).map_err(|message| {
                let field = quote(condition.get_ref().field.get_ref());
                let number = index + 1;
                let span = condition.span();
                (
                    Some(span.start),
                    format!("{label} #{number} ({field}): {message}"),
                )
            })
        })
        .collect()
}

/// Which kind of block a condition is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    /// `[[match]]`: must hold for the rule to fire.
    Match,
    /// `[[except]]`: excludes the event when it holds.
    Except,
}

impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Match => "match",
            Self::Except => "except",
        })
    }
}

/// What is wrong with a block that has no operator, or several.
const ONE_OPERATOR: &str = "give exactly one of equals, in, prefix, suffix, under, folder, \
                            extension, cidr or present";

fn compile(category: Category, block: Block, raw: &RawCondition) -> Result<Condition, String> {
    let operators = [
        raw.equals.is_some(),
        raw.one_of.is_some(),
        raw.prefix.is_some(),
        raw.suffix.is_some(),
        raw.under.is_some(),
        raw.folder.is_some(),
        raw.extension.is_some(),
        raw.cidr.is_some(),
        raw.present.is_some(),
    ];
    if operators.iter().filter(|&&set| set).count() != 1 {
        return Err(ONE_OPERATOR.to_owned());
    }
    for (operator, length) in [
        ("in", raw.one_of.as_ref().map(Vec::len)),
        ("prefix", raw.prefix.as_ref().map(|texts| texts.0.len())),
        ("suffix", raw.suffix.as_ref().map(|texts| texts.0.len())),
        ("under", raw.under.as_ref().map(|texts| texts.0.len())),
        ("folder", raw.folder.as_ref().map(|texts| texts.0.len())),
        (
            "extension",
            raw.extension.as_ref().map(|texts| texts.0.len()),
        ),
        ("cidr", raw.cidr.as_ref().map(Vec::len)),
    ] {
        match length {
            Some(0) => return Err(format!("`{operator}` is empty")),
            Some(n) if n > MAX_LIST_ITEMS => {
                return Err(format!(
                    "`{operator}` has {n} items, the maximum is {MAX_LIST_ITEMS}"
                ));
            }
            _ => {}
        }
    }
    let name = raw.field.get_ref();
    let fields = Field::names_in(category);
    let Some(field) = Field::from_name(name) else {
        return Err(format!(
            "this field does not exist; fields of {category} events: {fields}"
        ));
    };
    if !field.exists_in(category) {
        return Err(format!(
            "{category} events do not have this field; their fields: {fields}"
        ));
    }
    let test = if let Some(value) = &raw.equals {
        one_of(field, std::slice::from_ref(value))?
    } else if let Some(values) = &raw.one_of {
        one_of(field, values)?
    } else if let Some(Texts(prefixes)) = &raw.prefix {
        let starts = prefixes.iter().map(|prefix| prefix_of(field, prefix));
        let starts = starts.collect::<Result<_, _>>()?;
        if let Some(prefix) = prefixes
            .first()
            .filter(|_| block == Block::Except && field.is_attacker_chosen())
        {
            return Err(format!(
                "`prefix` is refused in [[except]] on {field}: the attacker chooses its value, so \
                 excepting names that start with {} would let them avoid detection by trying \
                 {}; list exact values with equals or in",
                quote(prefix),
                quote(&format!("{prefix}root"))
            ));
        }
        Test::Prefix(starts)
    } else if let Some(Texts(suffixes)) = &raw.suffix {
        let ends = suffixes.iter().map(|suffix| suffix_of(field, suffix));
        let ends = ends.collect::<Result<_, _>>()?;
        if let Some(suffix) = suffixes.first().filter(|_| block == Block::Except) {
            return Err(format!(
                "`suffix` is refused in [[except]]: anyone can make {}; list exact values with \
                 equals or in, or a folder with prefix",
                quote(&format!("/tmp{suffix}"))
            ));
        }
        Test::Suffix(ends)
    } else if let Some(Texts(places)) = &raw.under {
        let places = places.iter().map(|place| place_of(field, place));
        Test::Under(places.collect::<Result<_, _>>()?)
    } else if let Some(Texts(names)) = &raw.folder {
        Test::Folder(names_of(field, block, "folder", names)?)
    } else if let Some(Texts(names)) = &raw.extension {
        Test::Extension(names_of(field, block, "extension", names)?)
    } else if let Some(blocks) = &raw.cidr {
        let Kind::Ip = field.kind() else {
            return Err("`cidr` applies only to IP address fields".to_owned());
        };
        Test::Cidr(
            blocks
                .iter()
                .map(|b| Cidr::parse(b))
                .collect::<Result<_, _>>()?,
        )
    } else if let Some(wanted) = raw.present {
        if !field.is_optional() {
            return Err(format!(
                "`present` applies only to optional fields: every {category} event has {field}"
            ));
        }
        Test::Present(wanted)
    } else {
        return Err(ONE_OPERATOR.to_owned());
    };
    Ok(Condition { field, test })
}

/// The set for `equals` or `in`: every value checked as the schema would check it.
fn one_of(field: Field, values: &[Scalar]) -> Result<Test, String> {
    match field.kind() {
        Kind::Text(check) => {
            let mut set = HashSet::new();
            for value in values {
                let Scalar::Text(text) = value else {
                    return Err(format!("{field} takes strings, found an integer"));
                };
                check(text).map_err(|reason| never(text, &reason))?;
                let bytes = if field.prefix_use() == PrefixUse::Path {
                    check_anyone(text)?;
                    fold(text.as_bytes())
                } else {
                    Cow::Borrowed(text.as_bytes())
                };
                set.insert(bytes.into_owned());
            }
            Ok(Test::Bytes(set))
        }
        Kind::Integer(max) => {
            let mut set = HashSet::new();
            for value in values {
                let Scalar::Integer(number) = value else {
                    return Err(format!("{field} takes integers, found a string"));
                };
                let number = u64::try_from(*number)
                    .ok()
                    .filter(|n| *n <= max)
                    .ok_or_else(|| never(&number.to_string(), &format!("{field} is 0 to {max}")))?;
                set.insert(number);
            }
            Ok(Test::Integers(set))
        }
        Kind::Ip => {
            let mut set = HashSet::new();
            for value in values {
                let Scalar::Text(text) = value else {
                    return Err(format!(
                        "{field} takes addresses as strings, found an integer"
                    ));
                };
                set.insert(parse_ip(text)?);
            }
            Ok(Test::Ips(set))
        }
        Kind::Flag => Err(format!(
            "{field} is there or not: ask for it with `present`"
        )),
    }
}

/// The bytes of a `prefix`, checked as the schema checks the field.
fn prefix_of(field: Field, prefix: &str) -> Result<Vec<u8>, String> {
    let (use_, check) = match (field.prefix_use(), field.kind()) {
        (PrefixUse::Never, Kind::Ip) => {
            return Err(format!(
                "`prefix` does not apply to {field}; for addresses use cidr"
            ));
        }
        (use_, Kind::Text(check)) if use_ != PrefixUse::Never => (use_, check),
        _ => return Err(format!("`prefix` does not apply to {field}")),
    };
    check(prefix).map_err(|reason| never(prefix, &reason))?;
    if use_ == PrefixUse::Path {
        check_anyone(prefix)?;
        let end = separator(prefix.as_bytes());
        if prefix.as_bytes().last() == Some(&end) {
            return Ok(fold(prefix.as_bytes()).into_owned());
        }
        return Err(format!(
            "a path prefix must end with '/': {} would also match {}, so write {}",
            quote(prefix),
            quote(&format!("{prefix}-evil/payload")),
            quote(&format!("{prefix}/"))
        ));
    }
    Ok(prefix.as_bytes().to_vec())
}

/// The bytes of a `suffix`, checked as the schema checks the field.
fn suffix_of(field: Field, suffix: &str) -> Result<Vec<u8>, String> {
    let (PrefixUse::Path, Kind::Text(check)) = (field.prefix_use(), field.kind()) else {
        return Err(format!("`suffix` applies only to paths, not to {field}"));
    };
    check(suffix).map_err(|reason| never(suffix, &reason))?;
    if !suffix.starts_with(['/', '\\']) {
        return Err(format!(
            "a path suffix must start with '/': {} would also match {}, so write {}",
            quote(suffix),
            quote(&format!("/tmp/not-{suffix}")),
            quote(&format!("/{suffix}"))
        ));
    }
    if suffix.ends_with(['/', '\\']) {
        return Err(never(suffix, "a path never ends with '/'"));
    }
    // Only paths of Windows hold a `\` there, and they are compared in lower case.
    Ok(if suffix.starts_with('\\') {
        suffix.as_bytes().to_ascii_lowercase()
    } else {
        suffix.as_bytes().to_vec()
    })
}

/// The names for `folder` or `extension`, each one a name alone.
fn names_of(
    field: Field,
    block: Block,
    operator: &str,
    names: &[String],
) -> Result<Vec<Vec<u8>>, String> {
    if field.prefix_use() != PrefixUse::Path {
        return Err(format!(
            "`{operator}` applies only to paths, not to {field}"
        ));
    }
    if block == Block::Except {
        return Err(format!(
            "`{operator}` is refused in [[except]]: anyone can make a file with such a path; list \
             exact values with equals or in, or a folder with under"
        ));
    }
    let is_one = |name: &String| {
        let is_alone = !name.contains(['/', '\\', '\0']) && !matches!(&**name, "" | "." | "..");
        is_alone && (operator == "folder" || !name.contains('.'))
    };
    match names.iter().find(|name| !is_one(name)) {
        Some(name) => Err(format!(
            "`{operator}` takes a name alone, such as {}, and not {}",
            quote(if operator == "folder" {
                ".vscode"
            } else {
                "png"
            }),
            quote(name)
        )),
        None => Ok(names.iter().map(|name| name.clone().into_bytes()).collect()),
    }
}

/// The bytes of a path for `under`, checked as the schema checks the field.
fn place_of(field: Field, place: &str) -> Result<Vec<u8>, String> {
    let (PrefixUse::Path, Kind::Text(check)) = (field.prefix_use(), field.kind()) else {
        return Err(format!("`under` applies only to paths, not to {field}"));
    };
    check(place).map_err(|reason| never(place, &reason))?;
    check_anyone(place)?;
    if !is_canonical_path(place.as_bytes()) {
        return Err(format!(
            "`under` takes a full path such as \"/etc/cron.d\", with no '/' at its end and no \
             '..', or 'C:\\Windows': {}",
            quote(place)
        ));
    }
    Ok(fold(place.as_bytes()).into_owned())
}

/// An address as events hold it: never IPv4-mapped IPv6.
fn parse_ip(text: &str) -> Result<IpAddr, String> {
    let ip: IpAddr = text
        .parse()
        .map_err(|_| format!("{} is not an IP address", quote(text)))?;
    if ip.to_canonical() != ip {
        return Err(format!(
            "{} is IPv4-mapped: events hold the IPv4 address {} instead (ADR 0011)",
            quote(text),
            ip.to_canonical()
        ));
    }
    Ok(ip)
}

fn never(value: &str, reason: &str) -> String {
    format!("{} can never match: {reason}", quote(value))
}

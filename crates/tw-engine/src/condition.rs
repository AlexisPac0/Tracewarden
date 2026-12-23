//! Conditions: one field and one operator, checked against the event schema when the rule is
//! loaded, then tested on events.
//!
//! A condition on a field the event does not have is false, whatever the operator (except
//! `present = false`). In `[[match]]` the rule then does not fire; in `[[except]]` the event is
//! not excluded: an absent value never silences a detection. For the same reason, an
//! `[[except]]` on a field the attacker chooses must name exact values, never a `prefix`, and no
//! `[[except]]` takes a `suffix`.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use toml::Spanned;
use tw_schema::{Category, Event};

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
    cidr: Option<Vec<String>>,
    present: Option<bool>,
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
            (Test::Bytes(set), Some(Value::Bytes(bytes))) => set.contains(bytes),
            (Test::Integers(set), Some(Value::Integer(number))) => set.contains(&number),
            (Test::Ips(set), Some(Value::Ip(ip))) => set.contains(&ip),
            (Test::Prefix(starts), Some(Value::Bytes(bytes))) => {
                starts.iter().any(|start| bytes.starts_with(start))
            }
            (Test::Suffix(ends), Some(Value::Bytes(bytes))) => {
                ends.iter().any(|end| bytes.ends_with(end))
            }
            (Test::Under(places), Some(Value::Bytes(path))) => {
                places.iter().any(|place| is_under(path, place))
            }
            (Test::Cidr(blocks), Some(Value::Ip(ip))) => blocks.iter().any(|b| b.contains(ip)),
            _ => false,
        }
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

/// Whether `path` is `place` or in it: `/etc/cron.d` holds `/etc/cron.d/x`, not `/etc/cron.daily`.
fn is_under(path: &[u8], place: &[u8]) -> bool {
    let rest = path.strip_prefix(place);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

/// Whether `path` is absolute with no empty, `.` or `..` component, so its text says where it
/// is. Symlinks cannot be seen here: sensors must resolve them.
fn is_canonical_path(path: &[u8]) -> bool {
    path.strip_prefix(b"/").is_some_and(|rest| {
        rest.split(|&b| b == b'/')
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
const ONE_OPERATOR: &str = "give exactly one of equals, in, prefix, suffix, under, cidr or \
                            present";

fn compile(category: Category, block: Block, raw: &RawCondition) -> Result<Condition, String> {
    let operators = [
        raw.equals.is_some(),
        raw.one_of.is_some(),
        raw.prefix.is_some(),
        raw.suffix.is_some(),
        raw.under.is_some(),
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
                set.insert(text.as_bytes().to_vec());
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
    if use_ == PrefixUse::Path && !prefix.ends_with('/') {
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
    if !suffix.starts_with('/') {
        return Err(format!(
            "a path suffix must start with '/': {} would also match {}, so write {}",
            quote(suffix),
            quote(&format!("/tmp/not-{suffix}")),
            quote(&format!("/{suffix}"))
        ));
    }
    if suffix.ends_with('/') {
        return Err(never(suffix, "a path never ends with '/'"));
    }
    Ok(suffix.as_bytes().to_vec())
}

/// The bytes of a path for `under`, checked as the schema checks the field.
fn place_of(field: Field, place: &str) -> Result<Vec<u8>, String> {
    let (PrefixUse::Path, Kind::Text(check)) = (field.prefix_use(), field.kind()) else {
        return Err(format!("`under` applies only to paths, not to {field}"));
    };
    check(place).map_err(|reason| never(place, &reason))?;
    if !is_canonical_path(place.as_bytes()) {
        return Err(format!(
            "`under` takes a full path such as \"/etc/cron.d\", with no '/' at its end and no \
             '..': {}",
            quote(place)
        ));
    }
    Ok(place.as_bytes().to_vec())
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

/// A block of addresses, such as `10.0.0.0/8`, written canonically (no host bits set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    network: IpAddr,
    len: u32,
}

impl Cidr {
    fn parse(text: &str) -> Result<Self, String> {
        let not_cidr = || format!("{} is not a CIDR block such as 10.0.0.0/8", quote(text));
        let Some((address, len)) = text.split_once('/') else {
            return Err(format!(
                "{} has no prefix length: write a block such as 10.0.0.0/8, or use equals for \
                 one address",
                quote(text)
            ));
        };
        if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(not_cidr());
        }
        let network = address.parse::<IpAddr>().map_err(|_| not_cidr())?;
        let bits = if network.is_ipv4() { 32 } else { 128 };
        let len = len
            .parse::<u32>()
            .ok()
            .filter(|len| *len <= bits)
            .ok_or_else(|| format!("{}: the prefix length is 0 to {bits}", quote(text)))?;
        let block = Self { network, len };
        let canonical = Self {
            network: block.first(),
            len,
        };
        if canonical != block {
            return Err(format!(
                "{} has host bits set: write {}",
                quote(text),
                quote(&canonical.to_string())
            ));
        }
        if let IpAddr::V6(v6) = network {
            if len >= 96 && v6.to_ipv4_mapped().is_some() {
                return Err(format!(
                    "{} is IPv4-mapped: events hold IPv4 addresses instead, write an IPv4 block \
                     (ADR 0011)",
                    quote(text)
                ));
            }
        }
        Ok(block)
    }

    /// The block's first address: the network with every host bit cleared.
    fn first(self) -> IpAddr {
        match self.network {
            IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) & mask32(self.len)).into()),
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & mask128(self.len)).into()),
        }
    }

    /// Whether `ip` is in the block. An IPv4 block never holds an IPv6 address, and the reverse.
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                (u32::from(network) ^ u32::from(ip)) & mask32(self.len) == 0
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                (u128::from(network) ^ u128::from(ip)) & mask128(self.len) == 0
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.len)
    }
}

/// The first `len` bits set, of 32.
fn mask32(len: u32) -> u32 {
    u32::MAX.checked_shl(32 - len).unwrap_or(0)
}

/// The first `len` bits set, of 128.
fn mask128(len: u32) -> u128 {
    u128::MAX.checked_shl(128 - len).unwrap_or(0)
}

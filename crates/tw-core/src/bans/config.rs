//! `[bans]` in the configuration of `tw-core`.

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use serde::de::Error as _;
use tw_engine::Cidr;

/// Longest ban accepted.
const MAX_BAN: Duration = Duration::from_secs(365 * 24 * 3600);

/// Most addresses and blocks in `allow`.
const MAX_ALLOWED: usize = 1024;

/// What `tw-core` does with an address that a rule fires for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mode {
    /// Nothing.
    Off,
    /// Says whom it would have banned, and blocks nobody.
    #[default]
    Simulate,
}

impl Mode {
    /// Its name, as in the configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Simulate => "simulate",
        }
    }
}

impl<'de> Deserialize<'de> for Mode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "off" => Ok(Self::Off),
            "simulate" => Ok(Self::Simulate),
            "enforce" => Err(D::Error::custom(
                "this version blocks nobody yet: write \"simulate\", or \"off\"",
            )),
            _ => Err(D::Error::custom("`mode` is \"simulate\" or \"off\"")),
        }
    }
}

/// `[bans]`: whom to ban, and for how long (ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, try_from = "Raw")]
#[non_exhaustive]
pub struct BansConfig {
    /// What to do (default: simulate).
    pub mode: Mode,
    /// Addresses and blocks never banned, besides those that never are.
    pub allow: Vec<Cidr>,
    /// Whether private addresses may be banned (default: no).
    pub ban_private: bool,
    /// How long the first ban of an address lasts (default 10 minutes). Each next one is six times longer.
    pub first: Duration,
    /// How long the longest lasts (default 7 days).
    pub longest: Duration,
    /// Where the bans are remembered (default `/var/lib/tracewarden/bans.json`).
    pub file: PathBuf,
}

impl Default for BansConfig {
    fn default() -> Self {
        Self {
            mode: Mode::default(),
            allow: Vec::new(),
            ban_private: false,
            first: Duration::from_secs(10 * 60),
            longest: Duration::from_secs(7 * 24 * 3600),
            file: PathBuf::from("/var/lib/tracewarden/bans.json"),
        }
    }
}

/// The section as written.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Raw {
    mode: Mode,
    allow: Vec<String>,
    ban_private: bool,
    first: String,
    longest: String,
    file: PathBuf,
}

impl Default for Raw {
    fn default() -> Self {
        let BansConfig { file, .. } = BansConfig::default();
        Self {
            mode: Mode::default(),
            allow: Vec::new(),
            ban_private: false,
            first: "10m".to_owned(),
            longest: "7d".to_owned(),
            file,
        }
    }
}

/// A setting of `[bans]` that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct BansConfigError(String);

impl TryFrom<Raw> for BansConfig {
    type Error = BansConfigError;

    fn try_from(raw: Raw) -> Result<Self, BansConfigError> {
        let refused = |message: String| BansConfigError(message);
        if raw.allow.len() > MAX_ALLOWED {
            return Err(refused(format!(
                "`allow` has more than {MAX_ALLOWED} addresses: use blocks such as 198.51.100.0/24"
            )));
        }
        let allow = raw.allow.iter().map(|text| {
            // One address is a block of one.
            let block = match text.parse::<std::net::IpAddr>() {
                Ok(ip) => format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }),
                Err(_) => text.clone(),
            };
            Cidr::parse(&block).map_err(|reason| refused(format!("`allow`: {reason}")))
        });
        let allow = allow.collect::<Result<_, _>>()?;
        let first = duration("first", &raw.first)?;
        let longest = duration("longest", &raw.longest)?;
        if longest < first {
            return Err(refused("`longest` is shorter than `first`".to_owned()));
        }
        if !raw.file.is_absolute() || raw.file.file_name().is_none() {
            return Err(refused(
                "`file` must be an absolute path to a file".to_owned(),
            ));
        }
        Ok(Self {
            mode: raw.mode,
            allow,
            ban_private: raw.ban_private,
            first,
            longest,
            file: raw.file,
        })
    }
}

/// A duration such as `10m`: a whole number of seconds, minutes, hours or days.
fn duration(key: &str, text: &str) -> Result<Duration, BansConfigError> {
    let read = || {
        let unit = match text.chars().next_back()? {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 24 * 3600,
            _ => return None,
        };
        let number = &text[..text.len() - 1];
        // `parse` would take a sign.
        let is_number = number.bytes().all(|byte| byte.is_ascii_digit());
        let seconds = is_number.then(|| number.parse::<u64>().ok()?.checked_mul(unit))??;
        let duration = Duration::from_secs(seconds);
        (!duration.is_zero() && duration <= MAX_BAN).then_some(duration)
    };
    read().ok_or_else(|| {
        BansConfigError(format!(
            "`{key}` is a time from 1s to 365d, such as \"10m\", \"6h\" or \"7d\", not {text:?}"
        ))
    })
}

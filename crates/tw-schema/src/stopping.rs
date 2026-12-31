//! What the owner chose to have stopped for real (ADR 0066): a file that only an administrator writes, and that `tw-core` reads.

use serde::{Deserialize, Serialize};

use crate::Timestamp;

/// The format of the file.
const FORMAT: &str = "tw.stopping/1";

/// What is stopped by itself once its owner says so. Until then, it is only said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Threat {
    /// A program that encrypts files (TW-RSP-005).
    Ransomware,
    /// A program that takes passwords away (TW-RSP-007).
    Theft,
}

impl Threat {
    /// All of them.
    pub const ALL: [Self; 2] = [Self::Ransomware, Self::Theft];

    /// Its name, as in the configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ransomware => "ransomware",
            Self::Theft => "theft",
        }
    }
}

/// Since when each threat is stopped for real; `None` for those that are only said.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Stopping {
    /// Programs that encrypt files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ransomware: Option<Timestamp>,
    /// Programs that take passwords away.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub theft: Option<Timestamp>,
}

#[derive(Serialize, Deserialize)]
struct File {
    format: String,
    real: Stopping,
}

impl Stopping {
    /// Largest file.
    pub const MAX_BYTES: usize = 4096;

    /// Since when `threat` is stopped for real.
    #[must_use]
    pub fn since(&self, threat: Threat) -> Option<Timestamp> {
        match threat {
            Threat::Ransomware => self.ransomware,
            Threat::Theft => self.theft,
        }
    }

    /// Says since when `threat` is stopped for real, or that it is not any more.
    pub fn set(&mut self, threat: Threat, since: Option<Timestamp>) {
        match threat {
            Threat::Ransomware => self.ransomware = since,
            Threat::Theft => self.theft = since,
        }
    }

    /// Reads a file.
    ///
    /// # Errors
    ///
    /// Says why it is not one.
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let file: File = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        if file.format != FORMAT {
            return Err(format!("it is not in the format {FORMAT}"));
        }
        Ok(file.real)
    }

    /// The file, ending with a newline.
    #[must_use]
    pub fn to_json(&self) -> String {
        let file = File {
            format: FORMAT.to_owned(),
            real: *self,
        };
        // Two dates cannot fail to be written.
        let mut json = serde_json::to_string_pretty(&file).unwrap_or_default();
        json.push('\n');
        json
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_read_as_it_was_written() {
        let at = Timestamp::from_unix_nanos(1_798_444_800_000_000_000).unwrap();
        let mut stopping = Stopping::default();
        assert_eq!(
            Stopping::from_json(stopping.to_json().as_bytes()),
            Ok(stopping)
        );
        stopping.set(Threat::Theft, Some(at));
        let json = stopping.to_json();
        assert!(json.contains(r#""format": "tw.stopping/1""#) && !json.contains("ransomware"));
        assert_eq!(Stopping::from_json(json.as_bytes()), Ok(stopping));
        assert_eq!(stopping.since(Threat::Theft), Some(at));
        assert_eq!(stopping.since(Threat::Ransomware), None);
    }

    #[test]
    fn what_is_not_understood_is_refused() {
        for wrong in [
            "",
            "{}",
            r#"{"format":"tw.stopping/2","real":{}}"#,
            r#"{"format":"tw.stopping/1","real":{"everything":"2026-12-31T00:00:00Z"}}"#,
        ] {
            assert!(Stopping::from_json(wrong.as_bytes()).is_err(), "{wrong}");
        }
    }
}

//! Log events (`tw.event/2`): a record forwarded as it was read, not parsed yet.

use crate::RawText;
use crate::raw::is_cut_of;

/// A log record as a sensor read it, such as one line of `journalctl --output=json`.
///
/// The sensor does not read it: who wrote it, and what it says, are only known once `tw-core`
/// parses it. That is why a log event has no actor. A record longer than [`RawText::MAX_LEN`]
/// is cut explicitly and keeps its original length, so a padded record is visible rather than
/// silently shortened.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LogRecord {
    record: RawText,
    original_bytes: Option<u64>,
}

impl LogRecord {
    /// A record that was not cut.
    #[must_use]
    pub fn new(record: RawText) -> Self {
        Self {
            record,
            original_bytes: None,
        }
    }

    /// A record from raw input of any size: at most [`RawText::MAX_LEN`] bytes are kept, cut
    /// on a character boundary when the input is UTF-8, and the original length is kept when
    /// anything was cut.
    #[must_use]
    pub fn truncating(bytes: impl Into<Vec<u8>>) -> Self {
        let (record, original_bytes) = RawText::truncating(bytes);
        Self {
            record,
            original_bytes,
        }
    }

    /// Rebuilds a record that was cut, from its JSON form. It must be what
    /// [`Self::truncating`] leaves: `original_bytes` past [`RawText::MAX_LEN`], and the record
    /// kept as long as the cut makes it.
    pub(crate) fn with_original_bytes(record: RawText, original_bytes: u64) -> Option<Self> {
        is_cut_of(&record, original_bytes, RawText::MAX_LEN).then_some(Self {
            record,
            original_bytes: Some(original_bytes),
        })
    }

    /// The record, or what was kept of it.
    #[must_use]
    pub fn record(&self) -> &RawText {
        &self.record
    }

    /// The length of the record before it was cut, in bytes; `None` if it was not cut.
    #[must_use]
    pub fn original_bytes(&self) -> Option<u64> {
        self.original_bytes
    }
}

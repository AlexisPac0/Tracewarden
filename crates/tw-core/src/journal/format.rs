//! On-disk format `tw.journal/1`: segment headers, records and their hashes.
//!
//! Layout and hash formulas are documented in `docs/adr/0008-hash-chained-event-journal.md`.
//! All integers are little-endian. This module only turns values into bytes and back; walking
//! files and deciding what a mismatch means is done by the reader.

use std::fmt;
use std::str::FromStr;

use sha2::{Digest as _, Sha256};

/// Size of a segment header, in bytes.
pub const SEGMENT_HEADER_LEN: usize = 56;

/// Bytes a record takes on top of its payload: length, sequence number, previous hash, kind and
/// the record's own hash.
pub const RECORD_OVERHEAD: usize = 4 + 8 + 32 + 1 + 32;

/// Largest payload a record may carry: the largest encoded event.
pub const MAX_PAYLOAD_LEN: usize = tw_schema::MAX_EVENT_JSON_BYTES;

/// Bytes before the payload: length, sequence number, previous hash and kind.
pub(crate) const RECORD_PREFIX_LEN: usize = 4 + 8 + 32 + 1;

/// First bytes of every segment file.
pub(crate) const MAGIC: [u8; 8] = *b"TWJOURNL";

/// Format version written in segment headers.
pub(crate) const VERSION: u32 = 1;

/// Hash inputs start with a label, so a header can never be mistaken for a record.
const HEADER_DOMAIN: &[u8] = b"tw.journal/1 header";
const RECORD_DOMAIN: &[u8] = b"tw.journal/1 record";

/// A SHA-256 hash, written as 64 lowercase hexadecimal characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest(pub(crate) [u8; 32]);

impl Digest {
    /// The "previous hash" of the very first segment of a chain: 32 zero bytes.
    pub const GENESIS: Self = Self([0; 32]);

    /// Wraps raw hash bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw hash bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({self})")
    }
}

/// The text is not 64 hexadecimal characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a hash must be 64 hexadecimal characters")]
pub struct ParseDigestError;

impl FromStr for Digest {
    type Err = ParseDigestError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.as_bytes();
        if text.len() != 64 {
            return Err(ParseDigestError);
        }
        let mut bytes = [0_u8; 32];
        for (byte, pair) in bytes.iter_mut().zip(text.chunks_exact(2)) {
            let digits = std::str::from_utf8(pair).map_err(|_| ParseDigestError)?;
            *byte = u8::from_str_radix(digits, 16).map_err(|_| ParseDigestError)?;
        }
        Ok(Self(bytes))
    }
}

/// What a record holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum RecordKind {
    /// An event, as JSON (`tw.event/1`, `tw.event/2` or `tw.event/3`).
    Event = 1,
    /// Retention removed segments up to a record; see the ADR.
    Prune = 2,
    /// The chain restarted after tampering was found; see the ADR.
    Restart = 3,
    /// An alert, as `tw.alert/1` JSON (ADR 0013).
    Alert = 4,
}

impl RecordKind {
    pub(crate) fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Event),
            2 => Some(Self::Prune),
            3 => Some(Self::Restart),
            4 => Some(Self::Alert),
            _ => None,
        }
    }
}

/// Why a segment header is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderFault {
    /// The file does not start with the journal magic bytes.
    Magic,
    /// The format version is not one this build reads.
    Version(u32),
    /// Reserved bits are not zero.
    Reserved,
    /// The file is shorter than a header.
    Truncated,
    /// The header does not point to the last record of the previous segment.
    PrevHashMismatch,
    /// The first record does not point to this header: a header field was changed.
    HashMismatch,
}

impl fmt::Display for HeaderFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Magic => f.write_str("not a journal segment (bad magic bytes)"),
            Self::Version(v) => write!(f, "unsupported format version {v}"),
            Self::Reserved => f.write_str("reserved header bits are set"),
            Self::Truncated => f.write_str("header is truncated"),
            Self::PrevHashMismatch => f.write_str("header does not continue the previous segment"),
            Self::HashMismatch => f.write_str("header was changed after its segment was written"),
        }
    }
}

/// The start of every segment file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SegmentHeader {
    /// When the segment was created, in nanoseconds since the Unix epoch.
    pub(crate) created_at_nanos: i64,
    /// Hash of the last record of the previous segment, or [`Digest::GENESIS`].
    pub(crate) prev_hash: Digest,
}

impl SegmentHeader {
    pub(crate) fn encode(&self) -> [u8; SEGMENT_HEADER_LEN] {
        let mut out = [0_u8; SEGMENT_HEADER_LEN];
        out[0..8].copy_from_slice(&MAGIC);
        out[8..12].copy_from_slice(&VERSION.to_le_bytes());
        // 12..16: reserved, zero.
        out[16..24].copy_from_slice(&self.created_at_nanos.to_le_bytes());
        out[24..56].copy_from_slice(&self.prev_hash.0);
        out
    }

    pub(crate) fn decode(bytes: &[u8; SEGMENT_HEADER_LEN]) -> Result<Self, HeaderFault> {
        if bytes[0..8] != MAGIC {
            return Err(HeaderFault::Magic);
        }
        let version = u32::from_le_bytes(array(&bytes[8..12]));
        if version != VERSION {
            return Err(HeaderFault::Version(version));
        }
        if bytes[12..16] != [0; 4] {
            return Err(HeaderFault::Reserved);
        }
        Ok(Self {
            created_at_nanos: i64::from_le_bytes(array(&bytes[16..24])),
            prev_hash: Digest(array(&bytes[24..56])),
        })
    }

    /// The link the segment's first record points to.
    pub(crate) fn hash(&self) -> Digest {
        let mut hasher = Sha256::new();
        hasher.update(HEADER_DOMAIN);
        hasher.update(VERSION.to_le_bytes());
        hasher.update(self.created_at_nanos.to_le_bytes());
        hasher.update(self.prev_hash.0);
        Digest(hasher.finalize().into())
    }
}

/// The fixed part of a record before its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordPrefix {
    pub(crate) len: u32,
    pub(crate) seq: u64,
    pub(crate) prev_hash: Digest,
    /// Raw kind byte; may be unknown, see [`RecordKind::from_byte`].
    pub(crate) kind: u8,
}

impl RecordPrefix {
    /// Reads the prefix from the first [`RECORD_PREFIX_LEN`] bytes of `bytes`.
    pub(crate) fn decode(bytes: &[u8]) -> Self {
        Self {
            len: u32::from_le_bytes(array(&bytes[0..4])),
            seq: u64::from_le_bytes(array(&bytes[4..12])),
            prev_hash: Digest(array(&bytes[12..44])),
            kind: bytes[44],
        }
    }

    /// Total size of the record, prefix and hash included.
    pub(crate) fn total_len(&self) -> u64 {
        u64::from(self.len) + RECORD_OVERHEAD as u64
    }
}

/// Hash of a record; `kind` is the raw byte so unknown kinds can still be checked.
pub(crate) fn record_hash_raw(seq: u64, prev_hash: &Digest, kind: u8, payload: &[u8]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(RECORD_DOMAIN);
    hasher.update(seq.to_le_bytes());
    hasher.update(prev_hash.0);
    hasher.update([kind]);
    hasher.update(payload_len(payload).to_le_bytes());
    hasher.update(payload);
    Digest(hasher.finalize().into())
}

/// Hash of a record.
pub(crate) fn record_hash(
    seq: u64,
    prev_hash: &Digest,
    kind: RecordKind,
    payload: &[u8],
) -> Digest {
    record_hash_raw(seq, prev_hash, kind as u8, payload)
}

/// Appends an encoded record to `out` and returns its hash.
///
/// The caller checks that the payload is at most [`MAX_PAYLOAD_LEN`] bytes.
pub(crate) fn encode_record(
    out: &mut Vec<u8>,
    seq: u64,
    prev_hash: &Digest,
    kind: RecordKind,
    payload: &[u8],
) -> Digest {
    debug_assert!(payload.len() <= MAX_PAYLOAD_LEN, "caller checks the size");
    let hash = record_hash(seq, prev_hash, kind, payload);
    out.reserve(RECORD_OVERHEAD + payload.len());
    out.extend_from_slice(&payload_len(payload).to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&prev_hash.0);
    out.push(kind as u8);
    out.extend_from_slice(payload);
    out.extend_from_slice(&hash.0);
    hash
}

/// Payload length as written on disk. Payloads are at most 512 KiB, so this never saturates.
fn payload_len(payload: &[u8]) -> u32 {
    u32::try_from(payload.len()).unwrap_or(u32::MAX)
}

/// Copies a slice whose length the caller already fixed into an array.
fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0_u8; N];
    out.copy_from_slice(bytes);
    out
}

/// Length of a prune marker payload: the sequence number and hash of the last record removed.
pub(crate) const PRUNE_PAYLOAD_LEN: usize = 8 + 32;

/// Encodes a prune marker payload: `through_seq u64 | through_hash [32]`.
pub(crate) fn encode_prune(through: &super::Anchor) -> [u8; PRUNE_PAYLOAD_LEN] {
    let mut payload = [0_u8; PRUNE_PAYLOAD_LEN];
    payload[..8].copy_from_slice(&through.seq.to_le_bytes());
    payload[8..].copy_from_slice(through.hash.as_bytes());
    payload
}

/// Decodes a prune marker payload; `None` if its length is wrong.
pub(crate) fn decode_prune(payload: &[u8]) -> Option<super::Anchor> {
    let payload: &[u8; PRUNE_PAYLOAD_LEN] = payload.try_into().ok()?;
    Some(super::Anchor {
        seq: u64::from_le_bytes(array(&payload[..8])),
        hash: Digest(array(&payload[8..])),
    })
}

#[cfg(test)]
mod tests;

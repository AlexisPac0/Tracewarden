//! Append-only, hash-chained event journal (TW-SELF-002).
//!
//! Every event is stored in a record that holds the hash of the record before it, so deleting,
//! editing or reordering a record breaks the chain and is detected. Design, format and limits:
//! `docs/adr/0008-hash-chained-event-journal.md`.

#[expect(
    dead_code,
    reason = "used by the writer and reader in the next commits"
)]
mod format;

pub use format::{
    Digest, HeaderFault, MAX_PAYLOAD_LEN, ParseDigestError, RECORD_OVERHEAD, SEGMENT_HEADER_LEN,
};

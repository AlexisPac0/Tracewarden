//! Framing of events on the socket between `tw-sensor` and `tw-core` (ADR 0009).
//!
//! A connection starts with the 8-byte [`PREAMBLE`], then carries one frame per event: a `u32`
//! length, little-endian, and that many bytes of `tw.event/1` JSON.
//!
//! The reader treats its input as hostile. The length is checked against
//! [`MAX_EVENT_JSON_BYTES`] before any buffer is allocated or any payload byte read, and each
//! kind of malformed input has its own [`FrameError`], so the caller can count it and close the
//! connection.
//!
//! ```
//! # use std::io::Cursor;
//! use tw_schema::framing;
//!
//! let mut stream = Vec::new();
//! framing::write_preamble(&mut stream)?;
//! // ... then `stream.extend(framing::encode_frame(&event)?)` for each event.
//! let mut reader = Cursor::new(stream);
//! framing::read_preamble(&mut reader)?;
//! assert!(framing::read_frame(&mut reader)?.is_none()); // clean end of stream
//! # Ok::<(), framing::FrameError>(())
//! ```

use std::io::{self, Read, Write};

use crate::{Event, JsonError, MAX_EVENT_JSON_BYTES};

/// First bytes of every connection: `TWSENSR` and the protocol version, 1.
pub const PREAMBLE: [u8; 8] = *b"TWSENSR\x01";

/// Length of the prefix that gives the size of a frame's JSON.
pub const LENGTH_PREFIX_LEN: usize = 4;

/// Why a preamble or frame was refused.
///
/// Messages never echo the bytes received, so they are safe to log.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// Reading or writing failed.
    #[error("socket I/O failed: {0}")]
    Io(#[from] io::Error),
    /// The connection did not start with [`PREAMBLE`].
    #[error("the connection did not start with the TWSENSR1 preamble")]
    BadPreamble,
    /// A frame declared a length of zero.
    #[error("a frame declared an empty event")]
    Empty,
    /// A frame declared a length above its maximum ([`MAX_EVENT_JSON_BYTES`] for an event).
    #[error("a frame declared {len} bytes, more than the maximum of {max}")]
    Oversized {
        /// The length declared.
        len: u64,
        /// The maximum for this kind of frame.
        max: u64,
    },
    /// The stream ended inside a frame.
    #[error("the stream ended inside a frame")]
    Truncated,
    /// The JSON is malformed or the event fails validation (wrong schema version included).
    #[error("the frame holds an invalid event: {0}")]
    Invalid(JsonError),
}

/// Writes [`PREAMBLE`].
///
/// # Errors
///
/// Fails if writing fails.
pub fn write_preamble(writer: &mut impl Write) -> io::Result<()> {
    writer.write_all(&PREAMBLE)
}

/// Reads and checks the preamble.
///
/// # Errors
///
/// [`FrameError::BadPreamble`] if the first 8 bytes are anything else, including a stream that
/// ends sooner; [`FrameError::Io`] if reading fails.
pub fn read_preamble(reader: &mut impl Read) -> Result<(), FrameError> {
    expect_preamble(reader, &PREAMBLE)
}

/// Reads 8 bytes and checks they are `expected`: the preamble of another protocol built on
/// these frames, such as the local API (ADR 0010).
///
/// # Errors
///
/// [`FrameError::BadPreamble`] if the bytes differ or the stream ends sooner;
/// [`FrameError::Io`] if reading fails.
pub fn expect_preamble(reader: &mut impl Read, expected: &[u8; 8]) -> Result<(), FrameError> {
    let mut bytes = [0_u8; 8];
    let read = read_up_to(reader, &mut bytes)?;
    if read < bytes.len() || &bytes != expected {
        return Err(FrameError::BadPreamble);
    }
    Ok(())
}

/// Encodes an event as one frame, ready for a single `write_all`.
///
/// # Errors
///
/// [`FrameError::Invalid`] if the event cannot be encoded, [`FrameError::Oversized`] if its JSON
/// is longer than the maximum (a valid event never is).
pub fn encode_frame(event: &Event) -> Result<Vec<u8>, FrameError> {
    let json = event.to_json().map_err(FrameError::Invalid)?;
    encode_payload(json.as_bytes(), MAX_EVENT_JSON_BYTES)
}

/// Frames `payload`: its length as a `u32`, little-endian, then the bytes.
///
/// # Errors
///
/// [`FrameError::Empty`] for an empty payload, [`FrameError::Oversized`] above `max`.
pub fn encode_payload(payload: &[u8], max: usize) -> Result<Vec<u8>, FrameError> {
    let len = checked_len(payload.len() as u64, max)?;
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_LEN + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Reads the next frame and decodes its event; `None` at a clean end of stream, between frames.
///
/// # Errors
///
/// Each malformed input has its own [`FrameError`]; after any error the stream is out of step
/// and the connection must be closed.
pub fn read_frame(reader: &mut impl Read) -> Result<Option<Event>, FrameError> {
    let Some(payload) = read_payload(reader, MAX_EVENT_JSON_BYTES)? else {
        return Ok(None);
    };
    Event::from_json(&payload)
        .map(Some)
        .map_err(FrameError::Invalid)
}

/// Reads the next frame's bytes, at most `max` of them; `None` at a clean end of stream,
/// between frames.
///
/// The length is checked against `max` before anything is allocated or read: it comes from the
/// peer. Every protocol on these frames reads through here.
///
/// # Errors
///
/// [`FrameError::Empty`], [`FrameError::Oversized`], [`FrameError::Truncated`] or
/// [`FrameError::Io`]; after any of them the stream is out of step and must be closed.
pub fn read_payload(reader: &mut impl Read, max: usize) -> Result<Option<Vec<u8>>, FrameError> {
    let mut prefix = [0_u8; LENGTH_PREFIX_LEN];
    match read_up_to(reader, &mut prefix)? {
        0 => return Ok(None),
        LENGTH_PREFIX_LEN => {}
        _ => return Err(FrameError::Truncated),
    }
    let len = checked_len(u64::from(u32::from_le_bytes(prefix)), max)?;
    let mut payload = vec![0_u8; len as usize];
    if read_up_to(reader, &mut payload)? < payload.len() {
        return Err(FrameError::Truncated);
    }
    Ok(Some(payload))
}

fn checked_len(len: u64, max: usize) -> Result<u32, FrameError> {
    let max = max as u64;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > max {
        return Err(FrameError::Oversized { len, max });
    }
    u32::try_from(len).map_err(|_| FrameError::Oversized { len, max })
}

/// Reads until `buf` is full or the stream ends; returns how many bytes were read.
fn read_up_to(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

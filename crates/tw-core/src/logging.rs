//! Logs of `tw-core`: one line per entry on stderr, which journald collects (ADR 0009).
//!
//! Built on `tracing-subscriber`'s fmt layer, without ANSI colours. Logged fields often hold
//! attacker-controlled text: a path, an argument, a reason quoted from a refused frame. The field
//! formatter therefore escapes every control character, Unicode line separator and
//! bidirectional control as `\u{..}`, in the message and in every field, whatever the field's
//! formatting (`%`, `?` or an error). One entry is always one line, a newline in a value cannot
//! forge another entry, and raw escape codes never reach a terminal. Escaped characters stay
//! visible, so a reader sees that someone tried.

use std::fmt::{self, Write as _};

use tracing::Subscriber;
use tracing::subscriber::SetGlobalDefaultError;
use tracing_subscriber::field::MakeExt;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::format::{Writer, debug_fn};

/// Installs the log subscriber, writing to stderr, as the process-wide default.
///
/// # Errors
///
/// Fails if a global subscriber is already installed.
pub fn init() -> Result<(), SetGlobalDefaultError> {
    tracing::subscriber::set_global_default(subscriber(std::io::stderr))
}

/// Builds the log subscriber, writing to `make_writer`: stderr in the daemon, a buffer in tests.
pub fn subscriber<W>(make_writer: W) -> impl Subscriber + Send + Sync + 'static
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let fields = debug_fn(write_field).delimited(" ");
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .fmt_fields(fields)
        .with_writer(make_writer)
        .finish()
}

/// Writes one field, `name=value`, or the bare value for the message, escaped.
fn write_field(
    writer: &mut Writer<'_>,
    field: &tracing::field::Field,
    value: &dyn fmt::Debug,
) -> fmt::Result {
    let mut escaping = Escaping(writer);
    if field.name() == "message" {
        write!(escaping, "{value:?}")
    } else {
        // Field names are identifiers from our own code, but escaping them costs nothing.
        write!(escaping, "{}={value:?}", field.name())
    }
}

/// A writer that escapes every dangerous character on its way through.
struct Escaping<'a, W: fmt::Write>(&'a mut W);

impl<W: fmt::Write> fmt::Write for Escaping<'_, W> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for c in text.chars() {
            if is_dangerous(c) {
                write!(self.0, "\\u{{{:x}}}", u32::from(c))?;
            } else {
                self.0.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// Control characters (newlines, terminal escapes, C1 codes), Unicode line and paragraph
/// separators, and bidirectional controls, which can reorder what a reader sees. The same set
/// as `tw_schema::JsonError` escapes.
fn is_dangerous(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

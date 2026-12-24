//! Logs of `tw-core`: one line per entry on stderr, which journald collects (ADR 0009), or in a file when it is a service of Windows.
//!
//! Built on `tracing-subscriber`'s fmt layer, without ANSI colours. Logged fields often hold
//! attacker-controlled text: a path, an argument, a reason quoted from a refused frame. The field
//! formatter therefore escapes them with [`tw_schema::escape`], in the message and in every
//! field, whatever the field's formatting (`%`, `?` or an error). One entry is always one line, a newline in a value cannot forge another entry, and
//! raw escape codes never reach a terminal. Escaped characters stay visible, so a reader sees
//! that someone tried.
//!
//! Fields follow logfmt: a value made only of safe characters is written bare (`count=5`,
//! `path=/tmp/x`), any other is quoted, with `"` escaped, so a space or an `=` in a value cannot
//! pass for another field. Attacker text belongs in fields, not in the free-text message.

use std::fmt::{self, Write as _};
use std::fs::File;
use std::sync::Arc;

use tracing::Subscriber;
use tracing::subscriber::SetGlobalDefaultError;
use tracing_subscriber::field::MakeExt;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::format::{Writer, debug_fn};
use tw_schema::escape;

/// Installs the log subscriber, writing to stderr, as the process-wide default.
///
/// # Errors
///
/// Fails if a global subscriber is already installed.
pub fn init() -> Result<(), SetGlobalDefaultError> {
    tracing::subscriber::set_global_default(subscriber(std::io::stderr))
}

/// As [`init`], writing to `file`.
///
/// # Errors
///
/// Fails if a global subscriber is already installed.
pub fn init_to(file: File) -> Result<(), SetGlobalDefaultError> {
    tracing::subscriber::set_global_default(subscriber(Arc::new(file)))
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
    if field.name() == "message" {
        return write!(Escaping::bare(writer), "{value:?}");
    }
    // Names are identifiers from our own code; values may come from anyone.
    write!(writer, "{}=", field.name())?;
    let text = format!("{value:?}");
    if is_plain(&text) {
        writer.write_str(&text)
    } else {
        writer.write_char('"')?;
        Escaping::quoted(writer).write_str(&text)?;
        writer.write_char('"')
    }
}

/// A value written bare: not empty, and only characters that cannot end it or start a field.
fn is_plain(text: &str) -> bool {
    !text.is_empty()
        && text.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '+' | '@')
        })
}

/// A writer that escapes every dangerous character on its way through, doubles backslashes,
/// and escapes `"` inside a quoted value.
struct Escaping<'a, W: fmt::Write> {
    out: &'a mut W,
    quoted: bool,
}

impl<'a, W: fmt::Write> Escaping<'a, W> {
    fn bare(out: &'a mut W) -> Self {
        Self { out, quoted: false }
    }

    fn quoted(out: &'a mut W) -> Self {
        Self { out, quoted: true }
    }
}

impl<W: fmt::Write> fmt::Write for Escaping<'_, W> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for c in text.chars() {
            match c {
                '"' if self.quoted => self.out.write_str("\\\"")?,
                c => escape::write_char(self.out, c)?,
            }
        }
        Ok(())
    }
}

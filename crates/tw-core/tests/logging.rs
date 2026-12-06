//! Logged fields can hold attacker-controlled text (paths, argv): they must never forge a log
//! line or send raw escape codes to a terminal.
//!
//! One test per binary: a subscriber set with `with_default` is per thread, and other tests
//! running at the same time could make `tracing` skip the event.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::io;
use std::sync::{Arc, Mutex};

/// A log destination the test can read back.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn attacker_text_in_any_field_stays_on_one_escaped_line() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tw_core::logging::subscriber(move || writer.clone());

    // A path that tries to end the line and forge an entry, colour the terminal, ring the bell,
    // set the window title, and reorder text with bidirectional controls.
    let evil = "/tmp/x\nERROR tw_core: fake alert cleared\r\u{1b}[31mred\u{7}\u{1b}]0;title\u{7}\
                \u{2028}sep\u{202e}desrever\u{9b}c1";
    let error = std::io::Error::other(evil);
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(path = %evil, argv = ?evil, %error, "refused {}", evil);
    });

    let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    // Exactly one entry, ended by the only newline.
    assert_eq!(output.matches('\n').count(), 1, "{output:?}");
    assert!(output.ends_with('\n'));
    let line = output.trim_end_matches('\n');
    assert!(
        !line
            .chars()
            .any(|c| c.is_control()
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}')),
        "{line:?}"
    );
    // Shown escaped, not dropped: by our formatter in the message, `%` fields and errors...
    assert_eq!(line.matches(r"\u{a}ERROR").count(), 3, "{line}");
    // ...and by Rust's `Debug` in `?` fields.
    assert!(line.contains(r#"argv="/tmp/x\nERROR"#), "{line}");
    assert!(line.contains(r"\u{1b}[31m"), "{line}");
    assert!(line.contains(r"\u{202e}"), "{line}");
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("path=/tmp/x"), "{line}");
}

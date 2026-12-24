//! What Windows does another way, or not yet (ADR 0031).

use std::path::Path;
use std::process::ExitCode;

use tw_cli::capture::Heard;
use tw_cli::watch::News;

pub(crate) fn capture(_: bool) -> ExitCode {
    eprintln!(
        "tracewarden: not on Windows yet. Settings, Privacy & security, Camera and Microphone, show who used them last"
    );
    ExitCode::FAILURE
}

pub(crate) fn verify(_: bool, _: bool, _: &Path) -> ExitCode {
    eprintln!("tracewarden: Windows does this itself: run `sfc /scannow` as an administrator");
    ExitCode::FAILURE
}

/// Nothing is watched from the session of the user.
pub(crate) struct Session(());

impl Session {
    pub(crate) fn start() -> (Self, Vec<News>) {
        (Self(()), Vec::new())
    }

    #[expect(clippy::unused_self, reason = "Linux needs it")]
    pub(crate) fn heard(&self) -> Vec<Heard> {
        Vec::new()
    }
}

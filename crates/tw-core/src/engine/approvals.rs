//! What the owner said is normal, in the engine (ADR 0049).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use tw_api::{ApprovalsStatus, AskedStatus};
use tw_engine::approve::{self, Asked, Verdict};
use tw_os::approvals::Followed;
use tw_schema::Event;

/// Said of a rule that follows others: what the program read first is what can be normal, and has an alert of its own.
const FOLLOWS: &str = "follows";

/// The approvals as the engine thread last read them, readable from any thread.
#[derive(Debug, Clone, Default)]
pub struct ApprovalsView(Arc<Mutex<ApprovalsStatus>>);

impl ApprovalsView {
    /// All of them.
    #[must_use]
    pub fn read(&self) -> ApprovalsStatus {
        self.lock().clone()
    }

    pub(super) fn show(&self, approvals: ApprovalsStatus) {
        *self.lock() = approvals;
    }

    fn lock(&self) -> MutexGuard<'_, ApprovalsStatus> {
        // Replaced as a whole, so it is valid even if a writer panicked.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The approvals, read again when their file changes.
#[derive(Debug)]
pub(super) struct Approved {
    file: Followed,
    /// Whether what was read last is still to be shown.
    is_news: bool,
}

impl Approved {
    pub(super) fn new(file: PathBuf) -> Self {
        Self {
            file: Followed::new(file),
            is_news: true,
        }
    }

    /// Reads the file again if it changed.
    pub(super) fn look(&mut self, now: Instant) {
        if !self.file.look(now) {
            return;
        }
        self.is_news = true;
        match self.file.trouble() {
            Some(why) => tracing::error!(why, "what was approved cannot be read: NOTHING is"),
            None => tracing::info!(
                approvals = self.file.approvals().0.len(),
                "what was approved was read"
            ),
        }
    }

    /// What to show, if it is not what was shown last.
    pub(super) fn news(&mut self) -> Option<ApprovalsStatus> {
        std::mem::take(&mut self.is_news).then(|| self.status())
    }

    pub(super) fn judge(&self, event: &Event) -> Verdict {
        approve::judge(self.file.approvals(), event)
    }

    fn status(&self) -> ApprovalsStatus {
        ApprovalsStatus {
            trouble: self.file.trouble().unwrap_or_default().to_owned(),
            ..ApprovalsStatus::from(self.file.approvals())
        }
    }
}

/// What the owner can say is normal in `event`, that an alert is about; `follows` if its rule follows others.
pub(super) fn asked(event: &Event, verdict: Verdict, follows: bool) -> Option<AskedStatus> {
    // One that cannot be shown whole would also take the place of other alerts in an answer.
    let asked = Asked::by(event).filter(Asked::can_be_shown)?;
    let refused = if follows {
        Some(FOLLOWS)
    } else {
        asked.refusal().map(approve::Refusal::as_str)
    };
    Some(AskedStatus {
        right: asked.right.as_str().to_owned(),
        program: asked.program,
        script: asked.script,
        tool: asked.tool.map(|tool| tool.to_string()),
        refused: refused.map(str::to_owned),
        changed: verdict == Verdict::Changed,
    })
}

//! What the engine shows of its rules to other threads, for status (TW-UI-001).

use std::sync::{Arc, Mutex, PoisonError};

use tw_api::RuleStatus;

/// The rules as the engine thread last showed them, at most a second ago; readable from any
/// thread, without ever waiting for a rule.
#[derive(Debug, Clone, Default)]
pub struct RulesView(Arc<Mutex<Vec<RuleStatus>>>);

impl RulesView {
    /// Every rule, in the order loaded.
    #[must_use]
    pub fn read(&self) -> Vec<RuleStatus> {
        self.lock().clone()
    }

    #[cfg(test)]
    pub(crate) fn showing(rules: Vec<RuleStatus>) -> Self {
        Self(Arc::new(Mutex::new(rules)))
    }

    pub(super) fn show(&self, rules: Vec<RuleStatus>) {
        *self.lock() = rules;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<RuleStatus>> {
        // The list is replaced as a whole, so it is valid even if a writer panicked.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

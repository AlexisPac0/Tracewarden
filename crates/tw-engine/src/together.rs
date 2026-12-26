//! A rule with those that it follows, as the engine runs them, to try it on events.

use tw_schema::{Event, Timestamp};

use crate::rule::Rule;
use crate::state::{RuleState, Signal};

/// One rule at work, with those that its `[after]` names.
pub struct Together {
    rule: RuleState,
    followed: Vec<RuleState>,
}

impl Together {
    /// `rule`, with those of `all` that it follows.
    #[must_use]
    pub fn new<'a>(rule: &Rule, all: impl IntoIterator<Item = &'a Rule>) -> Self {
        let rule = RuleState::new(rule.clone());
        let followed = all
            .into_iter()
            .filter(|other| rule.follows(std::slice::from_ref(other.id())))
            .map(|other| RuleState::new(other.clone()))
            .collect();
        Self { rule, followed }
    }

    /// Takes `event` into account; returns what the rule says of it, and nothing of what the others say.
    pub fn observe(&mut self, event: &Event, now: Timestamp) -> Vec<Signal> {
        let mut signals = self.rule.observe(event, now);
        let mut has_fired = false;
        for followed in &mut self.followed {
            let said = followed.observe(event, now);
            has_fired |= said.iter().any(|said| matches!(said, Signal::Fired(_)));
        }
        if has_fired {
            signals.extend(self.rule.observe_cause(event, now));
        }
        signals
    }
}

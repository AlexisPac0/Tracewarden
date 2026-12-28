//! Whom to stop when a tool that lets someone elsewhere control this machine starts (ADR 0052): each of its processes, until the owner says that it is theirs.
//!
//! There is nothing to learn from a simulation: the tool is known by its name. So it is stopped from the first day, unlike the others.

use std::collections::VecDeque;
use std::time::Duration;

use serde::Deserialize;
use tw_os::control;
use tw_schema::act::Role;
use tw_schema::alert::FeatureId;
use tw_schema::{Body, Event, Target, Timestamp, ToolName};

use crate::actor::ActorLink;

use super::{NOT_THERE, PauseMode, Pauses, Waiting, after, before, show, status};

/// The rule that tells it.
const RULE: &str = "TW-NET-026";

/// How long the other processes of a tool are not told again.
const QUIET: Duration = Duration::from_secs(600);

/// Most tools remembered.
const MAX_TOLD: usize = 64;

/// Most processes to ask for again.
const MAX_AGAIN: usize = 64;

/// When to ask again for one that `tw-act` left alone, as it had stopped too many in the last minute.
const NEXT_MINUTE: Duration = Duration::from_secs(60);

/// `[control]`: what to do when a tool to control this machine starts (ADR 0052).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ControlSection {
    /// What to do (default: pause it, or end it on Windows).
    pub mode: PauseMode,
    /// The tools that may, by their names: `AnyDesk`.
    pub allow: Vec<String>,
}

impl Default for ControlSection {
    fn default() -> Self {
        Self {
            mode: PauseMode::REAL,
            allow: Vec::new(),
        }
    }
}

/// The tools that were stopped lately.
#[derive(Debug)]
pub(super) struct Controllers {
    pub(super) mode: PauseMode,
    /// Those that were told, and when.
    told: VecDeque<(ToolName, Timestamp)>,
    /// Those that `tw-act` was not there for: said once.
    missed: VecDeque<(ToolName, Timestamp)>,
    /// The start of those that go on although they should not, and when to ask for them again. An installed tool starts with the machine, before `tw-act`.
    again: VecDeque<(Event, Timestamp)>,
}

impl Controllers {
    pub(super) fn new(mode: PauseMode) -> Self {
        Self {
            mode,
            told: VecDeque::new(),
            missed: VecDeque::new(),
            again: VecDeque::new(),
        }
    }

    /// `tw-act` had too many to stop: this one is for the next minute.
    pub(super) fn put_off(&mut self, start: Event, now: Timestamp) {
        self.ask_again(start, after(now, NEXT_MINUTE));
    }

    fn ask_again(&mut self, start: Event, from: Timestamp) {
        if self.again.len() >= MAX_AGAIN {
            self.again.pop_front();
        }
        self.again.push_back((start, from));
    }

    /// Whether the stop of `tool` is news.
    pub(super) fn is_news(&mut self, tool: &ToolName, now: Timestamp) -> bool {
        is_first(&mut self.told, tool, now)
    }
}

/// Whether `tool` is not in `list` yet; it is from now on.
fn is_first(list: &mut VecDeque<(ToolName, Timestamp)>, tool: &ToolName, now: Timestamp) -> bool {
    let oldest = before(now, QUIET);
    list.retain(|(_, at)| *at >= oldest);
    if list.iter().any(|(known, _)| known == tool) {
        return false;
    }
    if list.len() >= MAX_TOLD {
        list.pop_front();
    }
    list.push_back((tool.clone(), now));
    true
}

impl Pauses {
    /// Asks for the process of `event` if it lets someone control this machine, and was not there before Tracewarden.
    pub(super) fn stop_controller(&mut self, event: &Event, now: Timestamp) {
        let mode = self.controllers.mode;
        let Body::Act {
            actor,
            target: Target::Control(control),
        } = &event.body
        else {
            return;
        };
        // Without a number, it is not known who it was.
        if mode == PauseMode::Off || !control.is_new || actor.pid == 0 {
            return;
        }
        let Ok(rule) = FeatureId::new(RULE) else {
            return;
        };
        let waiting = Waiting {
            pid: actor.pid,
            uid: actor.uid,
            role: Role::Controller,
            rule,
            tool: Some(control.tool.clone()),
            start: Some(event.clone()),
        };
        let shown = status(&waiting, now, Some(&actor.exe), NOT_THERE);
        if self.send(waiting, event.time, mode.simulates()) {
            return;
        }
        self.controllers.ask_again(event.clone(), now);
        if is_first(&mut self.controllers.missed, &control.tool, now) {
            tracing::error!(
                tool = control.tool.as_str(),
                "tw-act is not there: someone can control this machine"
            );
            show(&mut self.latest, shown);
        }
    }

    /// The tools that go on, and that can be asked for now: `tw-act` is there. They were started a while ago, and may have been allowed since: whoever takes them
    /// looks again, then gives them back to [`Self::observe`].
    pub fn left(&mut self, now: Timestamp) -> Vec<Event> {
        let is_there = |(link, _): &(ActorLink, _)| link.is_connected();
        if self.controllers.again.is_empty() || !self.actor.as_ref().is_some_and(is_there) {
            return Vec::new();
        }
        let all = std::mem::take(&mut self.controllers.again);
        let (ready, later): (VecDeque<_>, _) = all.into_iter().partition(|(_, from)| *from <= now);
        self.controllers.again = later;
        ready.into_iter().map(|(start, _)| start).collect()
    }
}

/// Checks that each name is one of a tool that we know.
pub(crate) fn check(allow: &[String]) -> Result<(), &'static str> {
    let is_known = |name: &String| {
        ToolName::new(name.as_str())
            .is_ok_and(|tool| control::names().any(|known| control::is_a(&tool, known)))
    };
    if allow.iter().all(is_known) {
        Ok(())
    } else {
        Err("control.allow must be names of tools, as the alerts say them: \"AnyDesk\"")
    }
}

#[cfg(test)]
mod tests;

//! A story, from what is remembered.

use std::collections::HashMap;

use tw_api::{Story, StoryProgram, StoryStep};
use tw_schema::Timestamp;

use super::memory::{Did, Memory, Number, Ran};
use crate::status::fit;

/// Most programs and most steps of a story.
const MAX_PROGRAMS: usize = 24;
const MAX_STEPS: usize = 48;

/// Most bytes of each in an answer.
const MAX_BYTES: usize = 24 * 1024;

/// How long after something that a program did a change that nobody saw the author of is told with it.
const NEAR: i128 = 10_000_000_000;

/// Tells the story of the alert `alert`, about the program `about`.
pub(super) fn tell(memory: &Memory, about: Number, alert: u64) -> Story {
    let about = last_of(memory, about);
    let Some(top) = memory.top(about) else {
        return Story {
            alert,
            ..Story::default()
        };
    };
    let openers = openers(memory, top);
    let family: Vec<Number> = memory
        .family(top)
        .into_iter()
        // What another one took the place of at once says nothing.
        .filter(|number| memory.get(*number).is_some_and(|ran| ran.next.is_none()))
        .collect();
    // Those between the first and the one of the alert come before the others, whatever there is.
    let way = way(memory, about);
    let mut told: Vec<Number> = family
        .iter()
        .filter(|number| way.contains(number))
        .copied()
        .collect();
    let room = MAX_PROGRAMS.saturating_sub(openers.len() + told.len());
    told.truncate(MAX_PROGRAMS - openers.len());
    told.extend(
        family
            .iter()
            .filter(|number| !way.contains(number))
            .take(room),
    );
    told.sort_unstable();
    let more = family.len() - told.len();
    let all: Vec<Number> = openers.into_iter().chain(told).collect();
    let ids: HashMap<Number, u32> = all.iter().copied().zip(0..).collect();

    let mut steps: Vec<StoryStep> = Vec::new();
    for number in &all {
        let Some(ran) = memory.get(*number) else {
            continue;
        };
        // What a browser or a desktop did all day is not this story.
        if ran.opener.is_some() && *number != about {
            continue;
        }
        steps.extend(
            ran.did
                .iter()
                .map(|did| step(did, ids.get(number).copied())),
        );
    }
    let moments = moments(memory, &family, &steps);
    let is_near = |did: &&Did| {
        let at = did.at.as_unix_nanos();
        moments
            .iter()
            .any(|moment| (0..=NEAR).contains(&(at - moment.as_unix_nanos())))
    };
    steps.extend(
        memory
            .meanwhile
            .iter()
            .filter(is_near)
            .map(|did| step(did, None)),
    );
    steps.sort_by_key(|step| step.at);

    let programs: Vec<StoryProgram> = all
        .iter()
        .filter_map(|number| {
            Some(program(
                memory,
                *number,
                memory.get(*number)?,
                &ids,
                *number == about,
            ))
        })
        .collect();
    let (many_programs, many_steps) = (programs.len(), steps.len());
    let programs = fit(programs, MAX_BYTES);
    let steps = fit(steps.into_iter().take(MAX_STEPS), MAX_BYTES);
    Story {
        alert,
        programs_more: (more + many_programs - programs.len()) as u64,
        programs,
        steps_more: (many_steps - steps.len()) as u64,
        steps,
    }
}

/// What took the place of `number`, in the end.
fn last_of(memory: &Memory, number: Number) -> Number {
    let mut last = number;
    while let Some(next) = memory.get(last).and_then(|ran| ran.next) {
        last = next;
    }
    last
}

/// What `number` was started by, up to the first of its story.
fn way(memory: &Memory, number: Number) -> Vec<Number> {
    let mut way = vec![number];
    let top = memory.top(number);
    let mut at = number;
    while Some(at) != top {
        let Some(above) = memory.get(at).and_then(|ran| ran.above) else {
            break;
        };
        way.push(above);
        at = above;
    }
    way
}

/// What the first of the story was opened from: the shell and its terminal, or the browser. At most two, the first that started before.
fn openers(memory: &Memory, top: Number) -> Vec<Number> {
    let mut found: Vec<Number> = Vec::new();
    let mut at = memory.get(top).and_then(|ran| ran.above);
    while let Some((number, ran)) = at.and_then(|number| Some((number, memory.get(number)?))) {
        let is_same = found
            .last()
            .and_then(|last| memory.get(*last))
            .is_some_and(|last| {
                last.exe == ran.exe || last.opener == ran.opener && !is_shell(last)
            });
        if !is_same && ran.next.is_none() {
            found.push(number);
        }
        if found.len() == 2 || ran.opener.is_none() {
            break;
        }
        at = ran.above;
    }
    found.reverse();
    found
}

/// A shell that someone types in says less than the terminal that it is in: both are told.
fn is_shell(ran: &Ran) -> bool {
    let name = ran
        .exe
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&ran.exe)
        .to_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    matches!(
        name,
        "bash" | "zsh" | "fish" | "sh" | "dash" | "ksh" | "nu" | "cmd" | "powershell" | "pwsh"
    )
}

/// When something of the story happened.
fn moments(memory: &Memory, family: &[Number], steps: &[StoryStep]) -> Vec<Timestamp> {
    let starts = family.iter().filter_map(|number| memory.get(*number)?.at);
    // What Tracewarden says of it comes after: it is no part of what happened.
    let theirs = steps
        .iter()
        .filter(|step| !matches!(&*step.what, "alert" | "stopped"));
    starts.chain(theirs.map(|step| step.at)).collect()
}

fn step(did: &Did, by: Option<u32>) -> StoryStep {
    StoryStep {
        at: did.at,
        by,
        what: did.what.to_owned(),
        which: did.which.clone(),
        name: did.name.clone(),
        times: did.times,
    }
}

fn program(
    memory: &Memory,
    number: Number,
    ran: &Ran,
    ids: &HashMap<Number, u32>,
    is_alerted: bool,
) -> StoryProgram {
    // The one that is told, above those that are not.
    let mut above = ran.above;
    let by = loop {
        match above {
            Some(one) if ids.contains_key(&one) => break ids.get(&one).copied(),
            Some(one) => above = memory.get(one).and_then(|ran| ran.above),
            None => break None,
        }
    };
    StoryProgram {
        id: ids.get(&number).copied().unwrap_or_default(),
        by,
        pid: ran.pid,
        at: ran.at,
        uid: ran.uid,
        program: ran.exe.clone(),
        script: ran.script.clone(),
        command: ran.command.clone(),
        opener: ran.opener.map(|opener| opener.as_str().to_owned()),
        is_alerted,
    }
}

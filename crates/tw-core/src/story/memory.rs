//! What each process ran and did, lately.

use std::collections::{HashMap, VecDeque};

use tw_api::ProcessStatus;
use tw_os::opener::{self, Opener};
use tw_schema::{
    Argv, Body, Change, Event, FilePath, KNOWN_START, Process, ProcessTarget, RawText, Secret,
    Target, Timestamp, Trace,
};

/// What a sensor says of a program whose path it does not know.
const UNKNOWN: &str = "unknown";

/// The number of a program that ran, in the order they were seen. Never used twice.
pub(super) type Number = u64;

/// Most programs remembered. The desktop and what did something are forgotten last.
const MAX_RAN: usize = 2048;

/// Most different things remembered of one program.
const MAX_DID: usize = 24;

/// Most changes remembered that nobody saw the author of.
const MAX_MEANWHILE: usize = 64;

/// Longest command kept, in characters.
const MAX_COMMAND: usize = 200;

/// Within this time, a program that takes the place of another one is what was asked for: `env python3 x.py`.
const AT_ONCE: i128 = 2_000_000_000;

/// A program that ran.
#[derive(Debug, Clone)]
pub(super) struct Ran {
    pub(super) pid: u32,
    /// `None` if it ran before anyone looked.
    pub(super) at: Option<Timestamp>,
    pub(super) uid: Option<u32>,
    pub(super) exe: String,
    pub(super) script: Option<String>,
    pub(super) command: String,
    /// What started it.
    pub(super) above: Option<Number>,
    /// The first of its story: what was started from an opener.
    pub(super) top: Number,
    pub(super) opener: Option<Opener>,
    /// What took its place at once, in the same process.
    pub(super) next: Option<Number>,
    pub(super) did: Vec<Did>,
    /// Whether it started another one.
    has_children: bool,
}

/// Something that it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Did {
    pub(super) at: Timestamp,
    pub(super) what: &'static str,
    pub(super) which: String,
    pub(super) name: Option<String>,
    pub(super) times: u32,
}

#[derive(Debug, Default)]
pub(super) struct Memory {
    ran: HashMap<Number, Ran>,
    order: VecDeque<Number>,
    /// The last program of each process.
    by_pid: HashMap<u32, Number>,
    next: Number,
    pub(super) meanwhile: VecDeque<Did>,
}

impl Memory {
    pub(super) fn get(&self, number: Number) -> Option<&Ran> {
        self.ran.get(&number)
    }

    /// The first program of the story that `number` is in.
    pub(super) fn top(&self, number: Number) -> Option<Number> {
        self.ran.get(&number).map(|ran| ran.top)
    }

    /// Those of the story that begins with `top`, in the order they were seen.
    pub(super) fn family(&self, top: Number) -> Vec<Number> {
        let mut family: Vec<Number> = self
            .ran
            .iter()
            .filter(|(_, ran)| ran.top == top)
            .map(|(number, _)| *number)
            .collect();
        family.sort_unstable();
        family
    }

    /// The program that `process` ran when it was seen.
    pub(super) fn find(&self, process: &ProcessStatus) -> Option<Number> {
        let is_it = |number: &Number| {
            self.ran.get(number).is_some_and(|ran| {
                ran.pid == process.pid && ran.at.is_none_or(|at| at <= process.seen)
            })
        };
        let last = self.by_pid.get(&process.pid).filter(|number| is_it(number));
        last.or_else(|| self.order.iter().rev().find(|number| is_it(number)))
            .copied()
    }

    /// Adds what an event says. Returns the program that it is about, if there is one.
    pub(super) fn observe(&mut self, event: &Event) -> Option<Number> {
        let at = event.time;
        match &event.body {
            Body::Act { actor, target } => match target {
                Target::Process(target) if is_a_start(event) => {
                    Some(self.started(actor, target, at))
                }
                Target::Process(target) => {
                    let start = &target.start;
                    let what = match (start.work, &start.downloaded_from) {
                        (Some(work), _) => did(at, "works", work.as_str()),
                        (None, Some(from)) => did(at, "came", &raw(from)),
                        (None, None) => return None,
                    };
                    // The actor is what ran there before, or its parent: the program is the target.
                    let runs = Process {
                        pid: start.pid.unwrap_or(actor.pid),
                        exe: target.exe.clone(),
                        ..actor.clone()
                    };
                    let number = self.of(&runs, start.script.as_ref().map(FilePath::as_str));
                    self.add(number, what)
                }
                Target::File(file) => {
                    let script = file.script.as_ref().map(FilePath::as_str);
                    let what = match file.secret {
                        _ if file.scrambled => did(at, "encrypted", ""),
                        Some(secret) => {
                            let what = match secret {
                                Secret::Camera
                                | Secret::Microphone
                                | Secret::Keyboard
                                | Secret::Screen
                                | Secret::Clipboard => "used",
                                _ => "read",
                            };
                            let mut read = did(at, what, secret.as_str());
                            // The path of a device says nothing.
                            read.name = (what == "read").then(|| file.path.as_str().to_owned());
                            read
                        }
                        None => return None,
                    };
                    let number = self.of(actor, script);
                    self.add(number, what)
                }
                Target::Connection(to) => {
                    let script = (to.program != actor.exe).then(|| to.program.as_str());
                    let number = self.of(actor, script);
                    let which = std::net::SocketAddr::new(to.ip, to.port).to_string();
                    self.add(number, did(at, "went", &which))
                }
                Target::Port(port) => {
                    let number = self.of(actor, None);
                    self.add(number, did(at, "waits", &port.number.to_string()))
                }
                Target::Control(control) => {
                    let number = self.of(actor, None);
                    self.add(number, did(at, "controls", control.tool.as_str()))
                }
                Target::Package(package) => {
                    let mut told = did(at, "package", package.trap.as_str());
                    told.name = Some(raw(&package.name));
                    // On Windows, nobody knows who brought it.
                    if actor.pid == 0 {
                        return self.meanwhile(told);
                    }
                    let number = self.of(actor, None);
                    self.add(number, told)
                }
                Target::Skill(skill) => {
                    let what = match event.action.as_str() {
                        "arrive" => "arrive",
                        "run" => "run",
                        // It was there long before.
                        _ => return None,
                    };
                    let mut told = did(at, "skill", what);
                    told.name = Some(skill.path.as_str().to_owned());
                    // On Windows, nobody knows who brought it.
                    if actor.pid == 0 {
                        return self.meanwhile(told);
                    }
                    let number = self.of(actor, None);
                    self.add(number, told)
                }
                _ => None,
            },
            Body::System(change) => {
                if !changes_something(change.what) {
                    return None;
                }
                let mut changed = did(at, "changed", change.what.as_str());
                changed.name = change.name.as_ref().map(|name| raw(name.text()));
                match change.pid.and_then(|pid| self.by_pid.get(&pid).copied()) {
                    Some(number) => self.add(Some(number), changed),
                    None => self.meanwhile(changed),
                }
            }
            Body::FileChange(change) => {
                let which = match change.change {
                    Change::Created { .. } => "created",
                    Change::Deleted { .. } => "deleted",
                    Change::Modified { .. } => "modified",
                };
                let mut file = did(at, "file", which);
                file.name = Some(change.path.as_str().to_owned());
                self.meanwhile(file)
            }
            Body::Extension(extension) => {
                let mut added = did(at, "extension", extension.browser.as_str());
                added.name = extension.name.as_ref().map(raw);
                self.meanwhile(added)
            }
            _ => None,
        }
    }

    /// Something was done by, or to, the program that `process` ran.
    pub(super) fn did(
        &mut self,
        process: &ProcessStatus,
        what: &'static str,
        which: &str,
        name: Option<&str>,
        at: Timestamp,
    ) -> Option<Number> {
        let number = self.find(process);
        let mut done = did(at, what, which);
        done.name = name.map(short);
        self.add(number, done)
    }

    fn meanwhile(&mut self, what: Did) -> Option<Number> {
        self.meanwhile.truncate(MAX_MEANWHILE - 1);
        self.meanwhile.push_front(what);
        None
    }

    fn started(&mut self, actor: &Process, target: &ProcessTarget, at: Timestamp) -> Number {
        let command = command(&target.argv);
        let script = target.start.script.as_ref().map(FilePath::as_str);
        // The log of Windows gives the number of both. On Linux, a program takes the place of the one before, and the actor is that one.
        let (pid, above) = match target.start.pid {
            Some(pid) => (pid, self.of(actor, None)),
            None => {
                let before = self.by_pid.get(&actor.pid).copied();
                let before = before.filter(|number| self.is(*number, &actor.exe));
                if let Some(same) =
                    before.filter(|number| self.is_told_again(*number, target, &command))
                {
                    // The same start, with more: who gives an interpreter its program is known a little later.
                    if let (Some(ran), Some(script)) = (self.ran.get_mut(&same), script) {
                        ran.script = Some(script.to_owned());
                    }
                    return same;
                }
                match (before, actor.ppid) {
                    (Some(before), _) => (actor.pid, Some(before)),
                    // What the process ran before is what its parent ran when it made it.
                    (None, Some(ppid)) => match self.by_pid.get(&ppid) {
                        Some(parent) => (actor.pid, Some(*parent)),
                        None if ppid <= 1 || actor.exe.as_str() == UNKNOWN => (actor.pid, None),
                        None => {
                            let parent = Process {
                                pid: ppid,
                                ppid: None,
                                ..actor.clone()
                            };
                            (actor.pid, self.of(&parent, None))
                        }
                    },
                    (None, None) => (actor.pid, None),
                }
            }
        };
        let number = self.push(Ran {
            pid,
            at: Some(at),
            uid: target.start.uid,
            exe: target.exe.as_str().to_owned(),
            script: script.map(str::to_owned),
            opener: opener_of(target.exe.as_str(), &target.argv),
            command,
            above,
            top: 0,
            next: None,
            did: Vec::new(),
            has_children: false,
        });
        // `env python3 x.py` is one thing for whoever reads: the first took no part in it.
        let above = above.and_then(|above| Some((above, self.ran.get_mut(&above)?)));
        if let Some((_, before)) = above.filter(|(_, before)| before.pid == pid) {
            let is_at_once = before
                .at
                .is_some_and(|before| at.as_unix_nanos() - before.as_unix_nanos() < AT_ONCE);
            if is_at_once && before.did.is_empty() && !before.has_children {
                before.next = Some(number);
            }
        }
        number
    }

    /// Whether the program `number` is this one, that was just told.
    fn is_told_again(&self, number: Number, target: &ProcessTarget, command: &str) -> bool {
        self.ran.get(&number).is_some_and(|ran| {
            ran.exe == target.exe.as_str() && ran.command == command && target.start.input.is_some()
        })
    }

    fn is(&self, number: Number, exe: &FilePath) -> bool {
        self.ran.get(&number).is_some_and(|ran| {
            // Windows does not mind capitals, and says them as each program wrote them.
            ran.exe.eq_ignore_ascii_case(exe.as_str())
        })
    }

    /// The program of `actor`: the one that was seen to start, or a new one if nobody saw it.
    fn of(&mut self, actor: &Process, script: Option<&str>) -> Option<Number> {
        if actor.pid == 0 {
            return None;
        }
        let known = self.by_pid.get(&actor.pid).copied();
        if let Some(number) = known.filter(|number| self.is(*number, &actor.exe)) {
            if let (Some(ran), Some(script)) = (self.ran.get_mut(&number), script) {
                ran.script.get_or_insert_with(|| script.to_owned());
            }
            return Some(number);
        }
        let above = actor.ppid.and_then(|ppid| self.by_pid.get(&ppid).copied());
        let exe = actor.exe.as_str();
        Some(self.push(Ran {
            pid: actor.pid,
            at: None,
            uid: Some(actor.uid).filter(|uid| *uid != u32::MAX),
            exe: exe.to_owned(),
            script: script.map(str::to_owned),
            command: String::new(),
            above,
            top: 0,
            opener: opener::of(exe, &[]),
            next: None,
            did: Vec::new(),
            has_children: false,
        }))
    }

    fn push(&mut self, mut ran: Ran) -> Number {
        self.make_room();
        let number = self.next;
        self.next += 1;
        ran.top = number;
        if let Some(above) = ran.above.and_then(|above| self.ran.get_mut(&above)) {
            above.has_children |= above.pid != ran.pid;
            if above.opener.is_none() {
                ran.top = above.top;
            }
        }
        self.by_pid.insert(ran.pid, number);
        self.ran.insert(number, ran);
        self.order.push_back(number);
        number
    }

    fn make_room(&mut self) {
        // Those worth keeping go to the end of the line, once for each round.
        let mut spared = 0;
        while self.order.len() >= MAX_RAN {
            let Some(oldest) = self.order.pop_front() else {
                return;
            };
            let is_worth_it = self
                .ran
                .get(&oldest)
                .is_some_and(|ran| ran.has_children || !ran.did.is_empty());
            if is_worth_it && spared < MAX_RAN / 2 {
                spared += 1;
                self.order.push_back(oldest);
                continue;
            }
            if let Some(ran) = self.ran.remove(&oldest) {
                if self.by_pid.get(&ran.pid) == Some(&oldest) {
                    self.by_pid.remove(&ran.pid);
                }
            }
        }
    }

    fn add(&mut self, number: Option<Number>, what: Did) -> Option<Number> {
        let number = number?;
        let ran = self.ran.get_mut(&number)?;
        let same = |did: &&mut Did| (did.what, &did.which) == (what.what, &what.which);
        if let Some(same) = ran.did.iter_mut().find(same) {
            same.times = same.times.saturating_add(1);
            // The files are not the same: one is enough to understand.
            return Some(number);
        }
        if ran.did.len() >= MAX_DID {
            return None;
        }
        ran.did.push(what);
        Some(number)
    }
}

/// Whether `event` says that a program started, and not what it does since.
fn is_a_start(event: &Event) -> bool {
    matches!(event.action.as_str(), "exec" | KNOWN_START)
}

fn did(at: Timestamp, what: &'static str, which: &str) -> Did {
    Did {
        at,
        what,
        which: which.to_owned(),
        name: None,
        times: 1,
    }
}

fn opener_of(exe: &str, argv: &Argv) -> Option<Opener> {
    let args: Vec<&str> = argv.args().iter().map(AsRef::as_ref).collect();
    opener::of(exe, &args)
}

/// What a program was asked, on one line, without its own name.
fn command(argv: &Argv) -> String {
    let args: Vec<&str> = argv.args().iter().skip(1).map(AsRef::as_ref).collect();
    short(&args.join(" "))
}

fn raw(text: &RawText) -> String {
    short(&String::from_utf8_lossy(text.as_bytes()))
}

fn short(text: &str) -> String {
    match text.char_indices().nth(MAX_COMMAND) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// Whether it left the system as it was not. The others are about a command, that the story has already.
fn changes_something(what: Trace) -> bool {
    !matches!(
        what,
        Trace::PastedCommand
            | Trace::DownloadAndRun
            | Trace::ShellFromDocument
            | Trace::FetchedAndRun
            | Trace::EncodedCommand
    )
}

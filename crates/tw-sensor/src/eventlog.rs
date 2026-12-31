//! The event log of Windows: forwards its records, unread (ADR 0032).
//!
//! One `powershell.exe` runs `read.ps1`, which writes each new record on a line, after the number of its log and its own. `tw-core` reads the record;
//! here, only the two numbers are.
//!
//! The same script says which programs wait on a port, for [`crate::ports`] (ADR 0037), which go to other machines, for [`crate::connect`] (ADR 0040), and who
//! listens to the keyboard, records the screen or reads all that is copied (`listeners`, ADR 0048). It says what the maker of each program wrote in it too, for
//! `crate::control` (ADR 0052), and who keeps the processor busy, for [`crate::work`] (ADR 0058).
//!
//! **Nothing is skipped in silence.** The numbers of the last records that left the queue are kept on disk, and reading resumes there. The first run
//! starts at the end of each log. When the queue is full, reading waits: Windows keeps the rest.

mod listeners;
mod said;

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_os::pairs::Pairs;
use tw_os::{secrets, tools};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, Hostname, LogRecord, Process, Protocol, Source,
    Timestamp, Work,
};

use crate::client::EventSender;
use crate::connect;
use crate::control;
use crate::downloads;
use crate::forward::Forwarder;
use crate::homes;
use crate::lines::{CHUNK, Lines, Next};
use crate::ports::{self, FIRST_PICKED};
use crate::store::Store;
use crate::work::{self, Worker};
use said::{Running, Said, number, said};

/// The `source` of every event of this module.
pub const SOURCE: &str = "tw-sensor.eventlog";

/// The `action` of every event of this module.
pub const ACTION: &str = "record";

const SCRIPT: &str = include_str!("eventlog/read.ps1");

/// What is not seen when a log cannot be read, in the order of the script.
const LOGS: [&str; 4] = [
    "programs and logins are NOT WATCHED",
    "whether a log is emptied is not watched",
    "what Windows Defender does is not watched",
    "who changes the firewall is not known",
];

/// Longest wait before looking again at the stop flag and the queue.
const TICK: Duration = Duration::from_millis(100);

/// The script says every five seconds that it is alive. A log of a hundred thousand records takes a while the first time.
const SILENCE: Duration = Duration::from_secs(120);

/// Lines read ahead.
const AHEAD: usize = 64;

/// Most that are remembered of those that were told busy.
const MOST_BUSY: usize = 1000;

/// First and longest wait before running the script again once it stopped.
const RESTART: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(30));

/// What the script looks at besides the logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is asked for on its own"
)]
pub struct Wanted {
    /// Asks Windows to tell about the files that [`crate::homes`] lists.
    pub homes: bool,
    /// Who waits on a port.
    pub ports: bool,
    /// Who goes to other machines.
    pub connections: bool,
    /// Who listens to the keyboard, records the screen or reads all that is copied.
    pub listeners: bool,
    /// Which tools let someone else control this machine.
    pub control: bool,
    /// Who keeps the processor busy, as a miner does.
    pub work: bool,
    /// The first run of a downloaded program.
    pub downloads: bool,
}

/// The running source. Stop it with [`EventLog::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct EventLog {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl EventLog {
    /// Starts reading from a new thread, from the places in `store`, and looks at what is `wanted` besides.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(store: Store, wanted: Wanted, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let pairs = Pairs::default();
        let follower = Follower {
            places: Places::load(&store),
            asks: Asks {
                parent: std::process::id(),
                list: wanted.homes.then(|| store.path(homes::LIST)),
                trace: wanted.listeners.then(|| store.path(listeners::TRACE)),
                ports: wanted.ports,
                connections: wanted.connections,
                control: wanted.control,
                work: wanted.work,
                downloads: wanted.downloads,
            },
            unwatched: 0,
            ports: wanted
                .ports
                .then(|| ports::Teller::new(store.clone(), sender.clone(), Arc::clone(&stop)))
                .transpose()?,
            ports_looked: false,
            connections: wanted
                .connections
                .then(|| {
                    connect::Teller::new(
                        store.clone(),
                        sender.clone(),
                        Arc::clone(&stop),
                        pairs.clone(),
                    )
                })
                .transpose()?,
            downloads: wanted
                .downloads
                .then(|| downloads::Teller::new(store.clone(), sender.clone()))
                .transpose()?,
            has_listed: false,
            control: wanted
                .control
                .then(|| control::Teller::new(store.clone(), sender.clone()))
                .transpose()?,
            work: wanted
                .work
                .then(|| work::Teller::new(sender.clone()))
                .transpose()?,
            busy: HashSet::new(),
            listeners: wanted
                .listeners
                .then(|| listeners::Teller::new(sender.clone()))
                .transpose()?,
            pairs,
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new(ACTION).map_err(io::Error::other)?,
            out: Forwarder::new(sender, Arc::clone(&stop), move |places: &Places| {
                store.replace(FILE, places.to_string().as_bytes())
            }),
        };
        let thread = thread::Builder::new()
            .name("tw-sensor-eventlog".to_owned())
            .spawn(move || follower.run())?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops reading, waits a moment for the records already queued, and writes the places.
    /// Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the event log thread panicked");
            }
        }
    }
}

impl Drop for EventLog {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// The file that remembers the places.
const FILE: &str = "eventlog";

/// The number of the last record read in each log, `None` before the first run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Places([Option<u64>; LOGS.len()]);

impl std::fmt::Display for Places {
    /// `592841 4802 -`
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, place) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            match place {
                Some(number) => write!(f, "{number}")?,
                None => f.write_str("-")?,
            }
        }
        Ok(())
    }
}

impl Places {
    fn parse(text: &str) -> Option<Self> {
        let mut places = Self::default();
        let mut words = text.split(' ');
        for place in &mut places.0 {
            *place = match words.next() {
                // A log that the version before did not read is at the end, and read from now on.
                Some("-") | None => None,
                Some(word) => Some(number(word)?),
            };
        }
        words.next().is_none().then_some(places)
    }

    fn load(store: &Store) -> Self {
        let places = match store.read(FILE, 256) {
            Ok(None) => return Self::default(),
            Ok(Some(bytes)) => String::from_utf8(bytes)
                .ok()
                .and_then(|text| Self::parse(&text)),
            Err(error) => {
                tracing::error!(path = %store.path(FILE).display(), %error, "cannot read this file");
                None
            }
        };
        places.unwrap_or_else(|| {
            tracing::error!(
                path = %store.path(FILE).display(),
                "this file is damaged: what was logged while tw-sensor was stopped is not read"
            );
            Self::default()
        })
    }
}

/// What the script is asked.
#[derive(Debug, Default)]
struct Asks {
    /// The process whose end is its own.
    parent: u32,
    /// The files that Windows must tell about.
    list: Option<PathBuf>,
    /// Where Windows writes who listens, if it is wanted.
    trace: Option<PathBuf>,
    ports: bool,
    connections: bool,
    control: bool,
    work: bool,
    downloads: bool,
}

/// The script, with where to start and what it is asked. Without its comments: the command that starts a program cannot be longer than 32 KiB.
fn script(places: Places, asks: &Asks) -> String {
    let as_said = |wanted: bool| if wanted { "$true" } else { "$false" };
    let path = |path: &Option<PathBuf>| {
        let path = path.as_deref().map(Path::to_string_lossy);
        path.unwrap_or_default().replace('\'', "''")
    };
    let lines = SCRIPT.lines().map(str::trim);
    let lines: Vec<&str> = lines
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let mut script = lines
        .join("\n")
        .replace("PARENT", &asks.parent.to_string())
        .replace("PORTS", as_said(asks.ports))
        .replace("CONNECTIONS", as_said(asks.connections))
        .replace("LISTENERS", as_said(asks.trace.is_some()))
        .replace("CONTROL", as_said(asks.control || asks.downloads))
        .replace("DOWNLOADS", as_said(asks.downloads))
        .replace("WORK", as_said(asks.work))
        .replace("PICKED", &FIRST_PICKED.to_string())
        .replace("'TRACE", &format!("'{}", path(&asks.trace)))
        .replace("'LIST'", &format!("'{}'", path(&asks.list)));
    for (index, place) in places.0.iter().enumerate() {
        let at = place.map_or_else(|| "-1".to_owned(), |place| place.to_string());
        script = script.replace(&format!("AT{index}"), &at);
    }
    script
}

/// Why reading stopped.
enum Outcome {
    /// The source is stopping.
    Stopped,
    /// The script ended on its own.
    Ended(ExitStatus),
}

struct Follower {
    host: Hostname,
    source: Source,
    action: Action,
    out: Forwarder<Places>,
    places: Places,
    asks: Asks,
    /// How many it could not be asked for, the last time.
    unwatched: u32,
    /// `None` if nobody wants to know who waits on a port.
    ports: Option<ports::Teller>,
    /// Whether the first look of this run is over: the script can start again.
    ports_looked: bool,
    /// `None` if nobody wants to know who goes to other machines.
    connections: Option<connect::Teller>,
    /// `None` if nobody wants to know which tools let someone else control this machine.
    control: Option<control::Teller>,
    /// `None` if nobody wants to know which programs were downloaded.
    downloads: Option<downloads::Teller>,
    /// Whether what ran when the script started was said.
    has_listed: bool,
    /// `None` if nobody wants to know who keeps the processor busy.
    work: Option<work::Teller>,
    /// Those that were told: the script says them again every ten minutes.
    busy: HashSet<(u32, FilePath)>,
    /// `None` if nobody wants to know who listens.
    listeners: Option<listeners::Teller>,
    /// The processes that opened a secret, and those that went out.
    pairs: Pairs,
}

impl Follower {
    fn run(mut self) {
        let (first, longest) = RESTART;
        let mut wait = first;
        while !self.out.stopping() {
            let before = self.places;
            match self.follow() {
                Ok(Outcome::Stopped) => break,
                Ok(Outcome::Ended(status)) => {
                    tracing::warn!(%status, "PowerShell stopped; starting it again");
                }
                Err(error) => {
                    tracing::warn!(%error, "cannot read the event log, NOTHING is watched; trying again");
                }
            }
            // It got somewhere: whatever stopped it is new.
            if self.places != before {
                wait = first;
            }
            self.out.sleep(wait);
            wait = wait.saturating_mul(2).min(longest);
        }
        self.out.finish();
        if let Some(ports) = &mut self.ports {
            ports.finish();
        }
        if let Some(connections) = &mut self.connections {
            connections.finish();
        }
        if let Some(control) = &mut self.control {
            control.save();
        }
    }

    /// Runs the script and forwards what it reads until it ends or the source stops.
    fn follow(&mut self) -> io::Result<Outcome> {
        let mut reader = Reader::spawn(self.places, &self.asks)?;
        tracing::info!("reading the event log");
        let mut heard = Instant::now();
        loop {
            if self.out.stopping() {
                return Ok(Outcome::Stopped);
            }
            match reader.next(TICK) {
                Next::Line(line) => {
                    heard = Instant::now();
                    match said(&line) {
                        Some(Said::Alive) => {}
                        Some(Said::Unwatched(count)) => {
                            // Each half minute: said when it changes. A file or two can be gone since the list was made.
                            if count != self.unwatched {
                                tracing::info!(count, "files that Windows does not watch for us");
                            }
                            self.unwatched = count;
                        }
                        Some(Said::Waits(protocol, on, actor)) => {
                            if !self.tell(protocol, on, actor) {
                                return Ok(Outcome::Stopped);
                            }
                        }
                        Some(Said::Waited) => {
                            self.ports_looked = true;
                            if let Some(ports) = &mut self.ports {
                                ports.first_look_is_over();
                            }
                        }
                        Some(Said::PortsUnreadable) => {
                            tracing::error!("who waits on a port is NOT WATCHED");
                        }
                        Some(Said::Goes(to, actor, program)) => {
                            let told = |ways: &mut connect::Teller| {
                                ways.tell(actor, program, to.ip(), to.port())
                            };
                            if !self.connections.as_mut().is_none_or(told) {
                                return Ok(Outcome::Stopped);
                            }
                        }
                        Some(Said::Opens(actor, file)) => {
                            if !self.opened(&actor, &file) {
                                return Ok(Outcome::Stopped);
                            }
                        }
                        Some(Said::Tells(true)) => {
                            tracing::info!(
                                "the firewall of Windows says who goes to other machines"
                            );
                        }
                        Some(Said::Tells(false)) => {
                            tracing::error!(
                                "who goes to other machines is NOT WATCHED: the firewall of Windows is off, or does not write it"
                            );
                        }
                        Some(Said::Listens(kind, copy, actor, script)) => {
                            if let Some(listeners) = &mut self.listeners {
                                listeners.tell(kind, copy, (actor, script), Instant::now());
                            }
                        }
                        Some(Said::Runs(running)) => self.runs(*running),
                        Some(Said::Reads(worker)) => {
                            if let Some(downloads) = &self.downloads {
                                downloads.starts(*worker, false);
                            }
                        }
                        Some(Said::Works(works)) => {
                            if let Some((work, worker)) = works {
                                self.works(work, worker);
                            }
                        }
                        Some(Said::Ran) => {
                            self.has_listed = true;
                            if let Some(control) = &mut self.control {
                                control.all_was_said();
                            }
                        }
                        Some(Said::Hears) => {
                            tracing::info!(
                                "Windows says who listens to the keyboard, records the screen or reads what is copied"
                            );
                        }
                        Some(Said::Deaf(why)) => {
                            tracing::error!(
                                why = %why.escape_debug(),
                                "who listens to the keyboard, records the screen or reads what is copied is NOT WATCHED"
                            );
                        }
                        Some(Said::Unreadable(log, why)) => {
                            tracing::warn!(why = %why.escape_debug(), "{}", LOGS[log]);
                        }
                        Some(Said::Record(log, at, record)) => {
                            if !self.forward(log, at, record) {
                                return Ok(Outcome::Stopped);
                            }
                        }
                        None => tracing::warn!("PowerShell wrote a line that is not ours; skipped"),
                    }
                }
                Next::TooLong => tracing::warn!("a record was too long; skipped"),
                Next::Nothing if heard.elapsed() > SILENCE => {
                    return Err(io::Error::other("PowerShell does not answer"));
                }
                Next::Nothing => {}
                Next::End => return reader.child.wait().map(Outcome::Ended),
            }
            self.out.look();
            if let Some(ports) = &mut self.ports {
                ports.save();
            }
            if let Some(connections) = &mut self.connections {
                connections.save();
            }
            if let Some(control) = &mut self.control {
                control.tend(Instant::now());
            }
        }
    }

    /// Tells who waits on a port; returns `false` if the source stopped first.
    fn tell(&mut self, protocol: Protocol, on: SocketAddr, actor: Process) -> bool {
        let at_first = !self.ports_looked;
        let told = |ports: &mut ports::Teller| ports.tell(protocol, on, actor, at_first);
        self.ports.as_mut().is_none_or(told)
    }

    /// A process runs: whoever wants to know what it is looks at it.
    fn runs(&mut self, running: Running) {
        let Running {
            worker,
            tool,
            is_miner,
        } = running;
        if let Some(downloads) = &self.downloads {
            // What the script finds when it starts was there before.
            downloads.starts(worker.clone(), !self.has_listed);
        }
        match (tool, &mut self.control) {
            (Some(tool), Some(control)) => {
                let actor = Process {
                    exe: worker.exe,
                    ..worker.actor
                };
                control.runs(tool, actor, Instant::now());
            }
            _ if is_miner => self.works(Work::MiningName, worker),
            _ => {}
        }
    }

    /// Tells once who keeps the processor busy, and each miner.
    fn works(&mut self, work: Work, worker: Worker) {
        let Some(teller) = &self.work else { return };
        let one = (worker.actor.pid, worker.exe.clone());
        if work == Work::Busy && self.busy.contains(&one) {
            return;
        }
        if teller.tell(worker, work) && work == Work::Busy {
            if self.busy.len() >= MOST_BUSY {
                self.busy.clear();
            }
            self.busy.insert(one);
        }
    }

    /// Remembers who opened a secret, and tells that it went out if that was not told; returns `false` if the source stopped first. `tw-core` reads
    /// the record itself (ADR 0047).
    fn opened(&mut self, who: &Process, file: &str) -> bool {
        let Some(connections) = &mut self.connections else {
            return true;
        };
        if secrets::kind_of(file).is_none() {
            return true;
        }
        let untold = self.pairs.opened(who, file, None, Instant::now());
        connections.send(&untold)
    }

    /// Sends a record; returns `false` if the source stopped first.
    fn forward(&mut self, log: usize, at: u64, record: Vec<u8>) -> bool {
        self.places.0[log] = Some(at);
        if record.is_empty() {
            self.out.reached(self.places);
            return true;
        }
        let event = Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Log(LogRecord::truncating(record)),
            container: None,
            caused_by: None,
            seals: Vec::new(),
        };
        self.out.forward(&event, Some(self.places))
    }
}

/// The running script and what it writes. Dropping it ends the script.
struct Reader {
    child: Child,
    /// Where Windows writes who listens, which does not end with it.
    trace: Option<PathBuf>,
    /// `None` once it is being dropped.
    lines: Option<Receiver<Next>>,
    thread: Option<JoinHandle<()>>,
}

impl Reader {
    fn spawn(places: Places, asks: &Asks) -> io::Result<Self> {
        let mut child = tools::powershell(&script(places, asks))
            .stdout(Stdio::piped())
            .spawn()?;
        let output = child.stdout.take();
        let (sender, lines) = sync_channel(AHEAD);
        // Made first: dropping it ends the script whatever happens next.
        let mut reader = Self {
            child,
            trace: asks.trace.clone(),
            lines: Some(lines),
            thread: None,
        };
        let mut output = output.ok_or_else(|| io::Error::other("the script has no output"))?;
        let thread = thread::Builder::new()
            .name("tw-sensor-powershell".to_owned())
            .spawn(move || pump(&mut output, &sender))?;
        reader.thread = Some(thread);
        Ok(reader)
    }

    /// The next line, waiting for it at most `wait`.
    fn next(&self, wait: Duration) -> Next {
        match self.lines.as_ref().map(|lines| lines.recv_timeout(wait)) {
            Some(Ok(next)) => next,
            Some(Err(RecvTimeoutError::Timeout)) => Next::Nothing,
            Some(Err(RecvTimeoutError::Disconnected)) | None => Next::End,
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        // Fails only if it already exited.
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(trace) = &self.trace {
            listeners::end_traces(trace);
        }
        // The thread may be waiting for room.
        self.lines = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Hands over the lines of `output` until it ends, or nobody wants them.
fn pump(output: &mut impl io::Read, sender: &SyncSender<Next>) {
    let mut lines = Lines::default();
    let mut chunk = vec![0_u8; CHUNK];
    loop {
        match output.read(&mut chunk) {
            Ok(0) => return,
            Ok(len) => lines.push(&chunk[..len]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
        while let Some(next) = lines.next() {
            if sender.send(next).is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_kept_as_they_are() {
        for text in ["592841 4802 - -", "- - - -", "0 0 9223372036854775807 7"] {
            assert_eq!(Places::parse(text).unwrap().to_string(), text);
        }
        // As the version before wrote them, with one log less.
        let older = Places::parse("592841 4802 -").unwrap();
        assert_eq!(older.to_string(), "592841 4802 - -");
        for bad in [
            "",
            "1 2 3 4 5",
            "1  2 3",
            "a 2 3",
            "1 2 9223372036854775808",
            "-1 2 3",
        ] {
            assert_eq!(Places::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_script_can_be_given_as_an_argument() {
        // The command line is read twice, and only this quote survives the first time.
        assert!(!SCRIPT.contains('"') && SCRIPT.is_ascii());
        let asks = Asks {
            list: Some(PathBuf::from(r"C:\it's\watched")),
            trace: Some(PathBuf::from(r"C:\it's\trace")),
            ports: true,
            connections: true,
            control: true,
            work: true,
            downloads: true,
            parent: 7,
        };
        let script = script(Places([Some(12), None, Some(3), Some(4)]), &asks);
        for at in [
            "At = [long]12 ",
            "At = [long]-1 ",
            "At = [long]3 ",
            "At = [long]4 ",
        ] {
            assert!(script.contains(at), "{at}");
        }
        assert!(script.contains(r"$list = 'C:\it''s\watched'"));
        assert!(script.contains(r"$file = 'C:\it''s\trace-' + $new + '.etl'"));
        assert!(!script.contains("\n#"));
        for word in [
            "PARENT",
            "AT0",
            "AT3",
            "PORTS",
            "PICKED",
            "CONNECTIONS",
            "LISTENERS",
            "CONTROL",
            "WORK",
            "'TRACE",
        ] {
            assert!(!script.contains(word), "{word}");
        }
        // Windows takes at most 32767 characters.
        assert!(script.len() < 24_000);
    }

    #[test]
    fn the_real_log_is_read_from_a_place_and_in_order() {
        // As an administrator only: the machine that tests is one.
        let asks = Asks {
            parent: std::process::id(),
            ..Asks::default()
        };
        let first = Reader::spawn(Places::default(), &asks).unwrap();
        let next = |reader: &Reader| loop {
            match reader.next(Duration::from_secs(60)) {
                Next::Line(line) => {
                    if let Said::Record(log, at, record) = said(&line).unwrap() {
                        return (log, at, record);
                    }
                }
                other => panic!("{other:?}"),
            }
        };
        let (log, end, record) = next(&first);
        assert_eq!((log, record.len()), (0, 0), "the end of the Security log");
        drop(first);
        let places = Places([Some(end.saturating_sub(5000)), None, None, None]);
        let back = Reader::spawn(places, &asks).unwrap();
        let mut last = end.saturating_sub(5000);
        for _ in 0..20 {
            let (log, at, record) = next(&back);
            if log != 0 {
                break;
            }
            assert!(at > last && record.starts_with(b"<Event "), "{at} {last}");
            last = at;
        }
        assert!(last > end.saturating_sub(5000));
    }

    #[test]
    fn windows_says_who_listens_until_the_script_ends() {
        let dir = tempfile::tempdir().unwrap();
        let asks = Asks {
            parent: std::process::id(),
            trace: Some(dir.path().join("trace")),
            ..Asks::default()
        };
        let reader = Reader::spawn(Places::default(), &asks).unwrap();
        loop {
            match reader.next(Duration::from_secs(60)) {
                Next::Line(line) => match said(&line).unwrap() {
                    Said::Hears => break,
                    Said::Deaf(why) => panic!("{why}"),
                    _ => {}
                },
                other => panic!("{other:?}"),
            }
        }
        let ask = |name: &str| tools::run(tools::command("logman").args(["query", name, "-ets"]));
        assert!(ask("TracewardenTrace1").is_ok());
        assert!(dir.path().join("trace-1.etl").exists());
        drop(reader);
        assert!(ask("TracewardenTrace1").is_err());
        assert!(!dir.path().join("trace-1.etl").exists());
    }

    #[test]
    fn a_port_that_opens_is_said_with_its_program() {
        let asks = Asks {
            parent: std::process::id(),
            ports: true,
            ..Asks::default()
        };
        let reader = Reader::spawn(Places::default(), &asks).unwrap();
        let next = || loop {
            match reader.next(Duration::from_secs(60)) {
                Next::Line(line) => match said(&line).unwrap() {
                    said @ (Said::Waits(..) | Said::Waited) => return said,
                    Said::PortsUnreadable => panic!("unreadable"),
                    _ => {}
                },
                other => panic!("{other:?}"),
            }
        };
        let mut before = 0;
        while let Said::Waits(_, on, actor) = next() {
            // Windows itself always waits for those who share its files.
            assert!(
                on.port() != 445 || actor.exe.as_str() == "System",
                "{on} {actor:?}"
            );
            before += 1;
        }
        assert!(before > 5, "Windows itself waits on some: {before}");
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let here = socket.local_addr().unwrap();
        loop {
            if let Said::Waits(Protocol::Tcp, on, actor) = next() {
                if on == here {
                    assert_eq!(actor.pid, std::process::id());
                    let exe = std::env::current_exe().unwrap();
                    let exe = exe.to_str().unwrap();
                    assert!(actor.exe.as_str().eq_ignore_ascii_case(exe), "{actor:?}");
                    return;
                }
            }
        }
    }
}

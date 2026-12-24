//! The event log of Windows: forwards its records, unread (ADR 0032).
//!
//! One `powershell.exe` runs `read.ps1`, which writes each new record on a line, after the number of its log and its own. `tw-core` reads the record;
//! here, only the two numbers are.
//!
//! The same script says which programs wait on a port, for [`crate::ports`] (ADR 0037).
//!
//! **Nothing is skipped in silence.** The numbers of the last records that left the queue are kept on disk, and reading resumes there. The first run
//! starts at the end of each log. When the queue is full, reading waits: Windows keeps the rest.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tw_os::{accounts, tools};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, Hostname, LogRecord, Process, Protocol, Source,
    Timestamp,
};

use crate::client::EventSender;
use crate::forward::Forwarder;
use crate::homes;
use crate::lines::{CHUNK, Lines, Next};
use crate::ports::{FIRST_PICKED, Teller, UNKNOWN};
use crate::store::Store;

/// The `source` of every event of this module.
pub const SOURCE: &str = "tw-sensor.eventlog";

/// The `action` of every event of this module.
pub const ACTION: &str = "record";

const SCRIPT: &str = include_str!("eventlog/read.ps1");

/// What is not seen when a log cannot be read, in the order of the script.
const LOGS: [&str; 3] = [
    "programs and logins are NOT WATCHED",
    "whether a log is emptied is not watched",
    "what the antivirus does is not watched: Windows Defender is not there",
];

/// Longest wait before looking again at the stop flag and the queue.
const TICK: Duration = Duration::from_millis(100);

/// The script says every five seconds that it is alive. A log of a hundred thousand records takes a while the first time.
const SILENCE: Duration = Duration::from_secs(120);

/// Lines read ahead.
const AHEAD: usize = 64;

/// First and longest wait before running the script again once it stopped.
const RESTART: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(30));

/// The running source. Stop it with [`EventLog::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct EventLog {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl EventLog {
    /// Starts reading from a new thread, from the places in `store`. With `watch_homes`, also asks Windows to tell about the files that
    /// [`crate::homes`] lists there; with `watch_ports`, tells who waits on a port.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(
        store: Store,
        watch_homes: bool,
        watch_ports: bool,
        sender: EventSender,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let follower = Follower {
            places: Places::load(&store),
            list: watch_homes.then(|| store.path(homes::LIST)),
            unwatched: 0,
            ports: watch_ports
                .then(|| Teller::new(store.clone(), sender.clone(), Arc::clone(&stop)))
                .transpose()?,
            ports_looked: false,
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
            *place = match words.next()? {
                "-" => None,
                word => Some(number(word)?),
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

/// The number of a record: the script keeps it in 64 bits with a sign.
fn number(word: &str) -> Option<u64> {
    word.parse()
        .ok()
        .filter(|number| i64::try_from(*number).is_ok())
}

/// What a line of the script says.
#[derive(Debug, PartialEq, Eq)]
enum Said {
    /// That it is there.
    Alive,
    /// How many files Windows could not be asked to watch.
    Unwatched(u32),
    /// That this log cannot be read.
    Unreadable(usize),
    /// This program waits there.
    Waits(Protocol, SocketAddr, Process),
    /// All that waited when the script started was said.
    Waited,
    /// That the ports cannot be read.
    PortsUnreadable,
    /// The record of this log with this number; empty when it is only where the log ends.
    Record(usize, u64, Vec<u8>),
}

fn said(line: &[u8]) -> Option<Said> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line == b"." {
        return Some(Said::Alive);
    }
    if let Some(count) = line.strip_prefix(b"= ") {
        let count = std::str::from_utf8(count).ok()?.parse().ok()?;
        return Some(Said::Unwatched(count));
    }
    if let Some(port) = line.strip_prefix(b"+") {
        return match port {
            b"" => Some(Said::Waited),
            b" !" => Some(Said::PortsUnreadable),
            _ => waits(std::str::from_utf8(port).ok()?.strip_prefix(' ')?),
        };
    }
    let mut parts = line.splitn(3, |byte| *byte == b' ');
    let mut word = || parts.next().and_then(|part| std::str::from_utf8(part).ok());
    let log = word()?.parse().ok().filter(|log| *log < LOGS.len())?;
    match word()? {
        "!" => Some(Said::Unreadable(log)),
        at => Some(Said::Record(
            log,
            number(at)?,
            parts.next().unwrap_or_default().to_vec(),
        )),
    }
}

/// `tcp 0.0.0.0 8765 4242 S-1-5-21-…-1001 C:\Program Files\x.exe`: the program is last, as it can have spaces.
fn waits(line: &str) -> Option<Said> {
    let mut parts = line.splitn(6, ' ');
    let protocol = match parts.next()? {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        _ => return None,
    };
    let on = SocketAddr::new(parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
    let pid = parts.next()?.parse().ok()?;
    // Nobody is known: neither is the account.
    let uid = accounts::number(parts.next()?).unwrap_or_default();
    // A path too long to be told must not hide the port.
    let exe = FilePath::new(parts.next()?)
        .or_else(|_| FilePath::new(UNKNOWN))
        .ok()?;
    let actor = Process {
        pid,
        ppid: None,
        uid,
        exe,
    };
    Some(Said::Waits(protocol, on, actor))
}

/// The script, with where to start, and the list of the files to watch.
fn script(places: Places, list: Option<&Path>, ports: bool) -> String {
    let list = list.map(|list| list.to_string_lossy().replace('\'', "''"));
    let mut script = SCRIPT
        .replace("PARENT", &std::process::id().to_string())
        .replace("PORTS", if ports { "$true" } else { "$false" })
        .replace("PICKED", &FIRST_PICKED.to_string())
        .replace("'LIST'", &format!("'{}'", list.unwrap_or_default()));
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
    /// The files that Windows must tell about.
    list: Option<PathBuf>,
    /// How many it could not be asked for, the last time.
    unwatched: u32,
    /// `None` if nobody wants to know who waits on a port.
    ports: Option<Teller>,
    /// Whether the first look of this run is over: the script can start again.
    ports_looked: bool,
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
    }

    /// Runs the script and forwards what it reads until it ends or the source stops.
    fn follow(&mut self) -> io::Result<Outcome> {
        let mut reader = Reader::spawn(self.places, self.list.as_deref(), self.ports.is_some())?;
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
                        Some(Said::Unreadable(log)) => {
                            tracing::warn!("{}", LOGS[log]);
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
        }
    }

    /// Tells who waits on a port; returns `false` if the source stopped first.
    fn tell(&mut self, protocol: Protocol, on: SocketAddr, actor: Process) -> bool {
        let at_first = !self.ports_looked;
        let told = |ports: &mut Teller| ports.tell(protocol, on, actor, at_first);
        self.ports.as_mut().is_none_or(told)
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
        };
        self.out.forward(&event, Some(self.places))
    }
}

/// The running script and what it writes. Dropping it ends the script.
struct Reader {
    child: Child,
    /// `None` once it is being dropped.
    lines: Option<Receiver<Next>>,
    thread: Option<JoinHandle<()>>,
}

impl Reader {
    fn spawn(places: Places, list: Option<&Path>, ports: bool) -> io::Result<Self> {
        let mut child = tools::command(r"WindowsPowerShell\v1.0\powershell")
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
            .arg(script(places, list, ports))
            // Nothing in it can change what the script does.
            .env_clear()
            .env("SystemRoot", r"C:\Windows")
            .stdout(Stdio::piped())
            .spawn()?;
        let output = child.stdout.take();
        let (sender, lines) = sync_channel(AHEAD);
        // Made first: dropping it ends the script whatever happens next.
        let mut reader = Self {
            child,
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
        for text in ["592841 4802 -", "- - -", "0 0 9223372036854775807"] {
            assert_eq!(Places::parse(text).unwrap().to_string(), text);
        }
        for bad in [
            "",
            "1 2",
            "1 2 3 4",
            "1  2 3",
            "a 2 3",
            "1 2 9223372036854775808",
            "-1 2 3",
        ] {
            assert_eq!(Places::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_line_says_one_thing() {
        assert_eq!(said(b"."), Some(Said::Alive));
        assert_eq!(said(b"= 3"), Some(Said::Unwatched(3)));
        assert_eq!(said(b"2 !"), Some(Said::Unreadable(2)));
        assert_eq!(said(b"1 42 "), Some(Said::Record(1, 42, Vec::new())));
        let record = b"0 7 <Event a='b c'> </Event>";
        let found = Said::Record(0, 7, b"<Event a='b c'> </Event>".to_vec());
        assert_eq!(said(record), Some(found));
        for bad in [&b""[..], b"3 7 x", b"0", b"0 -7 x", b"x 7 x", b"0 \xff x"] {
            assert_eq!(said(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn who_waits_is_read_and_a_program_can_have_spaces() {
        let line = r"+ tcp :: 8765 4242 S-1-5-21-1-2-3-1001 C:\Program Files\x y.exe";
        let Some(Said::Waits(Protocol::Tcp, on, actor)) = said(line.as_bytes()) else {
            panic!("{:?}", said(line.as_bytes()));
        };
        assert_eq!((on.to_string().as_str(), actor.pid), ("[::]:8765", 4242));
        assert_eq!(actor.uid, 1001);
        assert_eq!(actor.exe.as_str(), r"C:\Program Files\x y.exe");
        let nobody = said(b"+ udp 0.0.0.0 53 0 - unknown");
        assert!(matches!(nobody, Some(Said::Waits(_, _, actor)) if actor.uid == 0));
        assert_eq!(said(b"+\r"), Some(Said::Waited));
        assert_eq!(said(b"+ !"), Some(Said::PortsUnreadable));
        for bad in [
            "+ tcp 0.0.0.0 99999 1 - x",
            "+ icmp :: 1 1 - x",
            "+ tcp :: 1 1 -",
            "+x",
        ] {
            assert_eq!(said(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn the_script_can_be_given_as_an_argument() {
        // The command line is read twice, and only this quote survives the first time.
        assert!(!SCRIPT.contains('"') && SCRIPT.is_ascii());
        let script = script(
            Places([Some(12), None, Some(3)]),
            Some(Path::new(r"C:\it's\watched")),
            true,
        );
        for at in ["At = [long]12 ", "At = [long]-1 ", "At = [long]3 "] {
            assert!(script.contains(at), "{at}");
        }
        assert!(script.contains(r"$list = 'C:\it''s\watched'"));
        for word in ["PARENT", "AT0", "PORTS", "PICKED"] {
            assert!(!script.contains(word), "{word}");
        }
        // Windows takes at most 32767 characters.
        assert!(script.len() < 16_000);
    }

    #[test]
    fn the_real_log_is_read_from_a_place_and_in_order() {
        // As an administrator only: the machine that tests is one.
        let first = Reader::spawn(Places::default(), None, false).unwrap();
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
        let back = Reader::spawn(
            Places([Some(end.saturating_sub(5000)), None, None]),
            None,
            false,
        )
        .unwrap();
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
    fn a_port_that_opens_is_said_with_its_program() {
        let reader = Reader::spawn(Places::default(), None, true).unwrap();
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

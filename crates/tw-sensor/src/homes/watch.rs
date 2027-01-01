//! Looks for the homes and what is in them, and follows their files.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs::{self, File, Metadata};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher as _};
use tw_os::registry::Hive;
use tw_os::{accounts, secrets};
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Secret, Source, Target,
    Timestamp,
};

use super::witness;
use crate::arrivals::Arrivals;
use crate::client::EventSender;
use crate::noise;
use crate::reserve::Reserves;
use crate::skills;
use crate::store::Store;

/// The `source` of every event of this module.
const SOURCE: &str = "windows.writes";

/// The `action` of every event of this module.
const ACTION: &str = "write";

/// A program whose path is not known: `tw-core` looks for it.
const UNKNOWN: &str = "unknown";

/// The list for the script that reads the event log, in the directory of the state.
pub(crate) const LIST: &str = "watched";

/// Time between two looks at what there is in the homes.
const LOOK_INTERVAL: Duration = Duration::from_secs(30);

/// Time between two searches for witnesses, which go through the folders.
const WITNESS_INTERVAL: Duration = Duration::from_secs(600);

/// How long after a change a file is read: whoever writes it has finished, and the event log has said who it is.
const DELAY: Duration = Duration::from_secs(2);

/// Longest wait before looking at whether to stop.
const TICK: Duration = Duration::from_millis(250);

/// Most files that wait to be read.
const MOST_WAITING: usize = 20_000;

/// Least time between two warnings about files that were missed.
const WARN_INTERVAL: Duration = Duration::from_secs(60);

/// Most secrets watched for one user: past that, someone is filling a folder.
const MOST_SECRETS: usize = 1024;

/// Where programs that start with a session are, in a home and for everyone.
const STARTUP: &str = r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";
const STARTUP_OF_ALL: &str = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp";

/// The running source. Stop it with [`Homes::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct Homes {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Homes {
    /// Starts to look, from a new thread. The list goes in `store`. What matters as soon as it is written is given to `arrivals`.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(store: Store, arrivals: Arrivals, sender: EventSender) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let (heard, changes) = channel();
        let watcher = notify::recommended_watcher(move |change| {
            // Nobody listens any more when the source stops.
            let _ = heard.send(change);
        })
        .map_err(io::Error::other)?;
        let looker = Looker {
            host: crate::host::this_host().map_err(io::Error::other)?,
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            action: Action::new(ACTION).map_err(io::Error::other)?,
            unknown: FilePath::new(UNKNOWN).map_err(io::Error::other)?,
            store,
            sender,
            watcher,
            watched: BTreeMap::new(),
            homes: Vec::new(),
            witnesses: BTreeSet::new(),
            called: Called::new(),
            searched: None,
            list: String::new(),
            waiting: HashMap::new(),
            reserves: Reserves::default(),
            arrivals,
            warned: None,
        };
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("tw-sensor-homes".to_owned())
            .spawn(move || looker.run(&changes, &stopping))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stops looking. Call it before the client stops.
    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("the homes thread panicked");
            }
        }
    }
}

impl Drop for Homes {
    fn drop(&mut self) {
        self.shut_down();
    }
}

/// The home of someone, and the number of its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Home {
    path: PathBuf,
    uid: u32,
}

/// The home of each person of this machine, with the number of its owner. None if Windows does not say.
#[must_use]
pub fn of_people() -> Vec<(PathBuf, u32)> {
    let homes = homes().unwrap_or_default().into_iter();
    homes.map(|home| (home.path, home.uid)).collect()
}

/// The homes of the people of this machine, as Windows knows them.
fn homes() -> io::Result<Vec<Home>> {
    const LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let sids = Hive::Machine.keys(LIST)?.unwrap_or_default();
    let mut homes = Vec::new();
    for sid in sids {
        // Accounts of the machine or of a domain, then of Microsoft Entra. Not those of services.
        if !sid.starts_with("S-1-5-21-") && !sid.starts_with("S-1-12-1-") {
            continue;
        }
        let path = Hive::Machine.text(&format!(r"{LIST}\{sid}"), "ProfileImagePath")?;
        if let (Some(path), Some(uid)) = (path, accounts::number(&sid)) {
            let path = PathBuf::from(path);
            if path.is_dir() {
                homes.push(Home { path, uid });
            }
        }
    }
    Ok(homes)
}

struct Looker {
    host: Hostname,
    source: Source,
    action: Action,
    unknown: FilePath,
    store: Store,
    sender: EventSender,
    watcher: RecommendedWatcher,
    /// The folders that are followed, and when each was made: another one can take its name.
    watched: BTreeMap<PathBuf, Option<SystemTime>>,
    homes: Vec<Home>,
    witnesses: BTreeSet<PathBuf>,
    called: Called,
    /// When witnesses were last searched for.
    searched: Option<Instant>,
    /// The list as it was last written.
    list: String,
    /// The files that changed, and when to read each.
    waiting: HashMap<PathBuf, Instant>,
    reserves: Reserves,
    arrivals: Arrivals,
    /// When it was last said that some were missed.
    warned: Option<Instant>,
}

impl Looker {
    fn run(mut self, changes: &Receiver<notify::Result<notify::Event>>, stop: &AtomicBool) {
        self.witnesses = witnesses_of(&self.store);
        let mut looked: Option<Instant> = None;
        while !stop.load(Ordering::SeqCst) {
            if looked.is_none_or(|last| last.elapsed() >= LOOK_INTERVAL) {
                self.look();
                looked = Some(Instant::now());
            }
            match changes.recv_timeout(TICK) {
                Ok(change) => {
                    self.hear(change);
                    // All that is there already, but not for ever.
                    for change in changes.try_iter().take(MOST_WAITING) {
                        self.hear(change);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.read_those_due();
        }
    }

    /// Finds what there is to watch.
    fn look(&mut self) {
        match homes() {
            Ok(homes) => {
                if homes != self.homes {
                    tracing::info!(homes = homes.len(), "watching the homes");
                }
                self.homes = homes;
            }
            Err(error) => {
                tracing::error!(%error, "cannot find the homes: passwords and files that are encrypted may be NOT WATCHED");
            }
        }
        self.follow();
        if self
            .searched
            .is_none_or(|last| last.elapsed() >= WITNESS_INTERVAL)
        {
            self.searched = Some(Instant::now());
            let homes = self.homes.iter();
            let chosen = homes.flat_map(|home| {
                let of_home = |path: &&PathBuf| path.starts_with(&home.path);
                let kept = self.witnesses.iter().filter(of_home).cloned().collect();
                witness::choose(&home.path, &kept)
            });
            self.witnesses = chosen.collect();
        }
        self.write_list();
    }

    /// Follows the folders of each home, but for those of programs.
    fn follow(&mut self) {
        let mut there = BTreeMap::new();
        for home in &self.homes {
            for entry in fs::read_dir(&home.path).into_iter().flatten().flatten() {
                let Ok(meta) = entry.metadata() else { continue };
                // A link is not a folder: what it leads to is followed where it is.
                if meta.is_dir() && !witness::is_left_out(&entry.file_name().to_string_lossy()) {
                    there.insert(entry.path(), meta.created().ok());
                }
            }
            // Those of assistants and of packages are among the folders that are left out.
            if self.arrivals.skills.is_some() || self.arrivals.packages.is_some() {
                let places = tw_os::skills::places(&home.path);
                for place in places.chain(tw_os::packages::places(&home.path)) {
                    if let Some(meta) = fs::symlink_metadata(&place).ok().filter(Metadata::is_dir) {
                        there.insert(place, meta.created().ok());
                    }
                }
            }
        }
        // What is there at the start is looked at by the source of the skills.
        let is_first = self.watched.is_empty();
        let gone: Vec<PathBuf> = self
            .watched
            .iter()
            .filter(|(path, made)| there.get(*path) != Some(*made))
            .map(|(path, _)| path.clone())
            .collect();
        for path in gone {
            // It may have stopped by itself.
            let _ = self.watcher.unwatch(&path);
            self.watched.remove(&path);
        }
        for (path, made) in there {
            if self.watched.contains_key(&path) {
                continue;
            }
            match self.watcher.watch(&path, RecursiveMode::Recursive) {
                Ok(()) => {
                    // The first skill of an assistant comes with its folder, and those of a project with it, before we follow it.
                    if !is_first {
                        self.skills_in(&path);
                    }
                    self.watched.insert(path, made);
                }
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "files encrypted there are not seen");
                }
            }
        }
    }

    /// Hands over the skills that are in a folder that we did not follow.
    fn skills_in(&self, folder: &Path) {
        if self.arrivals.skills.is_none() {
            return;
        }
        /// Most skills that come at once.
        const MOST: usize = 50;
        for skill in tw_os::skills::in_folder(folder, MOST) {
            let text = skill.join(tw_os::skills::TEXT);
            if skills::Teller::wants(&text) {
                self.arrival(text);
            }
        }
    }

    /// A skill or a package arrived: its file was written at `path`. Windows does not say by whom.
    fn arrival(&self, path: PathBuf) {
        let home = self.homes.iter().find(|home| path.starts_with(&home.path));
        if let Some(home) = home {
            let actor = Process {
                pid: 0,
                ppid: None,
                uid: home.uid,
                exe: self.unknown.clone(),
            };
            self.arrivals.tell(path, actor, None);
        }
    }

    /// Writes the files that Windows must tell about, if they changed: `R` for whoever reads one, `W` for whoever changes one, `S` for whoever adds to
    /// the folder.
    fn write_list(&mut self) {
        let mut list = String::new();
        let mut add = |how: char, path: &Path| {
            // One with a character that cannot be written is left out.
            if let Some(path) = path.to_str().filter(|path| !path.contains(['\r', '\n'])) {
                // Writing to a `String` cannot fail.
                let _ = writeln!(list, "{how} {path}");
            }
        };
        for home in &self.homes {
            for secret in secrets_of(&home.path) {
                add('R', &secret);
            }
            for decoy in decoys_of(&home.path, &mut self.called) {
                add('R', &decoy);
            }
            let startup = home.path.join(STARTUP);
            if startup.is_dir() {
                add('S', &startup);
            }
        }
        if Path::new(STARTUP_OF_ALL).is_dir() {
            add('S', Path::new(STARTUP_OF_ALL));
        }
        for witness in &self.witnesses {
            add('W', witness);
        }
        if list == self.list {
            return;
        }
        match self.store.replace(LIST, list.as_bytes()) {
            Ok(()) => self.list = list,
            Err(error) => {
                tracing::error!(%error, "cannot write which files to watch: who opens passwords is NOT WATCHED");
            }
        }
    }

    fn hear(&mut self, change: notify::Result<notify::Event>) {
        let change = match change {
            Ok(change) if change.need_rescan() => return self.warn(),
            Ok(change) => change,
            // A folder that was removed, for one. The next look finds what there is.
            Err(error) => {
                tracing::debug!(%error, "a folder is not followed any more");
                return;
            }
        };
        if !matches!(change.kind, EventKind::Create(_) | EventKind::Modify(_)) {
            return;
        }
        let due = Instant::now() + DELAY;
        for path in change.paths {
            if self.arrivals.want(&path) {
                self.arrival(path);
                continue;
            }
            let promises = path
                .file_name()
                .is_some_and(|name| noise::has_a_promise(&name.to_string_lossy()));
            if !promises {
                continue;
            }
            if self.waiting.len() >= MOST_WAITING {
                return self.warn();
            }
            // From the first change: a file that is written without an end is read all the same.
            self.waiting.entry(path).or_insert(due);
        }
    }

    fn read_those_due(&mut self) {
        let now = Instant::now();
        let is_due = |(path, due): (&PathBuf, &Instant)| (*due <= now).then(|| path.clone());
        let due: Vec<PathBuf> = self.waiting.iter().filter_map(is_due).collect();
        for path in due {
            self.waiting.remove(&path);
            if is_scrambled(&path) {
                self.tell(&path);
            }
        }
    }

    fn tell(&mut self, path: &Path) {
        let Some(home) = self.homes.iter().find(|home| path.starts_with(&home.path)) else {
            return;
        };
        let uid = home.uid;
        // Those are the proof of who does it (ADR 0035), and there are few.
        if !self.is_witness(path) && !self.reserves.take(uid) {
            return;
        }
        let Ok(path) = FilePath::new(path.to_string_lossy()) else {
            return;
        };
        self.sender.send(&Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            body: Body::Act {
                actor: Process {
                    pid: 0,
                    ppid: None,
                    uid,
                    exe: self.unknown.clone(),
                },
                target: Target::File(FileTarget {
                    path,
                    secret: None,
                    scrambled: true,
                    script: None,
                    assistant: None,
                }),
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        });
    }

    /// Whether it is a witness, or was: ransomware adds to the name.
    fn is_witness(&self, path: &Path) -> bool {
        let mut path = path.to_owned();
        loop {
            if self.witnesses.contains(&path) {
                return true;
            }
            if path.extension().is_none() {
                return false;
            }
            path.set_extension("");
        }
    }

    fn warn(&mut self) {
        if self
            .warned
            .is_none_or(|last| last.elapsed() >= WARN_INTERVAL)
        {
            self.warned = Some(Instant::now());
            tracing::warn!("files change faster than they can be looked at: some were not");
        }
    }
}

/// The witnesses of the last run: they stay the same, so that Windows is asked for few others.
fn witnesses_of(store: &Store) -> BTreeSet<PathBuf> {
    /// A few hundred paths for each user.
    const MOST: usize = 4 * 1024 * 1024;
    let list = store.read(LIST, MOST).ok().flatten().unwrap_or_default();
    String::from_utf8_lossy(&list)
        .lines()
        .filter_map(|line| line.strip_prefix("W ").map(PathBuf::from))
        .collect()
}

/// The secrets that are in `home` now.
fn secrets_of(home: &Path) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    // The name is not enough for a decoy: see `decoys_of`.
    for place in secrets::places().filter(|place| place.secret != Secret::Decoy) {
        for folder in expand(home, place.folder) {
            for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
                if found.len() >= MOST_SECRETS {
                    return found;
                }
                let is_file = entry.metadata().is_ok_and(|meta| meta.is_file());
                if is_file && place.has(&entry.file_name().to_string_lossy()) {
                    found.insert(entry.path());
                }
            }
        }
    }
    found
}

/// The files that have the name of a decoy: when each was last changed, its size, and whether it is one. They are read again only when they change: reading
/// one is told to us as well.
type Called = BTreeMap<PathBuf, (Option<SystemTime>, u64, bool)>;

/// The decoys that are in `home` now (ADR 0056).
fn decoys_of(home: &Path, called: &mut Called) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for folder in expand(home, "").into_iter().chain(expand(home, "*")) {
        for name in secrets::DECOYS {
            let path = folder.join(name);
            let Some(meta) = fs::symlink_metadata(&path).ok().filter(is_small) else {
                called.remove(&path);
                continue;
            };
            let stamp = (meta.modified().ok(), meta.len());
            let known = called
                .get(&path)
                .filter(|(changed, size, _)| (*changed, *size) == stamp);
            let is_one = known.map_or_else(|| has_the_mark(&path), |(_, _, is_one)| *is_one);
            called.insert(path.clone(), (stamp.0, stamp.1, is_one));
            if is_one {
                found.push(path);
            }
        }
    }
    found
}

/// Whether it may be a decoy, and can be read without fetching it from a cloud.
fn is_small(meta: &Metadata) -> bool {
    meta.is_file() && meta.len() <= tw_deception::MOST_BYTES && witness::is_here(meta)
}

fn has_the_mark(path: &Path) -> bool {
    let read = || -> io::Result<bool> {
        let mut content = Vec::new();
        File::open(path)?
            .take(tw_deception::MOST_BYTES)
            .read_to_end(&mut content)?;
        Ok(tw_deception::is_decoy(&content))
    };
    read().unwrap_or(false)
}

/// The folders that `pattern` stands for in `home`. None is behind a link, which could lead anywhere.
fn expand(home: &Path, pattern: &str) -> Vec<PathBuf> {
    /// Most folders followed at one `*`, or at what stands for some extensions.
    const MOST: usize = 64;
    let is_folder = |path: &PathBuf| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir());
    let mut folders = vec![home.to_owned()];
    for part in pattern.split('\\').filter(|part| !part.is_empty()) {
        folders = if secrets::is_several(part) {
            let inside = |folder: &PathBuf| fs::read_dir(folder).into_iter().flatten().flatten();
            let all = folders.iter().flat_map(inside).filter(|entry| {
                let name = entry.file_name();
                secrets::stands_for(part, &name.to_string_lossy())
            });
            all.map(|entry| entry.path())
                .filter(is_folder)
                .take(MOST)
                .collect()
        } else {
            let all = folders.iter().map(|folder| folder.join(part));
            all.filter(is_folder).collect()
        };
    }
    folders
}

fn is_scrambled(path: &Path) -> bool {
    let read = || -> io::Result<bool> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.len() < noise::LEAST as u64 || !witness::is_here(&meta) {
            return Ok(false);
        }
        let mut start = Vec::with_capacity(noise::START);
        File::open(path)?
            .take(noise::START as u64)
            .read_to_end(&mut start)?;
        Ok(noise::is_scrambled(&start))
    };
    // Gone, or held by whoever writes it: there will be another change.
    read().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use tw_deception::Wording;

    use super::*;

    #[test]
    fn decoys_are_known_by_what_is_in_them() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        fs::create_dir(home.join("Documents")).unwrap();
        fs::write(home.join("passwords.txt"), "gmail: hunter2").unwrap();
        let mut called = Called::new();
        assert!(decoys_of(home, &mut called).is_empty());
        let _ = tw_deception::put(home, Wording::English);
        let found = decoys_of(home, &mut called);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(!found.contains(&home.join("passwords.txt")));
        assert_eq!(decoys_of(home, &mut called), found);
        // They are no secrets of the owner.
        assert!(secrets_of(home).is_empty());
        // Written in, it is not one any more.
        fs::write(home.join(r"Documents\passwords.txt"), "gmail: azerty").unwrap();
        assert_eq!(decoys_of(home, &mut called).len(), 2);
        let _ = tw_deception::remove(home);
        assert!(decoys_of(home, &mut called).is_empty());
        assert_eq!(called.len(), 2);
    }

    #[test]
    fn the_homes_of_people_are_found() {
        let homes = homes().unwrap();
        let ours = PathBuf::from(std::env::var_os("USERPROFILE").unwrap());
        assert!(homes.iter().any(|home| home.path == ours), "{homes:?}");
        assert!(homes.iter().all(|home| home.uid >= 500), "{homes:?}");
    }

    #[test]
    fn the_secrets_of_a_home_are_found() {
        let home = tempfile::tempdir().unwrap();
        for file in [
            r".ssh\id_rsa",
            r".ssh\id_rsa.pub",
            r"AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"AppData\Roaming\Mozilla\Firefox\Profiles\x.default\key4.db",
            r"Documents\.npmrc",
            ".npmrc",
        ] {
            let path = home.path().join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "x").unwrap();
        }
        let found = secrets_of(home.path());
        let names: Vec<_> = found
            .iter()
            .map(|path| path.strip_prefix(home.path()).unwrap().to_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                ".npmrc",
                r".ssh\id_rsa",
                r"AppData\Local\Google\Chrome\User Data\Default\Login Data",
                r"AppData\Roaming\Mozilla\Firefox\Profiles\x.default\key4.db",
            ]
        );
    }
}

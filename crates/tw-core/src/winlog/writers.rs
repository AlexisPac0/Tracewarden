//! Who changed which files lately, as the event log tells it.
//!
//! Windows is asked to watch some files of each user: the witnesses (ADR 0034). When files are turned to noise, whoever changes several witnesses is
//! the one who does it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use tw_os::secrets::split_home;
use tw_schema::Process;

/// Most changes kept. There are a few hundred witnesses for each user.
const MOST: usize = 1024;

/// How long a change says something of the files next to it.
const LATELY: Duration = Duration::from_secs(60);

/// How many witnesses a program changed when it is no accident.
const SEVERAL: usize = 2;

#[derive(Debug)]
struct Change {
    at: Instant,
    /// In lower case, as Windows does not tell capitals apart.
    path: String,
    process: Process,
}

/// The last changes.
#[derive(Debug, Default)]
pub(super) struct Writers(VecDeque<Change>);

impl Writers {
    pub(super) fn add(&mut self, path: &str, process: Process, now: Instant) {
        while self.0.len() >= MOST
            || self
                .0
                .front()
                .is_some_and(|change| now.duration_since(change.at) > LATELY)
        {
            self.0.pop_front();
        }
        self.0.push_back(Change {
            at: now,
            path: path.to_ascii_lowercase(),
            process,
        });
    }

    /// Who wrote `path`, with whether it is certain: whoever changed this very file, or else, most likely, changed the most witnesses of the same home.
    pub(super) fn of(&self, path: &str, now: Instant) -> Option<(&Process, bool)> {
        let path = path.to_ascii_lowercase();
        let lately = || {
            let is_recent = |change: &&Change| now.duration_since(change.at) <= LATELY;
            self.0.iter().rev().filter(is_recent)
        };
        // Ransomware adds to the name: `photo.jpg.locked`.
        let is_same = |change: &&Change| {
            let rest = path.strip_prefix(&change.path);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        };
        if let Some(same) = lately().find(is_same) {
            return Some((&same.process, true));
        }
        let (home, _) = split_home(&path)?;
        let mut changed: HashMap<u32, (HashSet<&str>, &Process)> = HashMap::new();
        for change in lately() {
            if split_home(&change.path).is_some_and(|(of, _)| of == home) {
                let one = changed
                    .entry(change.process.pid)
                    .or_insert_with(|| (HashSet::new(), &change.process));
                one.0.insert(&change.path);
            }
        }
        changed
            .into_values()
            .filter(|(paths, _)| paths.len() >= SEVERAL)
            .max_by_key(|(paths, _)| paths.len())
            .map(|(_, process)| (process, false))
    }
}

#[cfg(test)]
mod tests {
    use tw_schema::FilePath;

    use super::*;

    fn process(pid: u32) -> Process {
        Process {
            pid,
            ppid: None,
            uid: 1001,
            exe: FilePath::new(format!(r"C:\p{pid}.exe")).unwrap(),
        }
    }

    #[test]
    fn whoever_changed_the_file_or_most_of_the_witnesses_did_it() {
        let now = Instant::now();
        let mut writers = Writers::default();
        let who = |writers: &Writers, path: &str, at: Instant| {
            writers
                .of(path, at)
                .map(|(one, certain)| (one.pid, certain))
        };
        writers.add(r"C:\Users\al\Documents\a.docx", process(1), now);
        assert_eq!(
            who(&writers, r"c:\users\al\documents\A.docx", now),
            Some((1, true))
        );
        // One file says nothing of the others.
        assert_eq!(who(&writers, r"C:\Users\al\Pictures\x.jpg", now), None);
        for name in ["b.jpg", "c.jpg", "c.jpg", "d.jpg"] {
            writers.add(&format!(r"C:\Users\al\Pictures\{name}"), process(2), now);
        }
        writers.add(r"C:\Users\al\Documents\b.docx", process(1), now);
        assert_eq!(
            who(&writers, r"C:\Users\al\Pictures\x.jpg.locked", now),
            Some((2, false))
        );
        let locked = r"C:\Users\al\Pictures\b.jpg.id-12.locked";
        assert_eq!(who(&writers, locked, now), Some((2, true)));
        // Of somebody else, or too long ago.
        assert_eq!(who(&writers, r"C:\Users\bo\Pictures\x.jpg", now), None);
        let later = now + LATELY + Duration::from_secs(1);
        assert_eq!(who(&writers, r"C:\Users\al\Pictures\x.jpg", later), None);
        writers.add(r"C:\Users\al\x.txt", process(3), later);
        assert_eq!(writers.0.len(), 1);
    }

    #[test]
    fn a_flood_does_not_fill_the_memory() {
        let now = Instant::now();
        let mut writers = Writers::default();
        for index in 0..5000 {
            writers.add(&format!(r"C:\Users\al\{index}"), process(1), now);
        }
        assert_eq!(writers.0.len(), MOST);
    }
}

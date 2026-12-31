//! Which program opened which file lately, so that it is told once.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long the same program is not told again for the same file: as the sensor of Linux does (ADR 0022).
const QUIET: Duration = Duration::from_secs(600);

/// Most kept. Past it, those that are old are forgotten, then all.
const MOST: usize = 4096;

/// The last openings: the program, the file, and whether it was written.
#[derive(Debug, Default)]
pub(super) struct Openings(HashMap<(String, String, bool), Instant>);

impl Openings {
    /// Forgets all of them: what goes on is told once more.
    pub(super) fn forget(&mut self) {
        self.0.clear();
    }

    /// Whether this one was told already. If not, it is from now on.
    pub(super) fn is_known(
        &mut self,
        program: &str,
        file: &str,
        writes: bool,
        now: Instant,
    ) -> bool {
        let is_recent = |told: &Instant| now.duration_since(*told) < QUIET;
        let key = (
            program.to_ascii_lowercase(),
            file.to_ascii_lowercase(),
            writes,
        );
        if self.0.get(&key).is_some_and(is_recent) {
            return true;
        }
        if self.0.len() >= MOST {
            self.0.retain(|_, told| is_recent(told));
            if self.0.len() >= MOST {
                self.0.clear();
            }
        }
        self.0.insert(key, now);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_opening_is_told_once_in_ten_minutes() {
        let mut openings = Openings::default();
        let now = Instant::now();
        assert!(!openings.is_known("C:\\a.exe", "C:\\x", false, now));
        assert!(openings.is_known("c:\\A.exe", "C:\\X", false, now));
        for (program, file, writes) in [
            ("C:\\b.exe", "C:\\x", false),
            ("C:\\a.exe", "C:\\y", false),
            ("C:\\a.exe", "C:\\x", true),
        ] {
            assert!(!openings.is_known(program, file, writes, now));
        }
        openings.forget();
        assert!(!openings.is_known("C:\\a.exe", "C:\\x", false, now));
        assert!(!openings.is_known("C:\\a.exe", "C:\\x", false, now + QUIET));
        for index in 0..10_000 {
            openings.is_known("C:\\a.exe", &index.to_string(), false, now);
        }
        assert!(openings.0.len() <= MOST);
    }
}

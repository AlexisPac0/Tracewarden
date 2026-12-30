//! What a process started, and since when it is there, on Linux. The kernel only says who the parent of each process is, and forgets it once the parent ended.

use std::collections::HashMap;
use std::fs;

use tw_schema::Timestamp;

/// How many times a second the kernel counts, for programs: the same on every machine we support.
const TICKS: i128 = 100;

const SECOND: i128 = 1_000_000_000;

/// How much later than it was seen a process may seem to have started: the kernel counts in hundredths of a second.
pub const SLACK: i128 = 200_000_000;

/// When the process `pid` started, in nanoseconds of the clock of the machine; `None` if it is gone.
#[must_use]
pub fn started(pid: u32) -> Option<i128> {
    let read = |path: &str| fs::read_to_string(path).ok();
    let age = age(&read(&format!("/proc/{pid}/stat"))?, &read("/proc/uptime")?)?;
    Some(Timestamp::now().as_unix_nanos() - age)
}

/// Whether the process `pid` that was seen at `seen` is still there, and is not another one with its number. One that ended, and that nobody took note of, is not.
#[must_use]
pub fn is_there(pid: u32, seen: Timestamp) -> bool {
    let is_over = || {
        fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
            stat.rsplit_once(") ")
                .is_some_and(|(_, state)| state.starts_with('Z'))
        })
    };
    started(pid).is_some_and(|started| started <= seen.as_unix_nanos() + SLACK) && !is_over()
}

/// The process that started `pid`; `None` if it is gone. It is 1 for what lost its parent.
#[must_use]
pub fn parent(pid: u32) -> Option<u32> {
    parent_in(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// All that comes from `pid` and is there now, what is nearest to it first. It is not in it.
#[must_use]
pub fn below(pid: u32) -> Vec<u32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for entry in entries.flatten() {
        let number = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok());
        if let Some((number, parent)) = number.and_then(|number| Some((number, parent(number)?))) {
            children.entry(parent).or_default().push(number);
        }
    }
    let mut found = children.remove(&pid).unwrap_or_default();
    let mut at = 0;
    // Each is taken out of the map, so nothing is gone through twice, whatever /proc said while it changed.
    while let Some(next) = found.get(at) {
        let more = children.remove(next).unwrap_or_default();
        found.extend(more);
        at += 1;
    }
    found
}

/// How long ago a process started, in nanoseconds, from its `stat` and from how long the machine is up.
fn age(stat: &str, uptime: &str) -> Option<i128> {
    // Its name comes before, in brackets, and may hold anything.
    let (_, fields) = stat.rsplit_once(')')?;
    let started: i128 = fields.split_ascii_whitespace().nth(19)?.parse().ok()?;
    // `12345.67`: hundredths of a second, as many as the ticks.
    let (seconds, hundredths) = uptime.split_ascii_whitespace().next()?.split_once('.')?;
    let up = seconds.parse::<i128>().ok()? * TICKS + hundredths.parse::<i128>().ok()?;
    Some((up - started) * (SECOND / TICKS))
}

/// `42 (name) S 41 …`: the name can hold anything, brackets included.
fn parent_in(stat: &str) -> Option<u32> {
    let (_, fields) = stat.rsplit_once(')')?;
    fields.split_ascii_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn a_name_cannot_pass_for_a_parent() {
        assert_eq!(parent_in("42 (a) b (c) R 1 2) S 41 42 42 0"), Some(41));
        assert_eq!(parent_in("42 (x"), None);
        assert_eq!(parent(u32::MAX), None);
    }

    #[test]
    fn age_is_read_whatever_the_name_of_the_process() {
        let stat = "42 (a) b (c) 1 2) S 1 42 42 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 5000 1000 200 18446744073709551615";
        assert_eq!(age(stat, "60.25 100.00\n"), Some(10_250_000_000));
        assert_eq!(age("42 (x", "60.25 1.0"), None);
        assert_eq!(age(stat, "x"), None);
    }

    #[test]
    fn a_process_that_started_after_is_another_one() {
        let now = Timestamp::now();
        let me = std::process::id();
        assert!(is_there(me, now));
        let before = Timestamp::from_unix_nanos(now.as_unix_nanos() - 3600 * SECOND).unwrap();
        assert!(!is_there(me, before), "this test did not run an hour ago");
        assert!(!is_there(u32::MAX, now));
        // Over, and still in the list until we take note of it.
        let mut over = Command::new("true").spawn().unwrap();
        let start = Instant::now();
        while is_there(over.id(), Timestamp::now()) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "it is still there"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(parent(over.id()).is_some());
        over.wait().unwrap();
    }

    #[test]
    fn what_a_process_started_is_found_down_to_the_last() {
        let me = std::process::id();
        let mut shell = Command::new("sh")
            .args(["-c", "sh -c 'sleep 60; :' & sleep 60; wait"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let top = shell.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut found = below(top);
        // Two shells, and what each waits for.
        while found.len() < 3 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            found = below(top);
        }
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(!found.contains(&top) && below(me).contains(&top));
        assert_eq!(parent(top), Some(me));
        assert!(below(found[2]).is_empty());
        for pid in found {
            let _ = Command::new("kill").arg(pid.to_string()).status();
        }
        let _ = shell.kill();
        let _ = shell.wait();
    }
}

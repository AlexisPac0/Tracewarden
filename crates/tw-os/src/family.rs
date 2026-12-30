//! What a process started, on Linux. The kernel only says who the parent of each process is, and forgets it once the parent ended.

use std::collections::HashMap;
use std::fs;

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

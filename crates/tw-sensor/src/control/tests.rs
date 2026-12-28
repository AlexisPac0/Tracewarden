#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::sync::mpsc::Sender;

use super::*;
use crate::client::{Client, ClientConfig};

/// A teller, whose events go to a queue that nobody empties: they are looked at in what it says of itself.
struct Bench {
    _dir: tempfile::TempDir,
    store: Store,
    client: Client,
}

fn tool(name: &str) -> ToolName {
    ToolName::new(name).unwrap()
}

fn process(pid: u32) -> Process {
    Process {
        pid,
        ppid: Some(1),
        uid: 1000,
        exe: FilePath::new("/x/tool").unwrap(),
    }
}

fn there(places: &[&str], running: &[(&str, u32)]) -> There {
    let place = |name: &&str| (tool(name), FilePath::new("/opt/x").unwrap());
    There {
        places: places.iter().map(place).collect(),
        running: running
            .iter()
            .map(|(name, pid)| (tool(name), process(*pid)))
            .collect(),
    }
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let store = Store::open(&state).unwrap();
        // Nobody listens there.
        let client = Client::start(ClientConfig::new(dir.path().join("none.sock"))).unwrap();
        Self {
            _dir: dir,
            store,
            client,
        }
    }

    fn teller(&self) -> (Teller, Sender<There>) {
        let (mut teller, tell) = self.teller_that_lists();
        teller.all_was_said();
        (teller, tell)
    }

    /// As on Windows, where the script says what runs.
    fn teller_that_lists(&self) -> (Teller, Sender<There>) {
        let (tell, look) = channel();
        let mut teller = Teller::with(self.store.clone(), self.client.sender(), look).unwrap();
        teller.listing = true;
        (teller, tell)
    }

    fn queued(&self) -> u64 {
        self.client.stats().enqueued
    }
}

#[test]
fn the_first_look_is_over_once_the_disk_and_the_list_are_whichever_comes_first() {
    for list_first in [false, true] {
        let bench = Bench::new();
        let now = Instant::now();
        let (mut teller, tell) = bench.teller_that_lists();
        teller.runs(tool("RustDesk"), process(30), now);
        if list_first {
            teller.all_was_said();
        } else {
            tell.send(there(&["TeamViewer"], &[])).unwrap();
        }
        teller.tend(now);
        assert_eq!(bench.queued(), 0, "{list_first}");
        if list_first {
            tell.send(there(&["TeamViewer"], &[])).unwrap();
        } else {
            teller.all_was_said();
        }
        teller.tend(now);
        // Two that were there, and one of them runs.
        assert_eq!(bench.queued(), 3, "{list_first}");
        assert_eq!(teller.known.there.len(), 2);
    }
}

#[test]
fn what_was_there_at_the_first_look_is_known_and_the_rest_is_new() {
    let bench = Bench::new();
    let now = Instant::now();
    let (mut teller, tell) = bench.teller();
    // It starts while we look.
    teller.runs(tool("RustDesk"), process(30), now);
    teller.tend(now);
    assert_eq!(
        bench.queued(),
        0,
        "nothing is said before the end of the look"
    );
    tell.send(there(&["TeamViewer"], &[("AnyDesk", 10), ("AnyDesk", 11)]))
        .unwrap();
    teller.tend(now);
    let known: Vec<&str> = teller.known.there.iter().map(ToolName::as_str).collect();
    assert_eq!(known, ["AnyDesk", "RustDesk", "TeamViewer"]);
    // Three that were found, then the two that run, each once.
    assert_eq!(bench.queued(), 5);
    teller.runs(tool("TeamViewer"), process(12), now);
    teller.runs(tool("TeamViewer"), process(13), now);
    assert_eq!(bench.queued(), 6, "known: once in ten minutes");
    for pid in 20..23 {
        teller.runs(tool("Supremo"), process(pid), now);
    }
    assert_eq!(bench.queued(), 9, "new: each process");
    assert_eq!(teller.told.len(), 4);
}

#[test]
fn a_flood_ends() {
    let bench = Bench::new();
    let now = Instant::now();
    let (mut teller, tell) = bench.teller();
    tell.send(There::default()).unwrap();
    teller.tend(now);
    for pid in 0..200 {
        teller.runs(tool("AnyDesk"), process(pid), now);
    }
    assert_eq!(bench.queued(), u64::from(MOST));
    teller.runs(tool("AnyDesk"), process(1), now + 2 * MINUTE);
    assert_eq!(bench.queued(), u64::from(MOST) + 1);
}

#[test]
fn nothing_is_kept_before_tw_core_has_it_then_only_new_names_are_looked_for() {
    let bench = Bench::new();
    let now = Instant::now();
    let (mut teller, tell) = bench.teller();
    tell.send(there(&["AnyDesk"], &[])).unwrap();
    teller.tend(now);
    assert_eq!(
        load(&bench.store),
        Known::default(),
        "it waits in the queue"
    );
    // As when it left the queue.
    teller.offered = 0;
    teller.tend(now);
    let mut known = load(&bench.store);
    assert!(known.there.contains(&tool("AnyDesk")));
    assert_eq!(known.looked_for.len(), control::names().count());

    // An older version of ours did not know TeamViewer.
    known.looked_for.remove("TeamViewer");
    bench
        .store
        .replace(FILE, &serde_json::to_vec(&known).unwrap())
        .unwrap();
    let before = bench.queued();
    let (mut teller, tell) = bench.teller();
    tell.send(there(&["TeamViewer", "RustDesk"], &[("Supremo", 7)]))
        .unwrap();
    teller.tend(now);
    let there: Vec<&str> = teller.known.there.iter().map(ToolName::as_str).collect();
    assert_eq!(there, ["AnyDesk", "TeamViewer"], "the others came later");
    assert_eq!(bench.queued(), before + 2, "one found, and one that runs");
}

#[test]
fn a_look_that_does_not_end_stops_nothing() {
    let bench = Bench::new();
    let now = Instant::now();
    let (mut teller, _tell) = bench.teller();
    teller.runs(tool("AnyDesk"), process(1), now);
    teller.tend(now + 2 * PATIENCE);
    assert!(teller.known.there.contains(&tool("AnyDesk")), "it ran");
    teller.runs(tool("RustDesk"), process(2), now + 2 * PATIENCE);
    assert_eq!(bench.queued(), 3);
}

#[test]
fn a_damaged_file_is_like_none() {
    let bench = Bench::new();
    for bad in [
        "{",
        "{}",
        r#"{"format":"tw.control/9","looked_for":[],"there":[]}"#,
    ] {
        bench.store.replace(FILE, bad.as_bytes()).unwrap();
        assert_eq!(load(&bench.store), Known::default(), "{bad}");
    }
}

#[cfg(unix)]
#[test]
fn a_tool_is_found_by_the_name_of_a_folder_and_no_link_is_followed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for folder in [
        "etc",
        "usr/bin",
        "opt/teamviewer",
        "opt/google/chrome-remote-desktop",
        "home/al/.config/rustdesk",
        "home/al/.anydesk",
        "var/lib/flatpak/app/com.hoptodesk.HopToDesk",
        "elsewhere/supremo",
    ] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    fs::write(
        root.join("etc/passwd"),
        "al:x:1000:1000::/home/al:/bin/bash\n",
    )
    .unwrap();
    fs::write(root.join("usr/bin/x11vnc"), "").unwrap();
    fs::write(root.join("usr/bin/firefox"), "").unwrap();
    std::os::unix::fs::symlink(root.join("elsewhere"), root.join("home/al/.local")).unwrap();
    let found = there::look(root).places;
    let names: Vec<&str> = found.keys().map(ToolName::as_str).collect();
    assert_eq!(
        names,
        [
            "AnyDesk",
            "Chrome Remote Desktop",
            "HopToDesk",
            "RustDesk",
            "TeamViewer",
            "VNC"
        ]
    );
    let place = &found[&tool("TeamViewer")];
    assert!(place.as_str().ends_with("/opt/teamviewer"));
}

#[cfg(windows)]
#[test]
fn a_tool_is_found_by_the_name_of_a_folder() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for folder in [
        r"Program Files\TeamViewer",
        r"Program Files (x86)\Google\Chrome Remote Desktop",
        r"Program Files (x86)\ScreenConnect Client (1a2b3c4d5e6f7a8b)",
        r"Users\al\AppData\Roaming\AnyDesk",
        r"Users\al\AppData\Local\Programs\Python",
    ] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    let found = there::look(root).places;
    let names: Vec<&str> = found.keys().map(ToolName::as_str).collect();
    assert_eq!(
        names,
        [
            "AnyDesk",
            "Chrome Remote Desktop",
            "ScreenConnect (1a2b3c4d5e6f7a8b)",
            "TeamViewer"
        ]
    );
}

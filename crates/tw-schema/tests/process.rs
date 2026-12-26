//! Which process is which.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_schema::{FilePath, Process};

fn process(pid: u32, ppid: Option<u32>, exe: &str) -> Process {
    Process {
        pid,
        ppid,
        uid: 1000,
        exe: FilePath::new(exe).unwrap(),
    }
}

#[test]
fn a_process_is_known_by_its_number_and_on_windows_by_its_program_too() {
    let game = process(42, Some(1), "/home/al/game");
    for (other, is_it) in [
        (process(42, Some(1), "/home/al/game"), true),
        (process(42, Some(1), "/usr/bin/curl"), true),
        (process(43, Some(42), "/usr/bin/curl"), true),
        (process(43, Some(1), "/home/al/game"), false),
        (process(1, None, "/usr/lib/systemd/systemd"), false),
    ] {
        assert_eq!(other.is_or_comes_from(&game), is_it, "{other:?}");
    }
    let first = process(1, None, "/usr/lib/systemd/systemd");
    assert!(first.is_or_comes_from(&first));
    assert!(!game.is_or_comes_from(&first), "it only took it in");
    let unknown = process(0, Some(0), "unknown");
    assert!(!unknown.is_or_comes_from(&unknown));
    let game = process(42, None, r"C:\Users\al\game.exe");
    for (other, is_it) in [
        (process(42, Some(8), r"C:\Users\al\game.exe"), true),
        (process(42, Some(8), r"c:\users\AL~1\Game.exe"), true),
        // Its number was given again.
        (process(42, Some(8), r"C:\Windows\explorer.exe"), false),
        (process(43, Some(42), r"C:\Windows\System32\curl.exe"), true),
        (process(43, None, r"C:\Users\al\game.exe"), false),
    ] {
        assert_eq!(other.is_or_comes_from(&game), is_it, "{other:?}");
    }
}

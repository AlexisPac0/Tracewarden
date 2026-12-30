#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use super::*;
use crate::heartbeat::Heartbeat;

/// The shell that the lines are typed in.
const SHELL: u32 = 50;

struct Bench {
    feeds: Feeds,
    now: Instant,
}

impl Bench {
    fn new() -> Self {
        Self {
            feeds: Feeds::default(),
            now: Instant::now(),
        }
    }

    /// `line` starts, by `ppid`, with these pipes, 0 for none; what is known of where its program comes from.
    fn starts(&mut self, line: &[&str], pid: u32, ppid: u32, pipes: [u32; 2]) -> Option<From> {
        let args: Vec<String> = line.iter().map(|word| (*word).to_owned()).collect();
        let exe = format!("/usr/bin/{}", args[0]);
        let seen = Seen {
            pid,
            ppid,
            exe: &exe,
            args: &args,
            pipes: pipes.map(NonZeroU32::new),
        };
        // 60 is a copy that the shell made of itself.
        let above = |pid: u32| (pid == 60).then_some(SHELL);
        self.feeds.note(seen, above, self.now);
        self.feeds.of(seen, |_| None, self.now)
    }
}

fn known(command: &str) -> Option<From> {
    Some(From::Known(Feed::truncating(command)))
}

const CURL: &[&str] = &["curl", "-fsSL", "https://example.com/i"];

#[test]
fn a_line_is_followed_through_its_pipes() {
    let mut bench = Bench::new();
    assert_eq!(bench.starts(CURL, 100, SHELL, [0, 7]), None);
    assert_eq!(bench.starts(&["base64", "-d"], 101, SHELL, [7, 8]), None);
    assert_eq!(bench.starts(&["tee", "/tmp/x"], 102, SHELL, [8, 9]), None);
    // `sudo` in between keeps the pipe.
    assert_eq!(bench.starts(&["sudo", "bash"], 103, SHELL, [9, 0]), None);
    let expected = "curl -fsSL https://example.com/i | base64 -d | tee /tmp/x";
    assert_eq!(bench.starts(&["bash"], 104, 103, [9, 0]), known(expected));
    // Another line, at the same time.
    let other = bench.starts(&["bash"], 105, SHELL, [10, 0]);
    assert_eq!(other, Some(From::Pipe(NonZeroU32::new(10).unwrap())));
    // What is typed, and a file.
    assert_eq!(bench.starts(&["bash"], 106, SHELL, [0, 0]), None);
    assert_eq!(bench.starts(&["bash", "x.sh"], 107, SHELL, [9, 0]), None);
}

#[test]
fn an_interpreter_that_starts_first_waits_for_the_other() {
    let mut bench = Bench::new();
    let pipe = NonZeroU32::new(7).unwrap();
    assert_eq!(
        bench.starts(&["sh", "-s"], 101, SHELL, [7, 0]),
        Some(From::Pipe(pipe))
    );
    let event = Heartbeat::for_this_process().unwrap().next_event();
    bench.feeds.wait(pipe, event.clone(), bench.now);
    assert_eq!(bench.feeds.ready(bench.now), []);
    bench.starts(CURL, 100, SHELL, [0, 7]);
    let feed = Feed::truncating("curl -fsSL https://example.com/i");
    assert_eq!(bench.feeds.ready(bench.now), [(event.clone(), feed)]);
    assert_eq!(bench.feeds.ready(bench.now), []);
    // Nobody came.
    bench
        .feeds
        .wait(NonZeroU32::new(8).unwrap(), event, bench.now);
    assert_eq!(bench.feeds.ready(bench.now + TOGETHER * 2), []);
    assert!(bench.feeds.waiting.is_empty());
}

#[test]
fn a_text_that_was_just_fetched_is_known_by_the_shell_that_did() {
    let script = "#!/bin/bash\necho hi";
    let mut bench = Bench::new();
    assert_eq!(
        bench.starts(&["bash", "-c", script], 99, SHELL, [0; 2]),
        None
    );
    // By a copy of the shell.
    bench.starts(CURL, 100, 60, [0, 7]);
    let from = known("curl -fsSL https://example.com/i");
    assert_eq!(
        bench.starts(&["bash", "-c", script], 101, SHELL, [0; 2]),
        from
    );
    assert_eq!(bench.starts(&["sudo", "bash"], 102, SHELL, [0; 2]), None);
    assert_eq!(bench.starts(&["sudo", "bash"], 103, 102, [0; 2]), None);
    assert_eq!(
        bench.starts(&["bash", "-c", script], 104, 103, [0; 2]),
        from
    );
    // A command, and another shell.
    assert_eq!(
        bench.starts(&["bash", "-c", "echo hi"], 105, SHELL, [0; 2]),
        None
    );
    assert_eq!(bench.starts(&["bash", "-c", script], 106, 51, [0; 2]), None);
    // `bash <(curl …)`, once it is all read.
    assert_eq!(
        bench.starts(&["bash", "/dev/fd/63"], 107, SHELL, [0; 2]),
        from
    );
    bench.now += PATIENCE * 2;
    assert_eq!(
        bench.starts(&["bash", "-c", script], 108, SHELL, [0; 2]),
        None
    );
}

#[test]
fn what_is_remembered_does_not_grow() {
    let mut bench = Bench::new();
    for pid in 0..2000 {
        bench.starts(CURL, pid, SHELL, [0, pid + 1]);
        bench.starts(&["sudo", "x"], pid, SHELL, [0; 2]);
    }
    assert!(bench.feeds.feeders.len() <= MOST && bench.feeds.through.len() <= MOST);
}

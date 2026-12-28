#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;

use super::*;
use crate::client::{Client, ClientConfig};

const UBLOCK: &str = "ddkjiahejlhfcafbddmgiahcphecmpfh";
const OTHER: &str = "eimadpbcbfnmbkopoojfekhnkhdbieeh";

/// The homes of a machine, and a queue that nobody empties.
struct Bench {
    dir: tempfile::TempDir,
    client: Client,
    looker: Looker,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(
            root.join("etc/passwd"),
            "al:x:1000:1000::/Users/al:/bin/bash\n",
        )
        .unwrap();
        let client = Client::start(ClientConfig::new(root.join("none.sock"))).unwrap();
        let looker = Looker::new(client.sender()).unwrap();
        let bench = Self {
            dir,
            client,
            looker,
        };
        fs::create_dir_all(bench.profile()).unwrap();
        bench
    }

    /// The first browser of the list is Chrome, on both systems.
    fn profile(&self) -> PathBuf {
        let chrome = tw_os::extensions::BROWSERS[0].profiles;
        self.dir
            .path()
            .join("Users/al")
            .join(chrome)
            .join("Default")
    }

    fn writes(&self, text: &str) {
        fs::write(self.profile().join("Preferences"), text).unwrap();
    }

    /// How many events go out at this look.
    fn look(&mut self, now: Instant) -> u64 {
        let before = self.client.stats().enqueued;
        let root = self.dir.path().to_path_buf();
        self.looker.look(&root, now);
        self.client.stats().enqueued - before
    }
}

#[test]
fn a_file_is_sent_at_first_then_when_its_numbers_change() {
    let mut bench = Bench::new();
    let start = Instant::now();
    assert_eq!(bench.look(start), 0, "there is no file yet");
    bench.writes(&format!(r#"{{"{UBLOCK}":1}}"#));
    assert_eq!(bench.look(start), 1);
    assert_eq!(bench.look(start), 0, "it did not change");
    // Chrome writes something else.
    bench.writes(&format!(r#"{{"{UBLOCK}":1,"window":"larger"}}"#));
    assert_eq!(bench.look(start), 0);
    assert_eq!(
        bench.look(start + PATIENCE),
        1,
        "it goes out in the end: one can take the place of another"
    );
    assert_eq!(bench.look(start + PATIENCE * 2), 0);
    bench.writes(&format!(r#"{{"{UBLOCK}":1,"{OTHER}":1}}"#));
    assert_eq!(bench.look(start + PATIENCE * 2), 1);
}

#[test]
fn a_large_file_goes_out_in_pieces_and_a_huge_one_does_not() {
    let mut bench = Bench::new();
    let now = Instant::now();
    bench.writes(&"x".repeat(RawText::MAX_LEN * 2 + 1));
    assert_eq!(bench.look(now), 3);
    bench.writes(&"x".repeat(usize::try_from(MAX_BYTES).unwrap() + 1));
    assert_eq!(bench.look(now + PATIENCE), 0);
}

#[test]
fn the_pieces_put_together_are_the_file() {
    let accents = "é".repeat(RawText::MAX_LEN);
    for text in [String::new(), "a".to_owned(), format!("a{accents}")] {
        let pieces = pieces(text.as_bytes());
        assert!(pieces.iter().all(|piece| piece.as_str().is_some()));
        let whole: Vec<u8> = pieces
            .iter()
            .flat_map(|piece| piece.as_bytes().to_vec())
            .collect();
        assert_eq!(whole, text.as_bytes());
    }
}

/// Whoever owns a home could have us read a file that they cannot read.
#[cfg(unix)]
#[test]
fn a_link_is_not_followed() {
    let mut bench = Bench::new();
    let secret = bench.dir.path().join("secret");
    fs::write(&secret, "{}").unwrap();
    std::os::unix::fs::symlink(&secret, bench.profile().join("Preferences")).unwrap();
    assert_eq!(bench.look(Instant::now()), 0);
    // Nor is a pipe waited for.
    fs::remove_file(bench.profile().join("Preferences")).unwrap();
    nix::unistd::mkfifo(
        &bench.profile().join("Preferences"),
        nix::sys::stat::Mode::S_IRWXU,
    )
    .unwrap();
    assert_eq!(bench.look(Instant::now()), 0);
}

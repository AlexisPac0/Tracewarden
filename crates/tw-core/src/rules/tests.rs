//! The rules loader, with the temporary folder as the trust anchor and the test's own uid as
//! the trusted owner; production uses `/` and root.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tw_engine::MAX_RULE_FILE_BYTES;

use super::*;

/// A valid rule file for `id`.
fn rule_text(id: &str) -> String {
    format!(
        "format = \"tw.rule/1\"\nid = \"{id}\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\ncategory = \"authentication\"\n\
         \n[[match]]\nfield = \"target.outcome\"\nequals = \"failure\"\n"
    )
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn folder(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    chmod(path, 0o755);
    path.to_path_buf()
}

fn file(path: &Path, text: &str) -> PathBuf {
    fs::write(path, text).unwrap();
    chmod(path, 0o644);
    path.to_path_buf()
}

/// `<anchor>/etc/rules/{identity/TW-IDN-001.toml, network/TW-NET-001.toml}`, every folder 0755
/// and every file 0644, all owned by the test's uid.
struct Tree {
    _tmp: TempDir,
    anchor: PathBuf,
    rules: PathBuf,
    trust: Trust,
}

impl Tree {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let anchor = tmp.path().to_path_buf();
        let rules = folder(&folder(&anchor.join("etc")).join("rules"));
        folder(&rules.join("identity"));
        folder(&rules.join("network"));
        file(
            &rules.join("identity/TW-IDN-001.toml"),
            &rule_text("TW-IDN-001"),
        );
        file(
            &rules.join("network/TW-NET-001.toml"),
            &rule_text("TW-NET-001"),
        );
        let owner = fs::metadata(&anchor).unwrap().uid();
        let trust = Trust {
            anchor: anchor.clone(),
            owner,
        };
        Self {
            _tmp: tmp,
            anchor,
            rules,
            trust,
        }
    }

    fn load(&self) -> RulesLoad {
        load_with(&self.rules, &self.trust)
    }

    fn load_dir(&self, dir: &Path) -> RulesLoad {
        load_with(dir, &self.trust)
    }
}

fn ids(load: &RulesLoad) -> Vec<&str> {
    load.rules.iter().map(|r| r.rule.id().as_str()).collect()
}

/// Nothing loaded, and the first reason names `file` and holds `reason`.
fn tree_refused(load: &RulesLoad, file: &Path, reason: &str) {
    assert!(load.rules.is_empty(), "loaded {:?}", ids(load));
    let first = load.refused.first().expect("no reason given");
    assert_eq!(first.file, file, "{:?}", load.refused);
    assert!(first.reason.contains(reason), "{first:?}");
}

#[test]
fn a_tree_only_its_owner_can_write_loads_with_hashes() {
    let tree = Tree::new();
    let load = tree.load();
    assert_eq!(ids(&load), ["TW-IDN-001", "TW-NET-001"]);
    assert!(load.refused.is_empty(), "{:?}", load.refused);
    let expected: [u8; 32] = Sha256::digest(rule_text("TW-IDN-001").as_bytes()).into();
    assert_eq!(load.rules[0].sha256.as_bytes(), &expected);
    assert_eq!(
        load.rules[0].file,
        tree.rules.join("identity/TW-IDN-001.toml")
    );
}

#[test]
fn a_folder_on_the_path_or_in_the_tree_writable_by_others_refuses_the_whole_tree() {
    let tree = Tree::new();
    let folders = [
        tree.anchor.clone(),
        tree.anchor.join("etc"),
        tree.rules.clone(),
        tree.rules.join("network"),
    ];
    // Group-writable, world-writable, and world-writable with the sticky bit, as /tmp.
    for mode in [0o775, 0o757, 0o1777] {
        for path in &folders {
            chmod(path, mode);
            tree_refused(&tree.load(), path, "writable by group or others");
            chmod(path, 0o755);
        }
    }
    assert_eq!(tree.load().rules.len(), 2);
}

#[test]
fn a_folder_owned_by_someone_else_refuses_the_whole_tree() {
    let mut tree = Tree::new();
    tree.trust.owner += 1;
    tree_refused(&tree.load(), &tree.anchor, "owned by uid");
}

#[test]
fn a_symbolic_link_anywhere_on_the_path_refuses_the_whole_tree() {
    let tree = Tree::new();
    // A link to a safe folder is still refused: whoever controls a link controls the path.
    let link = tree.anchor.join("etc-link");
    symlink(tree.anchor.join("etc"), &link).unwrap();
    tree_refused(&tree.load_dir(&link.join("rules")), &link, "symbolic link");
    // The rules folder itself.
    let link = tree.anchor.join("etc/rules-link");
    symlink(&tree.rules, &link).unwrap();
    tree_refused(&tree.load_dir(&link), &link, "symbolic link");
}

#[test]
fn a_missing_or_odd_path_refuses_the_whole_tree() {
    let tree = Tree::new();
    let missing = tree.anchor.join("etc/nowhere");
    tree_refused(&tree.load_dir(&missing), &missing, "does not exist");
    let not_a_folder = file(&tree.anchor.join("etc/file"), "");
    tree_refused(&tree.load_dir(&not_a_folder), &not_a_folder, "not a folder");
    let below_a_file = not_a_folder.join("rules");
    tree_refused(&tree.load_dir(&below_a_file), &not_a_folder, "not a folder");
    for odd in [
        tree.anchor.join("etc/../etc/rules"),
        tree.anchor.join("etc/./rules"),
        PathBuf::from("etc/rules"),
        PathBuf::from("/elsewhere/rules"),
    ] {
        let load = tree.load_dir(&odd);
        tree_refused(&load, &odd, "absolute path");
    }
}

#[test]
fn a_rule_file_others_can_write_is_skipped_and_the_others_load() {
    let tree = Tree::new();
    let network = tree.rules.join("network/TW-NET-001.toml");
    let broken = file(
        &tree.rules.join("identity/TW-IDN-002.toml"),
        "format = \"tw.rule/1\"\nid = ",
    );
    for mode in [0o664, 0o646] {
        chmod(&network, mode);
        let load = tree.load();
        assert_eq!(ids(&load), ["TW-IDN-001"]);
        let reasons: Vec<(&Path, &str)> = load
            .refused
            .iter()
            .map(|r| (r.file.as_path(), r.reason.as_str()))
            .collect();
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert_eq!(reasons[0].0, broken);
        assert!(reasons[0].1.starts_with("line 2, column "), "{reasons:?}");
        assert_eq!(reasons[1].0, network);
        assert!(
            reasons[1].1.contains("writable by group or others"),
            "{reasons:?}"
        );
    }
}

#[test]
fn a_rule_file_is_opened_without_following_links_or_blocking() {
    let tree = Tree::new();
    let source = RootOwned {
        owner: tree.trust.owner,
    };
    let identity = tree.rules.join("identity");
    let real = identity.join("TW-IDN-001.toml");
    assert!(source.open_file(&real).is_ok());

    let link = identity.join("link.toml");
    symlink(&real, &link).unwrap();
    assert_eq!(source.open_file(&link).unwrap_err(), LINK);

    // Opening a FIFO without O_NONBLOCK would wait for a writer forever.
    let fifo = identity.join("fifo.toml");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    chmod(&fifo, 0o644);
    let (done, wait) = mpsc::channel();
    let path = fifo.clone();
    let owner = source.owner;
    std::thread::spawn(move || {
        let result = RootOwned { owner }.open_file(&path).map(drop);
        done.send(result).unwrap();
    });
    let error = wait
        .recv_timeout(Duration::from_secs(10))
        .expect("opening a FIFO blocked")
        .unwrap_err();
    assert!(error.contains("not a regular file"), "{error}");

    let error = source.open_file(&identity).unwrap_err();
    assert!(error.contains("not a regular file"), "{error}");

    let large = file(
        &identity.join("large.toml"),
        &"#".repeat(MAX_RULE_FILE_BYTES + 1),
    );
    let error = source.open_file(&large).unwrap_err();
    assert!(
        error.contains("65537 bytes, the maximum is 65536"),
        "{error}"
    );
}

#[test]
fn a_folder_is_opened_without_following_links() {
    let tree = Tree::new();
    let source = RootOwned {
        owner: tree.trust.owner,
    };
    assert!(source.check_folder(&tree.rules).is_ok());
    let link = tree.anchor.join("etc/rules-link");
    symlink(&tree.rules, &link).unwrap();
    assert_eq!(source.check_folder(&link).unwrap_err(), LINK);
    let error = source
        .check_folder(&tree.rules.join("identity/TW-IDN-001.toml"))
        .unwrap_err();
    assert!(error.contains("not a folder"), "{error}");
}

#[test]
fn owner_and_mode_rules() {
    assert_eq!(check_owner_and_mode(0, 0o755, 0), Ok(()));
    assert_eq!(check_owner_and_mode(0, 0o700, 0), Ok(()));
    assert_eq!(check_owner_and_mode(0, 0o4755, 0), Ok(()));
    assert_eq!(
        check_owner_and_mode(1000, 0o644, 0),
        Err("owned by uid 1000, not by root".to_owned())
    );
    assert_eq!(
        check_owner_and_mode(0, 0o644, 1000),
        Err("owned by uid 0, not by uid 1000".to_owned())
    );
    for mode in [0o664, 0o646, 0o624, 0o602, 0o1777] {
        let error = check_owner_and_mode(0, mode, 0).unwrap_err();
        assert!(
            error.contains("writable by group or others"),
            "{mode:o}: {error}"
        );
        assert!(
            error.contains(&format!("{:04o}", mode & 0o7777)),
            "{mode:o}: {error}"
        );
    }
}

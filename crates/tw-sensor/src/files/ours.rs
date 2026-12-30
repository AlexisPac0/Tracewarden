//! The rules of this version: an update of Tracewarden puts them in their folder, and that is no news.

use tw_schema::{FileKind, FileState};

/// Where the rules are installed.
const FOLDER: &str = "/etc/tracewarden/rules/";

/// Each one, by its place in that folder, and the SHA-256 of what it holds.
static RULES: &[(&str, [u8; 32])] = include!(concat!(env!("OUT_DIR"), "/rules.rs"));

/// Whether what is at `path` is one of our rules as this version has it, or a folder of them, that only root can write. Whoever turns one off has to change it, or
/// to remove it.
pub(super) fn is_a_rule(path: &str, state: &FileState) -> bool {
    /// The right of the group and of the others to write.
    const OTHERS: u32 = 0o022;
    let Some(name) = path.strip_prefix(FOLDER) else {
        return false;
    };
    let is_the_same = |(ours, hash): &(&str, [u8; 32])| {
        if state.kind == FileKind::Folder {
            // What is put in it is told by itself.
            return ours
                .split_once('/')
                .is_some_and(|(folder, _)| folder == name);
        }
        *ours == name && state.sha256.is_some_and(|sha256| sha256.as_bytes() == hash)
    };
    state.uid == 0 && state.mode.bits() & OTHERS == 0 && RULES.iter().any(is_the_same)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};
    use tw_schema::{FileKind, FileMode, alert};

    use super::*;

    const RULE: &str = include_str!("../../../../rules/files/TW-FIL-001.toml");

    fn state(text: &str, mode: u32, uid: u32) -> FileState {
        FileState {
            kind: FileKind::File,
            sha256: Some(alert::Sha256::from_bytes(Sha256::digest(text).into())),
            size: text.len() as u64,
            mode: FileMode::new(mode),
            uid,
            gid: 0,
        }
    }

    #[test]
    fn only_the_rules_of_this_version_are_ours() {
        let path = "/etc/tracewarden/rules/files/TW-FIL-001.toml";
        assert!(is_a_rule(path, &state(RULE, 0o644, 0)));
        // One that was changed, or that others can write.
        let weaker = RULE.replace("low", "info");
        assert!(!is_a_rule(path, &state(&weaker, 0o644, 0)));
        assert!(!is_a_rule(path, &state(RULE, 0o666, 0)));
        assert!(!is_a_rule(path, &state(RULE, 0o644, 1000)));
        // Under the name of another, or somewhere else.
        for other in [
            "/etc/tracewarden/rules/files/TW-FIL-004.toml",
            "/etc/tracewarden/rules/TW-FIL-001.toml",
            "/etc/cron.d/files/TW-FIL-001.toml",
        ] {
            assert!(!is_a_rule(other, &state(RULE, 0o644, 0)), "{other}");
        }
    }

    #[test]
    fn a_folder_that_this_version_adds_is_ours() {
        let folder = |mode, uid| FileState {
            kind: FileKind::Folder,
            sha256: None,
            ..state("", mode, uid)
        };
        let path = "/etc/tracewarden/rules/deception";
        assert!(is_a_rule(path, &folder(0o755, 0)));
        assert!(!is_a_rule(path, &folder(0o777, 0)));
        assert!(!is_a_rule(path, &folder(0o755, 1000)));
        // A file or a link under that name is no folder.
        assert!(!is_a_rule(path, &state("", 0o755, 0)));
        for other in [
            "/etc/tracewarden/rules/mine",
            "/etc/tracewarden/rules/",
            "/etc/tracewarden/rules/files/deception",
        ] {
            assert!(!is_a_rule(other, &folder(0o755, 0)), "{other}");
        }
    }
}

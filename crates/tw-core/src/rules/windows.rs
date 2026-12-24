//! What administrators alone can write, on Windows: the access lists, all read before a rule is (ADR 0031).
//!
//! Between that and the reading, only an administrator could change something.

use std::fs::{self, File};
use std::path::Path;

use tw_engine::{MAX_RULE_FILE_BYTES, TreeKind, TreeSource, load_tree_from};
use tw_os::access::{self, Trusted};

use super::{RefusedFile, RulesLoad};

/// Loads the rules tree at `dir`, trusting only folders and files that administrators alone can write.
pub(super) fn load(dir: &Path) -> RulesLoad {
    load_with(dir, Trusted::Administrators)
}

fn load_with(dir: &Path, trusted: Trusted) -> RulesLoad {
    let refuse = |file: &Path, reason: String| {
        RulesLoad::nothing(vec![RefusedFile {
            file: file.to_path_buf(),
            reason,
        }])
    };
    if !dir.is_absolute() {
        return refuse(dir, "the rules folder must be an absolute path".to_owned());
    }
    for above in dir.ancestors() {
        // Junctions are links too.
        match fs::symlink_metadata(above) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => return refuse(above, "not a folder: a link is never followed".to_owned()),
            Err(error) => return refuse(above, format!("cannot open: {error}")),
        }
    }
    match access::stranger_who_writes_below(dir, trusted) {
        Ok(None) => {}
        Ok(Some(stranger)) => {
            return refuse(
                &stranger.path,
                format!(
                    "writable by {}, not only by the administrators",
                    stranger.who
                ),
            );
        }
        Err(error) => return refuse(dir, format!("cannot read who may write it: {error}")),
    }
    match load_tree_from(&NoLinks, dir, TreeKind::Rules) {
        Ok(load) => RulesLoad {
            rules: load.rules,
            refused: load.refused.iter().map(RefusedFile::from).collect(),
        },
        Err(errors) => RulesLoad::nothing(errors.iter().map(RefusedFile::from).collect()),
    }
}

/// Follows no link, and reads no file that is too large.
struct NoLinks;

impl TreeSource for NoLinks {
    fn check_folder(&self, folder: &Path) -> Result<(), String> {
        match fs::symlink_metadata(folder) {
            Ok(meta) if meta.file_type().is_dir() => Ok(()),
            Ok(_) => Err("not a folder: a link is never followed".to_owned()),
            Err(error) => Err(format!("cannot open: {error}")),
        }
    }

    fn open_file(&self, file: &Path) -> Result<File, String> {
        let meta = fs::symlink_metadata(file).map_err(|error| format!("cannot open: {error}"))?;
        if !meta.file_type().is_file() {
            return Err("not a regular file".to_owned());
        }
        if meta.len() > MAX_RULE_FILE_BYTES as u64 {
            return Err(format!(
                "the file is {} bytes, the maximum is {MAX_RULE_FILE_BYTES}",
                meta.len()
            ));
        }
        File::open(file).map_err(|error| format!("cannot open: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;

    const RULE: &str = "format = \"tw.rule/1\"\nid = \"TW-IDN-001\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1110\"]\nlearn = \"ssh-bruteforce\"\ncategory = \"authentication\"\n\
         \n[[match]]\nfield = \"target.outcome\"\nequals = \"failure\"\n";

    fn tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        access::make_private(dir.path()).unwrap();
        // Its long name: the runner of the CI gives a short one.
        let rules = dir.path().join("rules");
        fs::create_dir_all(rules.join("identity")).unwrap();
        let file = rules.join("identity").join("TW-IDN-001.toml");
        fs::write(&file, RULE).unwrap();
        (dir, rules, file)
    }

    #[test]
    fn a_tree_that_others_cannot_write_is_loaded() {
        let (_dir, rules, _file) = tree();
        let load = load_with(&rules, Trusted::AndUs);
        assert_eq!(load.refused, []);
        assert_eq!(load.rules.len(), 1);
        // For real, a folder of ours is not enough.
        let load = super::load(&rules);
        assert!(load.rules.is_empty());
        assert!(load.refused[0].reason.contains("writable by"), "{load:?}");
    }

    #[test]
    fn one_file_that_everyone_may_write_refuses_the_tree() {
        let (_dir, rules, file) = tree();
        let done = Command::new("icacls")
            .arg(&file)
            .args(["/grant", "*S-1-1-0:M"])
            .output()
            .unwrap();
        assert!(done.status.success());
        let load = load_with(&rules, Trusted::AndUs);
        assert!(load.rules.is_empty());
        assert!(load.refused[0].reason.contains("S-1-1-0"), "{load:?}");
    }

    #[test]
    fn a_junction_is_never_followed() {
        let (dir, rules, _file) = tree();
        let link = dir.path().join("link");
        let done = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&rules)
            .output()
            .unwrap();
        assert!(done.status.success());
        let load = load_with(&link, Trusted::AndUs);
        assert!(load.rules.is_empty());
        assert!(load.refused[0].reason.contains("link"), "{load:?}");
    }

    #[test]
    fn what_is_missing_or_relative_is_refused() {
        for dir in [r"C:\nowhere\rules", "rules"] {
            let load = super::load(Path::new(dir));
            assert!(load.rules.is_empty());
            assert_eq!(load.refused.len(), 1);
        }
    }
}

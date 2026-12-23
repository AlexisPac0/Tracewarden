//! Where web servers put their access logs.

use std::fs;
use std::path::{Path, PathBuf};

use super::under;

/// The folders of nginx, of Apache on Debian, and of Apache on Fedora. A site often has a folder of its
/// own in them.
const FOLDERS: [&str; 3] = ["/var/log/nginx", "/var/log/apache2", "/var/log/httpd"];

/// Most logs read. One a site is usual, and nobody has as many sites on a machine with this program.
const MAX_LOGS: usize = 256;

/// Most names looked at in a folder: a year of old logs for many sites.
const MAX_NAMES: usize = 65_536;

/// Ends of the names a compressed file gets.
const COMPRESSED: [&str; 5] = ["gz", "bz2", "xz", "zst", "zip"];

/// The paths, without `root`, of the logs in the usual folders, and of `others`.
pub(super) fn logs(root: &Path, others: &[PathBuf]) -> Vec<String> {
    let mut found: Vec<String> = others
        .iter()
        .filter_map(|path| path.to_str().map(str::to_owned))
        .collect();
    for folder in FOLDERS {
        in_folder(root, folder, true, &mut found);
    }
    found.sort();
    found.dedup();
    if found.len() > MAX_LOGS {
        tracing::warn!(found = found.len(), read = MAX_LOGS, "too many web logs");
        found.truncate(MAX_LOGS);
    }
    found
}

fn in_folder(root: &Path, folder: &str, and_inside: bool, found: &mut Vec<String>) {
    // Most machines have none of these.
    let Ok(entries) = fs::read_dir(under(root, folder)) else {
        return;
    };
    for entry in entries.take(MAX_NAMES).flatten() {
        // A name that is not UTF-8 is not one a web server chose.
        let (Ok(name), Ok(kind)) = (entry.file_name().into_string(), entry.file_type()) else {
            continue;
        };
        let path = format!("{folder}/{name}");
        if kind.is_dir() && and_inside {
            in_folder(root, &path, false, found);
        } else if kind.is_file() && is_current_access_log(&name) {
            found.push(path);
        }
    }
}

/// `access.log`, `site-access.log`, `access_log`; not `error.log`, nor the old ones that were renamed:
/// `access.log.1`, `access.log.2.gz`, `access_log-20261223`.
fn is_current_access_log(name: &str) -> bool {
    let end = name.rsplit(['.', '-']).next().unwrap_or_default();
    let is_old = end.bytes().all(|byte| byte.is_ascii_digit())
        || COMPRESSED.contains(&end)
        || matches!(end, "old" | "bak")
        || end.ends_with('~');
    name.contains("access") && !is_old
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn current_logs_are_told_from_old_ones() {
        for name in [
            "access.log",
            "access_log",
            "ssl_access_log",
            "other_vhosts_access.log",
            "site.example-access.log",
            "access.log.json",
        ] {
            assert!(is_current_access_log(name), "{name}");
        }
        for name in [
            "error.log",
            "access.log.1",
            "access.log.10.gz",
            "access_log-20261223",
            "access_log-20261223.xz",
            "access.log.old",
            "access.log~",
            "access.log.",
            "",
        ] {
            assert!(!is_current_access_log(name), "{name}");
        }
    }

    #[test]
    fn logs_are_found_in_the_usual_folders_and_one_level_below() {
        let root = tempfile::tempdir().unwrap();
        let write = |path: &str| {
            let path = under(root.path(), path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
        };
        assert!(logs(root.path(), &[]).is_empty());
        for path in [
            "/var/log/nginx/access.log",
            "/var/log/nginx/error.log",
            "/var/log/nginx/access.log.1",
            "/var/log/nginx/site/access.log",
            "/var/log/nginx/site/old/access.log",
            "/var/log/httpd/access_log",
            "/var/log/other/access.log",
        ] {
            write(path);
        }
        // As in the image of nginx for containers.
        let link = under(root.path(), "/var/log/nginx/linked-access.log");
        symlink("/dev/stdout", link).unwrap();
        let mine = [
            PathBuf::from("/srv/site.log"),
            PathBuf::from("/var/log/httpd/access_log"),
        ];
        assert_eq!(
            logs(root.path(), &mine),
            [
                "/srv/site.log",
                "/var/log/httpd/access_log",
                "/var/log/nginx/access.log",
                "/var/log/nginx/site/access.log",
            ]
        );
    }
}

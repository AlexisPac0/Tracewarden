//! The address that is written beside a file that was downloaded (ADR 0064): two attributes, that freedesktop.org names. `curl --xattr` writes them, as some programs of KDE do. No
//! large browser does on Linux any more: Chromium stopped in 2019, and Firefox tells the desktop.

use std::path::Path;

/// The page, then the address of the file.
const NAMES: [&str; 2] = ["user.xdg.referrer.url", "user.xdg.origin.url"];

/// Longest one read.
const MAX_BYTES: usize = 8 * 1024;

/// The page that the file at `path` was downloaded from, and its own address, as they were written. A link is not followed.
#[must_use]
pub fn written(path: &Path) -> [Option<Vec<u8>>; 2] {
    NAMES.map(|name| {
        let mut buffer = vec![0; MAX_BYTES];
        // That it has none, or that its disk knows no attributes, says the same.
        let length = rustix::fs::lgetxattr(path, name, &mut buffer).ok()?;
        buffer.truncate(length);
        (!buffer.is_empty()).then_some(buffer)
    })
}

#[cfg(test)]
mod tests {
    use rustix::fs::{XattrFlags, setxattr};

    use super::*;

    #[test]
    fn what_a_browser_wrote_is_read() {
        let folder = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let file = folder.path().join("x");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(written(&file), [None, None]);
        let address = b"https://a.example/x";
        // Not every disk has them.
        if setxattr(&file, NAMES[1], address, XattrFlags::empty()).is_ok() {
            assert_eq!(written(&file), [None, Some(address.to_vec())]);
        }
        assert_eq!(written(&folder.path().join("none")), [None, None]);
    }
}

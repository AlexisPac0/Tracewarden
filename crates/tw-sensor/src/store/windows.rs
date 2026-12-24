//! The state directory on Windows: the access list of the directory, which what is in it inherits (ADR 0031).

use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use tw_os::access::{self, Trusted};

use super::{StoreError, error};

/// Creates or checks `dir`.
pub(super) fn open(dir: &Path) -> Result<PathBuf, StoreError> {
    let unsafe_because = |path: &Path, reason| StoreError::Unsafe {
        path: path.to_path_buf(),
        reason,
    };
    if dir.file_name().is_none() {
        return Err(unsafe_because(dir, "it is not a directory of its own"));
    }
    match fs::create_dir(dir) {
        Ok(()) => access::make_private(dir).map_err(error("set the access list of", dir))?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(error("create", dir)(e)),
    }
    let meta = fs::symlink_metadata(dir).map_err(error("inspect", dir))?;
    if !meta.is_dir() {
        return Err(unsafe_because(dir, "it is not a directory"));
    }
    if access::stranger(dir)
        .map_err(error("read the access list of", dir))?
        .is_some()
    {
        return Err(unsafe_because(dir, "other users have a right on it"));
    }
    match access::stranger_who_writes_below(dir, Trusted::AndUs) {
        Ok(None) => Ok(dir.to_path_buf()),
        Ok(Some(found)) => Err(unsafe_because(&found.path, "other users can change it")),
        Err(e) => Err(error("read the access list of", dir)(e)),
    }
}

/// Nothing to add: a file has the access list of its directory.
pub(super) fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    options
}

#[cfg(test)]
mod tests {
    use super::super::Store;
    use super::*;

    #[test]
    fn a_file_is_replaced_whole_and_private() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let store = Store::open(&dir).unwrap();
        assert_eq!(access::stranger(&dir).unwrap(), None);
        assert_eq!(store.read("x", 10).unwrap(), None);
        for text in ["0123456789", "short"] {
            store.replace("x", text.as_bytes()).unwrap();
            let read = Store::open(&dir).unwrap().read("x", 10).unwrap();
            assert_eq!(read.as_deref(), Some(text.as_bytes()));
        }
        assert_eq!(access::stranger(&dir.join("x")).unwrap(), None);
    }

    #[test]
    fn a_directory_others_can_read_is_refused() {
        // Every directory made there is open to the users of the machine.
        let dir = tempfile::Builder::new()
            .prefix("tracewarden-test")
            .tempdir_in(r"C:\ProgramData")
            .unwrap();
        assert!(matches!(
            Store::open(dir.path()),
            Err(StoreError::Unsafe { .. })
        ));
        assert!(matches!(
            Store::open(Path::new(r"C:\")),
            Err(StoreError::Unsafe { .. })
        ));
        assert!(matches!(
            Store::open(&dir.path().join(r"no\state")),
            Err(StoreError::Io { .. })
        ));
    }
}

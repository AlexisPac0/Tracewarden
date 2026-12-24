//! The state directory on Linux: an owner and a mode.

use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::{StoreError, error};

/// Creates or checks `dir`, and gives its path without links.
pub(super) fn open(dir: &Path) -> Result<PathBuf, StoreError> {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err(StoreError::Unsafe {
            path: dir.to_path_buf(),
            reason: "it is not a directory of its own",
        });
    };
    // Links above are followed once, here: the path used from now on has none.
    let parent = parent
        .canonicalize()
        .map_err(error("find the directory", parent))?;
    for above in parent.ancestors() {
        check(above, Place::Above)?;
    }
    let dir = parent.join(name);
    match DirBuilder::new().mode(0o700).create(&dir) {
        // The umask may have removed bits.
        Ok(()) => fs::set_permissions(&dir, Permissions::from_mode(0o700))
            .map_err(error("set the mode of", &dir))?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => check(&dir, Place::State)?,
        Err(e) => return Err(error("create", &dir)(e)),
    }
    Ok(dir)
}

/// For this user alone.
pub(super) fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    options.mode(0o600)
}

/// Which directory [`check`] looks at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The state directory: this user's, and nobody else enters it.
    State,
    /// One above it: root's or this user's, and nobody else can rename what is in it.
    Above,
}

fn check(dir: &Path, place: Place) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| StoreError::Io {
        action: "inspect",
        path: dir.to_path_buf(),
        source,
    })?;
    match fault(
        meta.is_dir(),
        meta.uid(),
        meta.mode(),
        nix::unistd::geteuid().as_raw(),
        place,
    ) {
        None => Ok(()),
        Some(reason) => Err(StoreError::Unsafe {
            path: dir.to_path_buf(),
            reason,
        }),
    }
}

/// What is wrong with a directory of owner `owner` and mode `mode`, for a process of user `me`.
fn fault(is_dir: bool, owner: u32, mode: u32, me: u32, place: Place) -> Option<&'static str> {
    /// In a sticky directory, only the owner of a file renames it.
    const STICKY: u32 = 0o1000;
    if !is_dir {
        return Some("it is not a directory");
    }
    if owner != me && (place == Place::State || owner != 0) {
        return Some("it belongs to another user");
    }
    let open = match place {
        Place::State => mode & 0o077 != 0,
        Place::Above => mode & 0o022 != 0 && mode & STICKY == 0,
    };
    open.then_some("other users can change it")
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
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(store.read("x", 10).unwrap(), None);
        // Left by a crash in the middle of a write: overwritten by the next one.
        fs::write(dir.join("x.new"), "half of a longer text").unwrap();
        for text in ["0123456789", "short"] {
            store.replace("x", text.as_bytes()).unwrap();
            let read = Store::open(&dir).unwrap().read("x", 10).unwrap();
            assert_eq!(read.as_deref(), Some(text.as_bytes()));
        }
        assert_eq!(fs::metadata(dir.join("x")).unwrap().mode() & 0o7777, 0o600);
        assert!(!dir.join("x.new").exists());
        fs::write(dir.join("x"), "01234567890").unwrap();
        assert!(store.read("x", 10).is_err(), "longer than expected");
    }

    #[test]
    fn a_directory_others_can_change_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let open = |path: &Path| Store::open(path);
        let dir = temp.path().join("state");
        open(&dir).unwrap();
        for mode in [0o750, 0o701, 0o770] {
            fs::set_permissions(&dir, Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(open(&dir), Err(StoreError::Unsafe { path, .. }) if path.ends_with("state")),
                "{mode:o}"
            );
        }
        // A link, even to a good directory.
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(temp.path(), &link).unwrap();
        assert!(matches!(open(&link), Err(StoreError::Unsafe { .. })));
        // One above it: others could rename the state directory.
        let above = temp.path().join("above");
        fs::create_dir(&above).unwrap();
        fs::set_permissions(&above, Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            open(&above.join("state")),
            Err(StoreError::Unsafe { path, .. }) if path.ends_with("above")
        ));
        assert!(
            !above.join("state").exists(),
            "checked before it is created"
        );
        // Higher up: others could rename the directory that holds it.
        let middle = above.join("middle");
        DirBuilder::new().mode(0o700).create(&middle).unwrap();
        assert!(matches!(
            open(&middle.join("state")),
            Err(StoreError::Unsafe { path, .. }) if path.ends_with("above")
        ));
        // Missing, or no directory of its own.
        assert!(matches!(
            open(&temp.path().join("no/state")),
            Err(StoreError::Io { .. })
        ));
        assert!(matches!(
            open(Path::new("/")),
            Err(StoreError::Unsafe { .. })
        ));
    }

    #[test]
    fn who_owns_a_directory_decides_who_can_change_it() {
        use Place::{Above, State};
        let ok = |owner, mode, me, place| fault(true, owner, mode, me, place).is_none();
        // tw-sensor runs as root: a directory of tw-core's user is not safe, wherever it is.
        assert!(!ok(990, 0o700, 0, State));
        assert!(!ok(990, 0o700, 0, Above));
        assert!(ok(0, 0o700, 0, State) && ok(0, 0o755, 0, Above));
        // Run by a user, for development: root's directories are fine above, not to write in.
        assert!(ok(1000, 0o700, 1000, State) && ok(0, 0o755, 1000, Above));
        assert!(!ok(0, 0o700, 1000, State));
        // /tmp: open to all, but sticky.
        assert!(ok(0, 0o1777, 0, Above) && !ok(0, 0o777, 0, Above) && !ok(0, 0o775, 0, Above));
        assert!(!ok(0, 0o1777, 0, State));
        assert!(fault(false, 0, 0o700, 0, State).is_some());
    }
}

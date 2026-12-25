//! The file systems of the machine where a program can have more rights than whoever starts it.

use std::collections::HashSet;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

/// Those that keep the rights of a file, and that someone can write. Not those of the network, whose server does as it
/// likes, nor the images of snaps.
const KINDS: [&str; 11] = [
    "ext4", "btrfs", "xfs", "ext3", "ext2", "f2fs", "zfs", "bcachefs", "jfs", "overlay", "tmpfs",
];

/// One line of `/proc/PID/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    /// Where it is.
    at: PathBuf,
    /// The disk, and the folder of it that is shown there.
    shows: (String, PathBuf),
    /// Whether the rights of a file count there.
    counts: bool,
}

/// Every mount, in the order they were made.
#[derive(Debug, Default)]
pub struct Mounts(Vec<Mount>);

impl Mounts {
    /// Reads what `mountinfo` holds. A line that is not understood is left out.
    #[must_use]
    pub fn parse(text: &[u8]) -> Self {
        let mut mounts: Vec<Mount> = Vec::new();
        for mount in text.split(|byte| *byte == b'\n').filter_map(parse) {
            // One made over another hides it.
            mounts.retain(|other| !other.at.starts_with(&mount.at));
            mounts.push(mount);
        }
        Self(mounts)
    }

    /// Where to go through: each folder of a disk once, even if it is shown in several places.
    #[must_use]
    pub fn to_walk(&self) -> Vec<&Path> {
        let counts = |mount: &&Mount| mount.counts;
        let is_inside = |mount: &Mount, other: &Mount| {
            let ((disk, folder), (other_disk, other_folder)) = (&mount.shows, &other.shows);
            disk == other_disk && folder != other_folder && folder.starts_with(other_folder)
        };
        let mut seen = HashSet::new();
        self.0
            .iter()
            .filter(counts)
            .filter(|mount| {
                !self
                    .0
                    .iter()
                    .filter(counts)
                    .any(|other| is_inside(mount, other))
            })
            .filter(|mount| seen.insert(&mount.shows))
            .map(|mount| mount.at.as_path())
            .collect()
    }

    /// Where another file system begins: it is gone through on its own, or not at all.
    #[must_use]
    pub fn borders(&self) -> HashSet<&Path> {
        self.0.iter().map(|mount| mount.at.as_path()).collect()
    }

    /// Whether the rights of a file count at `path`.
    #[must_use]
    pub fn count_at(&self, path: &Path) -> bool {
        let holds = self.0.iter().filter(|mount| path.starts_with(&mount.at));
        holds
            .max_by_key(|mount| mount.at.components().count())
            .is_some_and(|mount| mount.counts)
    }
}

/// `36 35 98:0 /shown /at rw,nosuid shared:1 - ext4 /dev/sda1 rw`
fn parse(line: &[u8]) -> Option<Mount> {
    let mut fields = line.split(|byte| *byte == b' ');
    let disk = String::from_utf8(fields.nth(2)?.to_vec()).ok()?;
    let folder = path(fields.next()?);
    let at = path(fields.next()?);
    let mut options = fields.next()?.split(|byte| *byte == b',');
    let is_off = options.any(|option| option == b"nosuid");
    let kind = fields.skip_while(|field| *field != b"-").nth(1)?;
    let counts = !is_off && KINDS.iter().any(|known| known.as_bytes() == kind);
    Some(Mount {
        at,
        shows: (disk, folder),
        counts,
    })
}

/// A path, where the kernel writes a space as `\040`.
fn path(field: &[u8]) -> PathBuf {
    let mut bytes = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, after)) = rest.split_first() {
        let code = after.get(..3).filter(|_| first == b'\\').and_then(|octal| {
            let octal = std::str::from_utf8(octal).ok()?;
            u8::from_str_radix(octal, 8).ok()
        });
        match code {
            Some(byte) => {
                bytes.push(byte);
                rest = &after[3..];
            }
            None => {
                bytes.push(first);
                rest = after;
            }
        }
    }
    PathBuf::from(OsString::from_vec(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEDORA: &str = "\
22 1 0:33 /root / rw,relatime shared:1 - btrfs /dev/nvme0n1p3 rw,subvol=/root
23 22 0:33 /home /home rw,relatime shared:2 - btrfs /dev/nvme0n1p3 rw,subvol=/home
24 22 0:21 / /proc rw,nosuid,nodev,noexec shared:3 - proc proc rw
25 22 0:40 / /tmp rw,nosuid,nodev shared:4 - tmpfs tmpfs rw
26 22 259:2 / /boot rw,relatime shared:5 - ext4 /dev/nvme0n1p2 rw
27 26 259:1 / /boot/efi rw,relatime - vfat /dev/nvme0n1p1 rw
28 22 8:1 / /run/media/a/My\\040disk rw,nosuid,nodev - ext4 /dev/sda1 rw
29 22 0:60 / /mnt/nas rw - nfs4 nas:/x rw
30 22 8:17 / /mnt/data rw - ext4 /dev/sdb1 rw
31 22 8:17 /shared /srv/shared rw - ext4 /dev/sdb1 rw
32 22 8:17 / /mnt/again rw - ext4 /dev/sdb1 rw
odd line
";

    #[test]
    fn each_disk_where_it_counts_is_gone_through_once() {
        let mounts = Mounts::parse(FEDORA.as_bytes());
        let walk: Vec<&str> = mounts
            .to_walk()
            .iter()
            .filter_map(|at| at.to_str())
            .collect();
        assert_eq!(walk, ["/", "/home", "/boot", "/mnt/data"]);
        assert!(mounts.borders().contains(Path::new("/run/media/a/My disk")));
        for (path, counts) in [
            ("/usr/bin", true),
            ("/home/a", true),
            ("/tmp/x", false),
            ("/tmpfile", true),
            ("/boot/efi/EFI", false),
            ("/srv/shared/x", true),
            ("/run/media/a/My disk/x", false),
        ] {
            assert_eq!(mounts.count_at(Path::new(path)), counts, "{path}");
        }
    }

    #[test]
    fn a_mount_hides_what_was_there() {
        let text = "\
1 0 8:1 / / rw - ext4 /dev/sda1 rw
2 1 8:2 / /data rw - ext4 /dev/sdb1 rw
3 2 8:3 / /data/in rw - ext4 /dev/sdc1 rw
4 1 0:9 / /data rw,nosuid - tmpfs tmpfs rw
";
        let mounts = Mounts::parse(text.as_bytes());
        assert_eq!(mounts.to_walk(), [Path::new("/")]);
        assert!(!mounts.count_at(Path::new("/data/in/x")));
    }

    #[test]
    fn a_folder_of_a_disk_whose_root_does_not_count_is_gone_through() {
        let text = "\
1 0 8:1 / / rw - ext4 /dev/sda1 rw
2 1 8:2 / /safe rw,nosuid - ext4 /dev/sdb1 rw
3 1 8:2 /in /open rw - ext4 /dev/sdb1 rw
";
        let mounts = Mounts::parse(text.as_bytes());
        assert_eq!(mounts.to_walk(), [Path::new("/"), Path::new("/open")]);
    }
}

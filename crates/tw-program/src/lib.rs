//! Who a process is, and which program it runs, for sure (ADR 0022). It only reads: `tw-sensor` uses it as root, and
//! `tracewarden` as the user.
//!
//! What a process says can be a lie: in a world of its own, any user can put a program at the path of another.
//! So the file it runs is compared with the one that is really at that path.

pub mod disk;
pub mod images;
pub mod origin;
pub mod sockets;

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use nix::fcntl::OFlag;

/// Where Flatpak puts programs: for everyone, then those that a program still runs although an update removed them.
const FLATPAKS: &str = "var/lib/flatpak/app";

/// The same, in a home.
const HOME_FLATPAKS: &str = ".local/share/flatpak/app";

/// Most folders looked at to find the program of a Flatpak.
const MAX_FOLDERS: usize = 4096;

/// Most programs remembered.
const MAX_KNOWN: usize = 256;

/// What a process said when it was asked, held so that it cannot change.
#[derive(Debug)]
pub struct Running {
    /// Its number.
    pub pid: u32,
    /// The path of its program, as it says.
    says: PathBuf,
    /// The program itself.
    program: File,
    /// The number of the process that started it, or that took it over.
    pub parent: u32,
    /// Who started it.
    pub user: u32,
}

impl Running {
    /// Asks the kernel about the process `pid`; `None` without the right to know, or if it is gone. It only reads `/proc`, which is in memory.
    pub fn of(pid: u32) -> Option<Self> {
        let exe = format!("/proc/{pid}/exe");
        let says = fs::read_link(&exe).ok()?;
        // Holds the program without reading it, whatever it becomes.
        let program = OpenOptions::new()
            .read(true)
            .custom_flags(OFlag::O_PATH.bits())
            .open(&exe)
            .ok()?;
        let status = fs::read(format!("/proc/{pid}/status")).ok()?;
        let (parent, user) = parent_and_user(&String::from_utf8_lossy(&status)).ok()?;
        Some(Self {
            pid,
            says,
            program,
            parent,
            user,
        })
    }

    /// The path of its program, as it says: enough to know its name. [`Programs::path`] checks it.
    #[must_use]
    pub fn says(&self) -> &Path {
        &self.says
    }

    /// The path of its program inside its AppImage, if it comes from one: [`Programs::path`] gives the AppImage.
    #[must_use]
    pub fn inside_image(&self) -> Option<&str> {
        self.says.to_str().filter(|says| images::is_inside(says))
    }
}

/// Finds the true path of programs.
#[derive(Debug, Default)]
pub struct Programs {
    /// Those of root found before: an update can move or remove the file of a program that still runs.
    known: HashMap<Identity, String>,
    /// The AppImages that run.
    images: images::Images,
}

/// A file, and not another one that was given its inode once it was gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Identity {
    device: u64,
    inode: u64,
    size: u64,
    /// When it was written, in seconds then nanoseconds.
    written: (i64, i64),
    /// When it was made, if the file system says it.
    made: Option<SystemTime>,
}

impl Identity {
    fn of(meta: &Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.len(),
            written: (meta.mtime(), meta.mtime_nsec()),
            made: meta.created().ok(),
        }
    }
}

/// Whether nobody but root can have made this file.
fn is_of_root(meta: &Metadata) -> bool {
    meta.uid() == 0 && meta.mode() & 0o022 == 0
}

fn is_same(path: &Path, meta: &Metadata) -> bool {
    // Not followed: the path of a program never ends with a link.
    fs::symlink_metadata(path)
        .is_ok_and(|other| (other.dev(), other.ino()) == (meta.dev(), meta.ino()))
}

impl Programs {
    /// The path of the program on this machine, whose root is `root`. For one that is not where it says,
    /// `/proc/<pid>/root/…`: where it is, as seen from here. `homes` are looked in for Flatpaks. What an AppImage holds is the AppImage.
    pub fn path(&mut self, running: &Running, root: &Path, homes: &[String]) -> String {
        if let Some(image) = self.image(running, root, homes) {
            return image;
        }
        let Ok(meta) = running.program.metadata() else {
            return elsewhere(running);
        };
        let id = Identity::of(&meta);
        let trusted = is_of_root(&meta);
        if let Some(path) = self.known.get(&id).filter(|_| trusted) {
            return path.clone();
        }
        let Some(path) = find(running, &meta, root, homes) else {
            return elsewhere(running);
        };
        if trusted {
            if self.known.len() >= MAX_KNOWN {
                self.known.clear();
            }
            self.known.insert(id, path.clone());
        }
        path
    }

    /// The file of the AppImage that `running` comes from; `None` if it comes from none.
    pub fn image(&mut self, running: &Running, root: &Path, homes: &[String]) -> Option<String> {
        self.images.of(running, root, homes)
    }
}

fn find(running: &Running, meta: &Metadata, root: &Path, homes: &[String]) -> Option<String> {
    let says = running.says.as_os_str().as_bytes();
    // The kernel says so of a file without a name any more.
    let was = says
        .strip_suffix(b" (deleted)")
        .filter(|_| meta.nlink() == 0);
    let path = Path::new(OsStr::from_bytes(was.unwrap_or(says)));
    let here = root.join(path.strip_prefix("/").ok()?);
    if is_same(&here, meta) {
        return Some(readable(path.as_os_str()));
    }
    // Replaced by an update while it runs. A user has no file of root to put there and delete.
    if was.is_some() && is_of_root(meta) {
        return Some(readable(path.as_os_str()));
    }
    let inside = path.strip_prefix("/app").ok()?;
    let mut left = MAX_FOLDERS;
    let system = std::iter::once(format!("/{FLATPAKS}"));
    let homes = homes.iter().map(|home| format!("{home}/{HOME_FLATPAKS}"));
    system.chain(homes).find_map(|flatpaks| {
        let start = root.join(flatpaks.trim_start_matches('/'));
        // The program, its architecture, its branch, and its version.
        let found = in_versions(&start, 4, inside, meta, &mut left)?;
        let found = found.strip_prefix(root).ok()?;
        Some(format!("/{}", readable(found.as_os_str())))
    })
}

/// Looks for the file under each folder `depth` levels down.
fn in_versions(
    folder: &Path,
    depth: u32,
    inside: &Path,
    meta: &Metadata,
    left: &mut usize,
) -> Option<PathBuf> {
    if depth == 0 {
        let path = folder.join("files").join(inside);
        return is_same(&path, meta).then_some(path);
    }
    for entry in fs::read_dir(folder).ok()?.flatten() {
        *left = left.checked_sub(1)?;
        // Links lead to the same folders by shorter names.
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            let found = in_versions(&entry.path(), depth - 1, inside, meta, left);
            if found.is_some() {
                return found;
            }
        }
    }
    None
}

/// The homes of people and of root in `/etc/passwd`, which only root writes.
pub fn homes(passwd: &str) -> BTreeSet<String> {
    let home = |line: &str| {
        let mut fields = line.split(':').skip(2);
        let uid: u32 = fields.next()?.parse().ok()?;
        let home = fields.nth(2)?.trim_end_matches('/');
        let person = uid == 0 || (uid >= 1000 && uid != 65534);
        (person && home.starts_with('/')).then(|| home.to_owned())
    };
    passwd.lines().filter_map(home).collect()
}

/// The root of this machine, to look for programs from.
///
/// A service sees a machine of its own: another `/tmp`, for one, where a program that others started from `/tmp` is not. So
/// this is the root as process 1 sees it, for whoever has the right to go through it, and `/` for the others.
#[must_use]
pub fn machine() -> &'static Path {
    let first = Path::new("/proc/1/root");
    if fs::read_dir(first).is_ok() {
        first
    } else {
        Path::new("/")
    }
}

/// The homes of the machine at `root`.
pub fn homes_of(root: &Path) -> Vec<String> {
    let passwd = fs::read(root.join("etc/passwd")).unwrap_or_default();
    homes(&String::from_utf8_lossy(&passwd))
        .into_iter()
        .collect()
}

fn elsewhere(running: &Running) -> String {
    let says = readable(running.says.as_os_str());
    format!(
        "/proc/{}/root/{}",
        running.pid,
        says.trim_start_matches('/')
    )
}

/// The parent of a process and its user, in what the kernel says of it.
fn parent_and_user(status: &str) -> io::Result<(u32, u32)> {
    let field = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name))?;
        // The user who started it comes first.
        line.split_ascii_whitespace().next()?.parse().ok()
    };
    // Its name comes before, and the process chose it; a new line in it is written `\n`.
    match (field("PPid:"), field("Uid:")) {
        (Some(parent), Some(user)) => Ok((parent, user)),
        _ => Err(io::Error::other("the kernel does not say who it is")),
    }
}

/// A file name as text. One that is not UTF-8 has its odd bytes written `\xff`, and its backslashes
/// doubled, so that two names never read the same.
pub fn readable(name: &OsStr) -> String {
    if let Some(name) = name.to_str() {
        return name.to_owned();
    }
    let mut text = String::new();
    for chunk in name.as_bytes().utf8_chunks() {
        text.push_str(&chunk.valid().replace('\\', "\\\\"));
        for byte in chunk.invalid() {
            // Writing to a `String` cannot fail.
            let _ = write!(text, "\\x{byte:02x}");
        }
    }
    text
}

#[cfg(test)]
mod tests;

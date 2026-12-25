//! The packages of Fedora and its family, in the SQLite database of RPM.
//!
//! The table `Packages` has one row for each: a *header*, as in the package file. It is a list of numbered tags, each
//! with a type, a count and where its values are, then the values. Files are described by several tags of the same
//! length, one value for each file.
//!
//! As with the database, a header may hold anything: every number is checked.

use std::io;

use nix::errno::Errno;
use nix::fcntl::OFlag;

use super::compare::{FILE, KIND, LINK};
use super::sqlite::{Database, Value};
use super::{Content, Expected, Package, PackagesError, Role, hexadecimal};
use crate::tree::Tree;

/// Where the database is: on Fedora, on older systems, and on those whose `/usr` cannot be changed.
const PLACES: [&str; 3] = [
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/lib/rpm/rpmdb.sqlite",
    "/usr/share/rpm/rpmdb.sqlite",
];

/// Most tags in a header, and most files in a package: far more than any has.
const MAX_TAGS: usize = 4096;
const MAX_FILES: usize = 4 * 1024 * 1024;

// The tags used here.
const NAME: u32 = 1000;
const VERSION: u32 = 1001;
const RELEASE: u32 = 1002;
const ARCH: u32 = 1022;
const FILE_STATES: u32 = 1029;
const FILE_MODES: u32 = 1030;
const FILE_DIGESTS: u32 = 1035;
const FILE_LINKS: u32 = 1036;
const FILE_FLAGS: u32 = 1037;
const FILE_USERS: u32 = 1039;
const FILE_VERIFY: u32 = 1045;
const FOLDER_OF: u32 = 1116;
const BASE_NAMES: u32 = 1117;
const FOLDERS: u32 = 1118;
const DIGEST_ALGORITHM: u32 = 5011;

// What a file is for.
const IS_SETTING: u32 = 1;
const IS_DOCUMENTATION: u32 = 1 << 1;
const MAY_BE_MISSING: u32 = 1 << 3;
/// It belongs to the package, which does not install it: a log.
const IS_GHOST: u32 = 1 << 6;

// What the package says may be compared: it leaves out what it changes itself.
const VERIFY_CONTENT: u32 = 1;
const VERIFY_LINK: u32 = 1 << 2;
const VERIFY_USER: u32 = 1 << 3;
const VERIFY_MODE: u32 = 1 << 6;

/// The state of a file that was installed, and that no other package replaced.
const INSTALLED: u8 = 0;

// The numbers of the kinds of hash.
const MD5: u32 = 1;
const SHA256: u32 = 8;
const SHA512: u32 = 10;

/// Where the database of the machine is, if it has one.
pub(super) fn place(tree: &Tree) -> Option<&'static str> {
    PLACES
        .into_iter()
        .find(|place| tree.at(place.as_bytes(), OFlag::O_PATH).is_ok())
}

/// The log of the database at `place`.
pub(super) fn log(place: &str) -> String {
    format!("{place}-wal")
}

/// Gives each package of the database at `place` to `each`.
pub(super) fn packages(
    tree: &Tree,
    place: &'static str,
    mut each: impl FnMut(Package),
) -> Result<(), PackagesError> {
    headers(tree, place, |header| {
        if let Some(package) = package(header)? {
            each(package);
        }
        Some(())
    })
}

/// Gives the path of each file of each package to `each`, those that it only claims as its own included.
pub(super) fn paths(
    tree: &Tree,
    place: &'static str,
    mut each: impl FnMut(Vec<u8>),
) -> Result<(), PackagesError> {
    headers(tree, place, |header| {
        let header = Header::read(header)?;
        let Some(names) = header.texts(BASE_NAMES) else {
            return Some(());
        };
        let folders = header.texts(FOLDERS)?;
        for (name, folder) in names.iter().zip(header.numbers(FOLDER_OF)?) {
            each([folders.get(usize::try_from(folder).ok()?)?, *name].concat());
        }
        Some(())
    })
}

/// Gives the header of each package to `each`, which says `None` of one that is damaged.
fn headers(
    tree: &Tree,
    place: &'static str,
    mut each: impl FnMut(&[u8]) -> Option<()>,
) -> Result<(), PackagesError> {
    let failed = |error: io::Error| PackagesError::read(place, error);
    let open = |path: &str| tree.at(path.as_bytes(), OFlag::O_RDONLY | OFlag::O_NONBLOCK);
    let file = open(place).map_err(|error| failed(error.into()))?;
    let log = match open(&log(place)) {
        Ok(log) => Some(log),
        Err(Errno::ENOENT) => None,
        Err(error) => return Err(failed(error.into())),
    };
    let database = Database::open(file, log).map_err(failed)?;
    let read = database.rows("Packages", |row| {
        let [_, Value::Bytes(header), ..] = row else {
            return Err(damaged());
        };
        each(header).ok_or_else(damaged)
    });
    read.map_err(failed)
}

fn damaged() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "a package is not described as RPM does",
    )
}

/// The package a header describes; `None` if it is damaged, `Some(None)` if it is not one: the keys that sign
/// packages are in the same table, without an architecture.
#[expect(clippy::option_option, reason = "damaged is not absent")]
fn package(header: &[u8]) -> Option<Option<Package>> {
    let header = Header::read(header)?;
    let name = |tag| {
        let text = header.texts(tag)?.first().copied()?;
        Some(String::from_utf8_lossy(text).into_owned())
    };
    let Some(arch) = name(ARCH) else {
        return Some(None);
    };
    let (name, version, release) = (name(NAME)?, name(VERSION)?, name(RELEASE)?);
    Some(Some(Package {
        name: format!("{name}-{version}-{release}.{arch}"),
        files: files(&header)?,
    }))
}

fn files(header: &Header<'_>) -> Option<Vec<Expected>> {
    let Some(names) = header.texts(BASE_NAMES) else {
        return Some(Vec::new());
    };
    let count = names.len();
    // One value for each file, or the header lies.
    fn all<T>(values: Vec<T>, count: usize) -> Option<Vec<T>> {
        (values.len() == count).then_some(values)
    }
    let folders = header.texts(FOLDERS)?;
    let folder_of = all(header.numbers(FOLDER_OF)?, count)?;
    let modes = all(header.numbers(FILE_MODES)?, count)?;
    let flags = all(header.numbers(FILE_FLAGS)?, count)?;
    let digests = all(header.texts(FILE_DIGESTS)?, count)?;
    let links = all(header.texts(FILE_LINKS)?, count)?;
    let users = all(header.texts(FILE_USERS)?, count)?;
    // Absent from some: everything may be compared, and everything is installed.
    let verify = match header.numbers(FILE_VERIFY) {
        Some(verify) => all(verify, count)?,
        None => vec![u32::MAX; count],
    };
    let states = match header.bytes(FILE_STATES) {
        Some(states) => all(states.to_vec(), count)?,
        None => vec![INSTALLED; count],
    };
    let algorithm = header
        .numbers(DIGEST_ALGORITHM)
        .and_then(|all| all.first().copied())
        .unwrap_or(MD5);
    let mut files = Vec::new();
    for n in 0..count {
        let folder = folders.get(usize::try_from(folder_of[n]).ok()?)?;
        let may = |what: u32| verify[n] & what != 0;
        let is = |what: u32| flags[n] & what != 0;
        let content = match modes[n] & KIND {
            FILE if may(VERIFY_CONTENT) => digest(algorithm, digests[n]),
            FILE => Content::Unknown,
            LINK if may(VERIFY_LINK) => Content::Link(links[n].to_vec()),
            LINK => Content::Unknown,
            // Folders and devices hold nothing of the package's.
            _ => continue,
        };
        if states[n] != INSTALLED || is(IS_GHOST) {
            continue;
        }
        files.push(Expected {
            path: [folder, names[n]].concat(),
            content,
            kind: modes[n] & KIND,
            permissions: may(VERIFY_MODE).then_some(modes[n]),
            of_root: may(VERIFY_USER) && users[n] == b"root",
            may_be_missing: is(MAY_BE_MISSING),
            role: if is(IS_SETTING) {
                Role::Setting
            } else if is(IS_DOCUMENTATION) {
                Role::Documentation
            } else {
                Role::Other
            },
        });
    }
    Some(files)
}

fn digest(algorithm: u32, text: &[u8]) -> Content {
    let known = match algorithm {
        MD5 => hexadecimal(text).map(Content::Md5),
        SHA256 => hexadecimal(text).map(Content::Sha256),
        SHA512 => hexadecimal(text).map(|sum| Content::Sha512(Box::new(sum))),
        _ => None,
    };
    known.unwrap_or(Content::Unknown)
}

/// A header: the tags, and the bytes their values are in.
struct Header<'h> {
    tags: Vec<Tag>,
    values: &'h [u8],
}

struct Tag {
    number: u32,
    kind: u32,
    at: usize,
    count: usize,
}

impl<'h> Header<'h> {
    /// Two counts, then sixteen bytes for each tag, then the values.
    fn read(bytes: &'h [u8]) -> Option<Self> {
        let number = |at: usize| {
            let four = bytes.get(at..)?.first_chunk()?;
            Some(u32::from_be_bytes(*four))
        };
        let size = |at: usize| usize::try_from(number(at)?).ok();
        let count = size(0).filter(|count| *count <= MAX_TAGS)?;
        let start = 8 + 16 * count;
        let values = bytes.get(start..start.checked_add(size(4)?)?)?;
        let tags = (0..count)
            .map(|n| {
                let at = 8 + 16 * n;
                Some(Tag {
                    number: number(at)?,
                    kind: number(at + 4)?,
                    at: size(at + 8)?,
                    count: size(at + 12).filter(|count| *count <= MAX_FILES)?,
                })
            })
            .collect::<Option<_>>()?;
        Some(Self { tags, values })
    }

    fn tag(&self, number: u32) -> Option<(&Tag, &'h [u8])> {
        let tag = self.tags.iter().find(|tag| tag.number == number)?;
        Some((tag, self.values.get(tag.at..)?))
    }

    /// Numbers of two or four bytes.
    fn numbers(&self, number: u32) -> Option<Vec<u32>> {
        let (tag, bytes) = self.tag(number)?;
        match tag.kind {
            3 => {
                let bytes = bytes.get(..2 * tag.count)?;
                let two = bytes.chunks_exact(2).filter_map(|two| two.first_chunk());
                Some(two.map(|two| u16::from_be_bytes(*two).into()).collect())
            }
            4 => {
                let bytes = bytes.get(..4 * tag.count)?;
                let four = bytes.chunks_exact(4).filter_map(|four| four.first_chunk());
                Some(four.map(|four| u32::from_be_bytes(*four)).collect())
            }
            _ => None,
        }
    }

    /// Bytes, or numbers of one byte.
    fn bytes(&self, number: u32) -> Option<&'h [u8]> {
        let (tag, bytes) = self.tag(number)?;
        matches!(tag.kind, 1 | 2 | 7).then_some(())?;
        bytes.get(..tag.count)
    }

    /// Texts, each ended by a zero: one, several, or one for each language.
    fn texts(&self, number: u32) -> Option<Vec<&'h [u8]>> {
        let (tag, bytes) = self.tag(number)?;
        matches!(tag.kind, 6 | 8 | 9).then_some(())?;
        let mut left = bytes;
        let mut texts = Vec::new();
        for _ in 0..tag.count {
            let end = left.iter().position(|byte| *byte == 0)?;
            texts.push(&left[..end]);
            left = &left[end + 1..];
        }
        Some(texts)
    }
}

#[cfg(test)]
mod tests;

//! Who may read or write a file, on Windows (ADR 0031).
//!
//! Linux says it with an owner and a mode, that the standard library reads. Windows has an access list, that it does not read, and calling the system
//! ourselves would take unsafe code. So this asks `icacls`, which comes with Windows, a few times when a program starts.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::sddl::{self, ADMINISTRATORS, Entry, SYSTEM};
use crate::tools::{self, run};

/// Installs Windows and its updates, and owns its files.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// They stand for whoever owns or makes the file, who is somebody else in the list.
const OWNERS: [&str; 2] = ["S-1-3-0", "S-1-3-4"];

/// Who is on an access list, and should not be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stranger {
    /// The file or the folder.
    pub path: PathBuf,
    /// Their SID, such as `S-1-1-0` for everyone; or why the list could not be read.
    pub who: String,
}

/// Whom to trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trusted {
    /// Windows and the administrators.
    Administrators,
    /// They, and whoever runs this program.
    AndUs,
}

impl Trusted {
    fn sids(self) -> io::Result<Vec<&'static str>> {
        let mut sids = vec![SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER];
        sids.extend(OWNERS);
        if self == Self::AndUs {
            let us = our_sid()?;
            sids.push(us);
            // The first administrator of the machine has a name of two letters in a list.
            if us.starts_with("S-1-5-21-") && us.ends_with("-500") {
                sids.push("LA");
            }
        }
        Ok(sids)
    }
}

/// Somebody else than Windows, the administrators and us who has any right on `folder`, even to read; `None` if there is nobody.
///
/// # Errors
///
/// Fails if the list cannot be read.
pub fn stranger(folder: &Path) -> io::Result<Option<Stranger>> {
    first(folder, false, Trusted::AndUs, |entry| entry.allows)
}

/// Somebody else than Windows, the administrators and us who may change what is in `folder`; `None` if there is nobody.
///
/// Those who may only write to the files that will be made there, a socket for one, are not strangers: somebody chose them.
///
/// # Errors
///
/// Fails if the list cannot be read.
pub fn stranger_who_writes(folder: &Path) -> io::Result<Option<Stranger>> {
    first(folder, false, Trusted::AndUs, |entry| {
        entry.here && entry.writes()
    })
}

/// As [`stranger_who_writes`], but for the account `known`.
///
/// # Errors
///
/// Fails if the list cannot be read.
pub fn stranger_who_writes_but(folder: &Path, known: Option<&str>) -> io::Result<Option<Stranger>> {
    first(folder, false, Trusted::AndUs, |entry| {
        entry.here && entry.writes() && Some(entry.who.as_str()) != known
    })
}

/// The SID that Windows gives to the service `name`, whether it exists or not.
///
/// # Errors
///
/// Fails if `sc` does not say it.
pub fn service_sid(name: &str) -> io::Result<String> {
    let answer = run(tools::command("sc").args(["showsid", name]))?;
    answer
        .split_whitespace()
        .find(|word| word.starts_with("S-1-5-80-"))
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("sc did not say the SID of the service"))
}

/// Somebody who is not `trusted`, and may change `folder` or anything in it, or put another folder in its place; `None` if there is nobody.
///
/// # Errors
///
/// Fails if the lists cannot be read.
pub fn stranger_who_writes_below(folder: &Path, trusted: Trusted) -> io::Result<Option<Stranger>> {
    let found = first(folder, true, trusted, Entry::writes)?;
    if found.is_some() {
        return Ok(found);
    }
    for above in folder.ancestors().skip(1) {
        let found = first(above, false, trusted, Entry::replaces)?;
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

/// Somebody else than Windows and the administrators who may change the file at `path`, add one next to it, or put another folder in place of one that leads to it;
/// `None` if there is nobody. The other files of its folder are not looked at.
///
/// # Errors
///
/// Fails if a list cannot be read.
pub fn stranger_who_changes(path: &Path) -> io::Result<Option<Stranger>> {
    let trusted = Trusted::Administrators;
    for (up, place) in path.ancestors().enumerate() {
        let found = if up < 2 {
            first(place, false, trusted, |entry| entry.here && entry.writes())?
        } else {
            first(place, false, trusted, Entry::replaces)?
        };
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

/// Leaves `folder` to Windows, the administrators and us.
///
/// # Errors
///
/// Fails if the list cannot be changed.
pub fn make_private(folder: &Path) -> io::Result<()> {
    let us = our_sid()?;
    let mut command = tools::command("icacls");
    command.arg(folder).args(["/inheritance:r", "/grant:r"]);
    command.args([SYSTEM, ADMINISTRATORS, us].map(|who| format!("*{who}:(OI)(CI)F")));
    run(command.arg("/q")).map(drop)
}

/// Whether this program runs as an administrator, or as Windows itself.
pub(crate) fn is_admin() -> bool {
    // It does not change while a program runs.
    static ARE_WE: OnceLock<bool> = OnceLock::new();
    *ARE_WE.get_or_init(|| {
        // The label of a program that was elevated, or of a service.
        run(tools::command("whoami").args(["/groups", "/fo", "csv", "/nh"])).is_ok_and(|groups| {
            ["\"S-1-16-12288\"", "\"S-1-16-16384\""]
                .iter()
                .any(|level| groups.contains(level))
        })
    })
}

/// The SID of who runs this program.
pub(crate) fn our_sid() -> io::Result<&'static str> {
    static US: OnceLock<String> = OnceLock::new();
    if let Some(us) = US.get() {
        return Ok(us);
    }
    // `"machine\name","S-1-5-21-…"`
    let answer = run(tools::command("whoami").args(["/user", "/fo", "csv", "/nh"]))?;
    let sid = answer
        .trim()
        .rsplit('"')
        .nth(1)
        .filter(|sid| sid.starts_with("S-1-"))
        .ok_or_else(|| io::Error::other("whoami did not say who we are"))?;
    Ok(US.get_or_init(|| sid.to_owned()))
}

/// The access list of `path`, and of all that it holds if `inside`, by path from the folder that `path` is in.
fn lists(path: &Path, inside: bool) -> io::Result<BTreeMap<PathBuf, Option<Vec<Entry>>>> {
    let answers = tempfile::tempdir()?;
    let answer = answers.path().join("list");
    let mut command = tools::command("icacls");
    // Without following links.
    command
        .arg(path)
        .arg("/save")
        .arg(&answer)
        .args(["/l", "/q"]);
    if inside {
        command.arg("/t");
    }
    run(&mut command)?;
    let found = read(&fs::read(&answer)?);
    if found.is_empty() {
        return Err(io::Error::other("icacls said nothing"));
    }
    Ok(found)
}

/// Two lines for each file, in UTF-16: its path, then its list.
fn read(answer: &[u8]) -> BTreeMap<PathBuf, Option<Vec<Entry>>> {
    let units: Vec<u16> = answer
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let text = String::from_utf16_lossy(&units);
    let mut lines = text.trim_start_matches('\u{feff}').lines();
    let mut found = BTreeMap::new();
    // The root of a disk has no name.
    while let (Some(path), Some(list)) = (lines.next(), lines.next()) {
        found.insert(PathBuf::from(path), sddl::entries(list));
    }
    found
}

/// The first entry that has a `right` it should not have, on `path`, and on all that it holds if `inside`.
fn first(
    path: &Path,
    inside: bool,
    trusted: Trusted,
    right: impl Fn(&Entry) -> bool,
) -> io::Result<Option<Stranger>> {
    let trusted = trusted.sids()?;
    let lists = lists(path, inside)?;
    Ok(lists.into_iter().find_map(|(path, list)| {
        let who = match list {
            None => "an access list that cannot be read".to_owned(),
            Some(list) => {
                let is_stranger =
                    |entry: &&Entry| right(entry) && !trusted.contains(&entry.who.as_str());
                list.iter().find(is_stranger)?.who.clone()
            }
        };
        Some(Stranger { path, who })
    }))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        Trusted, make_private, run, stranger, stranger_who_changes, stranger_who_writes,
        stranger_who_writes_below,
    };
    use crate::tools;

    const EVERYONE: &str = "S-1-1-0";

    fn grant(path: &Path, who: &str, right: &str) {
        let grant = format!("*{who}:{right}");
        run(tools::command("icacls")
            .arg(path)
            .args(["/grant:r", &grant]))
        .unwrap();
    }

    /// A folder left to us, with a file.
    fn private() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        make_private(dir.path()).unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "x").unwrap();
        (dir, file)
    }

    #[test]
    fn a_private_folder_has_no_stranger() {
        let (dir, file) = private();
        assert_eq!(stranger(dir.path()).unwrap(), None);
        assert_eq!(stranger(&file).unwrap(), None);
        assert_eq!(stranger_who_writes(dir.path()).unwrap(), None);
    }

    #[test]
    fn whoever_only_reads_is_a_stranger_to_what_is_private() {
        let (dir, _file) = private();
        grant(dir.path(), EVERYONE, "R");
        assert_eq!(stranger(dir.path()).unwrap().unwrap().who, EVERYONE);
        assert_eq!(stranger_who_writes(dir.path()).unwrap(), None);
    }

    #[test]
    fn whoever_may_write_to_the_files_was_chosen_and_not_whoever_writes_to_the_folder() {
        let (dir, _file) = private();
        grant(dir.path(), EVERYONE, "(OI)(IO)W");
        assert_eq!(stranger_who_writes(dir.path()).unwrap(), None);
        grant(dir.path(), EVERYONE, "(OI)W");
        let found = stranger_who_writes(dir.path()).unwrap().unwrap();
        assert_eq!(found.who, EVERYONE);
    }

    #[test]
    fn a_service_can_be_known_by_its_name() {
        let sid = super::service_sid("TrustedInstaller").unwrap();
        assert_eq!(sid, super::TRUSTED_INSTALLER);
        let (dir, _file) = private();
        let sid = super::service_sid("EventLog").unwrap();
        grant(dir.path(), &sid, "(OI)(CI)F");
        let stranger = |known| super::stranger_who_writes_but(dir.path(), known).unwrap();
        assert!(stranger(None).is_some());
        assert_eq!(stranger(Some(&sid)), None);
        grant(dir.path(), EVERYONE, "(OI)(CI)M");
        assert_eq!(stranger(Some(&sid)).unwrap().who, EVERYONE);
    }

    #[test]
    fn a_program_of_windows_is_changed_by_no_one_else() {
        let found = stranger_who_changes(Path::new(r"C:\Windows\System32\cmd.exe")).unwrap();
        assert_eq!(found, None);
        // Even we are a stranger to what only an administrator should change.
        let (_dir, file) = private();
        assert!(stranger_who_changes(&file).unwrap().is_some());
    }

    #[test]
    fn one_file_that_others_may_change_is_enough() {
        let (dir, file) = private();
        let below = |trusted| stranger_who_writes_below(dir.path(), trusted).unwrap();
        assert_eq!(below(Trusted::AndUs), None);
        // Even we are not trusted where only administrators should write.
        assert!(below(Trusted::Administrators).is_some());
        grant(&file, EVERYONE, "R");
        assert_eq!(below(Trusted::AndUs), None);
        grant(&file, EVERYONE, "M");
        let found = below(Trusted::AndUs).unwrap();
        assert_eq!(found.who, EVERYONE);
        assert!(found.path.ends_with("file"), "{found:?}");
    }

    #[test]
    fn program_files_are_left_to_administrators() {
        let defender = Path::new(r"C:\Program Files\Windows Defender");
        let found = stranger_who_writes_below(defender, Trusted::Administrators);
        assert_eq!(found.unwrap(), None);
    }

    #[test]
    fn a_folder_of_program_data_is_not() {
        let dir = tempfile::Builder::new()
            .prefix("tracewarden-test")
            .tempdir_in(r"C:\ProgramData")
            .unwrap();
        // Every folder made there lets the users of the machine add files.
        let found = stranger_who_writes(dir.path()).unwrap().unwrap();
        assert_eq!(found.who, "S-1-5-32-545");
    }

    #[test]
    fn what_does_not_exist_is_an_error() {
        assert!(stranger(Path::new(r"C:\nowhere\at\all")).is_err());
    }
}

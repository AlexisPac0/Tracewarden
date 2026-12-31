//! `tracewarden packages` (TW-SUP-001, ADR 0065): the packages of npm and of Python that are here, compared with the public list of those that are malicious.
//!
//! **Nothing about this machine is sent.** The whole list is downloaded, when someone asks for it, and the comparison is made here. `curl`, that both systems have, fetches it.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;
use tw_audit::installed::{self, Installed, Packages, Registry};
use tw_schema::Timestamp;

use crate::status::{escape, plural, to_json};

/// Where the list is: `.github/workflows/lists.yml` makes it each day, from <https://osv.dev>.
const ADDRESS: &str =
    "https://raw.githubusercontent.com/AlexisPac0/Tracewarden/lists/malicious-packages.txt";

/// What its first line starts with, and what its last one is.
const FORMAT: &str = "tw.packages/1 ";
const END: &str = "end";

/// Largest list. It has 6 MB in December 2026.
const MOST_BYTES: u64 = 64 * 1024 * 1024;

/// Fewest names of a list that makes sense: one that was emptied says that all is well.
const FEWEST: usize = 1000;

/// After how many days it is said to be old. New packages are found every day.
const OLD: i128 = 3;

/// The file, in the folder of Tracewarden of a person.
const FILE: &str = "malicious-packages.txt";

#[cfg(unix)]
const FOLDER: &str = ".local/share/tracewarden";
#[cfg(windows)]
const FOLDER: &str = r"AppData\Local\Tracewarden";

#[cfg(unix)]
const CURL: &str = "/usr/bin/curl";
#[cfg(windows)]
const CURL: &str = r"C:\Windows\System32\curl.exe";

/// The list of the malicious packages.
#[derive(Debug)]
pub struct List {
    text: String,
    made: Timestamp,
    names: usize,
}

/// A package that is on the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bad {
    /// Which one, and where.
    #[serde(flatten)]
    pub package: Installed,
    /// Whether only this version is malicious: an honest package that someone took over for a while.
    pub only_this_version: bool,
}

/// What was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Checked {
    /// Those that are on the list.
    pub bad: Vec<Bad>,
    /// How many packages were compared.
    pub looked_at: usize,
    /// Whether some folders were not looked at, as there are too many.
    pub is_cut: bool,
    /// When the list was made.
    pub list_made: Timestamp,
    /// How many names it has.
    pub list_names: usize,
    /// Whether it is a few days old.
    pub is_old: bool,
}

impl List {
    /// Understands `text`.
    fn new(text: String) -> Result<Self, String> {
        let first = text.lines().next().unwrap_or_default();
        let made = first
            .strip_prefix(FORMAT)
            .and_then(|made| serde_json::from_value(made.trim().into()).ok())
            .ok_or("it is not a list of packages")?;
        if text.lines().next_back() != Some(END) {
            return Err("its end is missing".to_owned());
        }
        // The first line, the last one, and the name of each registry.
        let names = text.lines().count().saturating_sub(4);
        if names < FEWEST {
            return Err(format!("it only has {names} names"));
        }
        Ok(Self { text, made, names })
    }

    /// Reads the one at `path`.
    fn read(path: &Path) -> io::Result<Result<Self, String>> {
        let mut text = String::new();
        fs::File::open(path)?
            .take(MOST_BYTES + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > MOST_BYTES {
            return Ok(Err("it is too long".to_owned()));
        }
        Ok(Self::new(text))
    }

    /// The names of `registry`, each alone or followed by a space and a version.
    fn of(&self, registry: Registry) -> HashSet<&str> {
        let name = match registry {
            Registry::Npm => "npm:",
            Registry::Pypi => "pypi:",
        };
        let lines = self.text.lines().skip_while(|line| *line != name).skip(1);
        lines
            .take_while(|line| !line.ends_with(':') && *line != END)
            .collect()
    }
}

/// Compares `packages` with `list`.
fn compare(packages: Packages, list: &List, now: Timestamp) -> Checked {
    let (npm, pypi) = (list.of(Registry::Npm), list.of(Registry::Pypi));
    let looked_at = packages.found.len();
    let bad = packages.found.into_iter().filter_map(|package| {
        let names = match package.registry {
            Registry::Npm => &npm,
            Registry::Pypi => &pypi,
        };
        let is_whole = names.contains(&*package.name);
        let is_version = || names.contains(&*format!("{} {}", package.name, package.version));
        (is_whole || is_version()).then_some(Bad {
            only_this_version: !is_whole,
            package,
        })
    });
    const DAY: i128 = 24 * 3600 * 1_000_000_000;
    Checked {
        bad: bad.collect(),
        looked_at,
        is_cut: packages.is_cut,
        list_made: list.made,
        list_names: list.names,
        is_old: now.as_unix_nanos() - list.made.as_unix_nanos() > OLD * DAY,
    }
}

fn home() -> Result<PathBuf, String> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    home.map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .ok_or_else(|| "nothing says where your home is".to_owned())
}

/// Why nothing was compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trouble {
    /// There is no list yet.
    NoList,
    /// Something else, in words.
    Failed(String),
}

impl From<String> for Trouble {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

/// Looks at the packages in `folder`, or in the home of whoever asks and where they are put for everyone, and compares them with the list at `list`, or the one that was
/// downloaded. It opens no connection.
///
/// # Errors
///
/// Fails if there is no list, or if it cannot be understood.
pub fn check(folder: Option<&Path>, list: Option<&Path>) -> Result<Checked, Trouble> {
    let home = home()?;
    let path = list.map_or_else(|| home.join(FOLDER).join(FILE), Path::to_path_buf);
    let list = match List::read(&path) {
        Ok(list) => list,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(Trouble::NoList),
        Err(error) => Err(error.to_string()),
    };
    let list = list.map_err(|why| format!("cannot use the list in {}: {why}", path.display()))?;
    let folders = match folder {
        Some(folder) => vec![folder.to_path_buf()],
        None => [vec![home], installed::of_everyone()].concat(),
    };
    Ok(compare(
        installed::installed(&folders),
        &list,
        Timestamp::now(),
    ))
}

/// Downloads the list, in place of the one that is there. **The only connection that `tracewarden` ever opens**, and only when it is asked to. Gives what to print.
///
/// # Errors
///
/// Fails if it cannot be downloaded or is no list: the one that was there stays.
pub fn update() -> Result<String, String> {
    let folder = home()?.join(FOLDER);
    let to = folder.join(FILE);
    let new = folder.join(format!("{FILE}.new"));
    let failed = |error: io::Error| format!("{}: {error}", folder.display());
    fs::create_dir_all(&folder).map_err(failed)?;
    let fetched = fetch(&new);
    let list = fetched.and_then(|()| List::read(&new).map_err(failed)?);
    let list = match list {
        Ok(list) => list,
        Err(why) => {
            let _ = fs::remove_file(&new);
            return Err(format!("cannot download the list: {why}"));
        }
    };
    fs::rename(&new, &to).map_err(failed)?;
    Ok(format!(
        "The list of {} is there: {} malicious packages.\n",
        day(list.made),
        list.names
    ))
}

fn fetch(to: &Path) -> Result<(), String> {
    let mut curl = Command::new(CURL);
    curl.args(["--fail", "--silent", "--show-error", "--location"])
        // Nothing else than the web, encrypted, wherever it is sent.
        .args(["--proto", "=https", "--max-redirs", "3"])
        .args(["--connect-timeout", "20", "--max-time", "300"])
        .args(["--max-filesize", &MOST_BYTES.to_string()])
        .args(["--user-agent", "tracewarden", "--output"])
        .arg(to)
        // Four times less to download.
        .args(["--compressed", ADDRESS])
        .stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        // `CREATE_NO_WINDOW`: the application would show one.
        curl.creation_flags(0x0800_0000);
    }
    let out = curl
        .output()
        .map_err(|error| format!("cannot start {CURL}: {error}"))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    let said = said.trim().trim_start_matches("curl: ");
    Err(if said.is_empty() {
        out.status.to_string()
    } else {
        escape(said)
    })
}

/// `2026-12-31` for a moment of that day.
fn day(at: Timestamp) -> String {
    at.to_string().chars().take(10).collect()
}

/// Why nothing was compared, for a person to read.
#[must_use]
pub fn render_trouble(trouble: &Trouble) -> String {
    match trouble {
        Trouble::NoList => "there is no list to compare with yet. `tracewarden packages --update` downloads it, about 2 MB, from the page of Tracewarden on GitHub. Nothing about this machine is sent".to_owned(),
        Trouble::Failed(why) => why.clone(),
    }
}

/// What was found as JSON, ending with a newline.
#[must_use]
pub fn render_json(checked: &Checked) -> String {
    to_json(checked)
}

/// What was found for a person to read, ending with a newline.
#[must_use]
pub fn render_text(checked: &Checked) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = writeln!(
        out,
        "{} of npm and Python compared with the list of {}, that has {} names. Nothing was run, and nothing was sent.",
        plural(checked.looked_at as u64, "package", "packages"),
        day(checked.list_made),
        checked.list_names
    );
    if checked.is_cut {
        out.push_str(
            "There are too many folders here, and some were left out: give a smaller one.\n",
        );
    }
    if checked.is_old {
        out.push_str("The list is a few days old, and new packages come every day: `tracewarden packages --update` downloads the one of today.\n");
    }
    if checked.bad.is_empty() {
        out.push_str("\nNone is on the list.\n");
        return out;
    }
    out.push_str("\nTHESE ARE MALICIOUS. What they do is done when they are installed: what this machine could read is no secret any more.\n");
    for bad in &checked.bad {
        let package = &bad.package;
        let registry = match package.registry {
            Registry::Npm => "npm",
            Registry::Pypi => "Python",
        };
        let _ = writeln!(
            out,
            "\n  {} {} ({registry}){}\n    {}",
            escape(&package.name),
            escape(&package.version),
            if bad.only_this_version {
                ", in this version only"
            } else {
                ""
            },
            escape(&package.folder)
        );
    }
    out.push_str("\nWhat to do: tracewarden learn malicious-packages\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(npm: &[&str], pypi: &[&str]) -> String {
        let filler: Vec<String> = (0..FEWEST).map(|number| format!("zz-{number}")).collect();
        format!(
            "{FORMAT}2026-12-31T00:49:41Z\nnpm:\n{}\n{}\npypi:\n{}\n{END}\n",
            npm.join("\n"),
            filler.join("\n"),
            pypi.join("\n")
        )
    }

    fn packages(all: &[(Registry, &str, &str)]) -> Packages {
        let found = all.iter().map(|(registry, name, version)| Installed {
            registry: *registry,
            name: (*name).to_owned(),
            version: (*version).to_owned(),
            folder: "/home/al/app".to_owned(),
        });
        Packages {
            found: found.collect(),
            is_cut: false,
        }
    }

    const NOW: &str = "2026-12-31T12:00:00Z";

    fn at(time: &str) -> Timestamp {
        serde_json::from_value(time.into()).unwrap()
    }

    #[test]
    fn a_package_is_bad_as_a_whole_or_in_one_version() {
        let list = List::new(text(&["chalk 5.6.1", "fake-chalk"], &["requessts"])).unwrap();
        let all = packages(&[
            (Registry::Npm, "chalk", "5.6.1"),
            (Registry::Npm, "chalk", "5.6.2"),
            (Registry::Npm, "fake-chalk", "1.0.0"),
            (Registry::Npm, "requessts", "1.0.0"),
            (Registry::Pypi, "requessts", "1.0.0"),
            (Registry::Pypi, "fake-chalk", "1.0.0"),
        ]);
        let checked = compare(all, &list, at(NOW));
        let shown: Vec<_> = checked
            .bad
            .iter()
            .map(|bad| {
                let package = &bad.package;
                (&*package.name, &*package.version, bad.only_this_version)
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("chalk", "5.6.1", true),
                ("fake-chalk", "1.0.0", false),
                ("requessts", "1.0.0", false)
            ]
        );
        assert_eq!((checked.looked_at, checked.is_old), (6, false));
        let said = render_text(&checked);
        assert!(
            said.contains("chalk 5.6.1 (npm), in this version only"),
            "{said}"
        );
        assert!(said.contains("the list of 2026-12-31"));
        assert!(compare(Packages::default(), &list, at("2027-01-05T00:00:00Z")).is_old);
    }

    #[test]
    fn a_list_that_was_cut_or_emptied_is_refused() {
        let whole = text(&["a"], &["b"]);
        assert_eq!(List::new(whole.clone()).unwrap().names, FEWEST + 2);
        for (bad, why) in [
            (String::new(), "not a list"),
            ("<html>".to_owned(), "not a list"),
            (whole.replace("\nend\n", "\n"), "its end"),
            (
                format!("{FORMAT}2026-12-31T00:49:41Z\nnpm:\npypi:\nend\n"),
                "0 names",
            ),
        ] {
            let said = List::new(bad).unwrap_err();
            assert!(said.contains(why), "{said}");
        }
    }

    #[test]
    fn what_a_package_is_called_cannot_change_the_terminal() {
        let list = List::new(text(&["\u{1b}[2Jx"], &[])).unwrap();
        let all = packages(&[(Registry::Npm, "\u{1b}[2Jx", "1")]);
        let said = render_text(&compare(all, &list, at(NOW)));
        assert!(!said.contains('\u{1b}'), "{said:?}");
    }

    #[test]
    fn a_folder_is_compared_with_a_list_that_is_given() {
        let folder = tempfile::tempdir().unwrap();
        let package = folder.path().join("node_modules/fake-chalk");
        fs::create_dir_all(&package).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{"name":"fake-chalk","version":"1.0.0"}"#,
        )
        .unwrap();
        let list = folder.path().join("list.txt");
        assert_eq!(
            check(Some(folder.path()), Some(&list)),
            Err(Trouble::NoList)
        );
        fs::write(&list, text(&["fake-chalk"], &[])).unwrap();
        let checked = check(Some(folder.path()), Some(&list)).unwrap();
        assert_eq!((checked.looked_at, checked.bad.len()), (1, 1));
        fs::write(&list, "x").unwrap();
        assert!(matches!(
            check(Some(folder.path()), Some(&list)),
            Err(Trouble::Failed(why)) if why.contains("cannot use the list")
        ));
    }
}

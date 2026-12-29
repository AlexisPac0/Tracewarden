//! `tracewarden decoys` (TW-DEC-002): false secrets that nobody has a reason to open (ADR 0056).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::Serialize;
use tw_deception::{Decoy, Kind, Put, Wording};

use crate::language::Language;
use crate::status::{escape, plural, to_json};

/// The home of whoever runs this.
///
/// # Errors
///
/// Fails if nothing says where it is, and through `sudo`: the decoys would go in the home of root, or be written by root in the one of someone else.
pub fn home() -> Result<PathBuf, String> {
    if std::env::var_os("SUDO_USER").is_some() && tw_os::is_admin() {
        return Err("run it without sudo: the decoys go in your own home".to_owned());
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    home.map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .ok_or_else(|| "nothing says where your home is".to_owned())
}

/// The language that a decoy is written in.
#[must_use]
pub fn wording(language: Language) -> Wording {
    match language {
        Language::English => Wording::English,
        Language::French => Wording::French,
    }
}

/// The decoys as JSON, ending with a newline.
#[must_use]
pub fn render_json(decoys: &[Decoy]) -> String {
    #[derive(Serialize)]
    struct Found<'a> {
        decoys: &'a [Decoy],
    }
    to_json(&Found { decoys })
}

/// The decoys for a person to read, ending with a newline.
#[must_use]
pub fn render_text(decoys: &[Decoy]) -> String {
    if decoys.is_empty() {
        return "No decoy in your home. `tracewarden decoys put` puts three false secrets there: a program that opens one is looking for yours.\n".to_owned();
    }
    let mut out = String::new();
    for decoy in decoys {
        out.push_str(&line(decoy));
    }
    out.push_str("They open nothing. A program that reads one raises an alert, and so do you if you open one.\n");
    out
}

/// Puts what is missing, and says what became of each. An error if one is not there in the end.
///
/// # Errors
///
/// Fails if one could not be written, with what was done of the others.
pub fn put(home: &Path, wording: Wording) -> Result<String, String> {
    let mut out = String::new();
    let mut missing = 0;
    let mut new = 0;
    // Writing to a `String` cannot fail.
    for one in tw_deception::put(home, wording) {
        match one {
            Put::New(decoy) => {
                new += 1;
                out.push_str(&line(&decoy));
            }
            Put::Known(decoy) => {
                let _ = write!(out, "{}", line(&decoy).replace('\n', ", there already\n"));
            }
            Put::Taken(path) => {
                missing += 1;
                let _ = writeln!(
                    out,
                    "  {}  is a file of yours, and was left alone",
                    shown(&path)
                );
            }
            Put::Failed(path, error) => {
                missing += 1;
                let _ = writeln!(out, "  {}  cannot be written: {error}", shown(&path));
            }
        }
    }
    if new > 0 {
        out.push_str(
            "They open nothing, and are watched within 30 seconds. To try, open one yourself: an alert comes.\nNever write in them: what you write would be yours, and not a decoy any more.\n",
        );
    }
    if missing > 0 {
        return Err(format!(
            "{} not put:\n{out}",
            plural(missing, "decoy was", "decoys were")
        ));
    }
    Ok(out)
}

/// Takes them away, and says what became of each.
///
/// # Errors
///
/// Fails if one is still there, with what was done of the others.
pub fn remove(home: &Path) -> Result<String, String> {
    let mut out = String::new();
    let mut left = 0;
    let done = tw_deception::remove(home);
    if done.is_empty() {
        return Ok("No decoy in your home.\n".to_owned());
    }
    for (decoy, done) in done {
        let path = shown(&decoy.path);
        // Writing to a `String` cannot fail.
        let _ = match done {
            Ok(()) => writeln!(out, "  {path}  removed"),
            Err(error) => {
                left += 1;
                writeln!(out, "  {path}  cannot be removed: {error}")
            }
        };
    }
    if left > 0 {
        return Err(format!(
            "{} still there:\n{out}",
            plural(left, "decoy is", "decoys are")
        ));
    }
    Ok(out)
}

fn line(decoy: &Decoy) -> String {
    let what = match decoy.kind {
        Kind::Passwords => "false passwords",
        Kind::Wallet => "the false key of a wallet",
        Kind::Cloud => "the false keys of an Amazon account",
    };
    format!("  {}  {what}\n", shown(&decoy.path))
}

fn shown(path: &Path) -> String {
    escape(&path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_says_what_became_of_each() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        assert!(render_text(&tw_deception::list(home)).starts_with("No decoy in your home."));
        assert_eq!(remove(home).unwrap(), "No decoy in your home.\n");

        std::fs::write(home.join("passwords.txt"), "mine\n").unwrap();
        let said = put(home, wording(Language::English)).unwrap_err();
        assert!(said.starts_with("1 decoy was not put:\n"), "{said}");
        assert!(
            said.contains("passwords.txt  is a file of yours, and was left alone\n"),
            "{said}"
        );
        std::fs::remove_file(home.join("passwords.txt")).unwrap();
        let said = put(home, wording(Language::English)).unwrap();
        assert!(said.contains("passwords.txt  false passwords\n"), "{said}");
        assert!(
            said.contains("rootkey.csv  the false keys of an Amazon account, there already\n"),
            "{said}"
        );

        let there = tw_deception::list(home);
        assert_eq!(render_text(&there).lines().count(), 4);
        let json: serde_json::Value = serde_json::from_str(&render_json(&there)).unwrap();
        assert_eq!(json["decoys"][1]["kind"], "wallet");
        assert_eq!(remove(home).unwrap().matches("removed").count(), 3);
        assert!(tw_deception::list(home).is_empty());
    }
}

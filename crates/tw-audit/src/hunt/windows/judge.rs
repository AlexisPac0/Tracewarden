//! What starts by itself, judged by what it runs and by who signed it.
//!
//! What Microsoft made and that is where Microsoft puts it is left out. What someone else signed, or nobody, is shown to the owner of the
//! machine, who alone knows. It is a sign if it is where only Windows should be.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;

use tw_os::command::{odd, words};
use tw_schema::Trace;
use tw_schema::alert::Severity;

use super::{At, Kind, Maker, Notes, Person, Place, Start, is_here, shortened, starts_with};

const FEATURE: &str = "TW-WIN-003";

const HOSTILE: Kind = Kind {
    feature: FEATURE,
    check: "hostile_command",
    title: "Something that starts by itself does what intruders do",
    severity: Severity::High,
    why: "Each time, it fetches a program and runs it, reads passwords, deletes the backups or tells the antivirus to look away",
    honest: "nearly never",
    next: "do not run it. Unplug the network, then read `tracewarden learn windows-already-inside`",
};

const IN_A_CODE: Kind = Kind {
    feature: "TW-WIN-019",
    check: "coded_command",
    title: "Something that starts by itself has its command in a code",
    severity: Severity::Medium,
    why: "Nobody reads it in a list, which is the reason to do it. It is shown decoded here",
    honest: "some tools of companies",
    next: "read what it does. If you do not know it, turn it off: Autoruns, by Microsoft, shows where",
};

const ODD_PLACE: Kind = Kind {
    feature: FEATURE,
    check: "odd_place",
    title: "Something starts by itself from a folder where no program is installed",
    severity: Severity::High,
    why: "Temporary and public folders, and Downloads, are where things are dropped. What is installed goes elsewhere",
    honest: "a program that you never moved out of Downloads, or an update that waits for a restart",
    next: "if you do not know the file, send it to nobody and do not open it: have it looked at by your antivirus",
};

const FROM_AFAR: Kind = Kind {
    feature: FEATURE,
    check: "from_another_machine",
    title: "Something that starts by itself is on another machine",
    severity: Severity::High,
    why: "Whoever holds that machine changes what runs on yours, and nothing is left on your disk",
    honest: "the machine of a company, or your own server",
    next: "if you do not know the machine that is named, unplug the network and see `tracewarden learn windows-already-inside`",
};

const CHANGED: Kind = Kind {
    feature: FEATURE,
    check: "changed_program",
    title: "A program that starts by itself was changed after it was signed",
    severity: Severity::High,
    why: "Its signature says who made it, and no longer matches: something was put into it",
    honest: "nearly never; a disk that fails does it too",
    next: "for one of Windows, `sfc /scannow` as an administrator puts it back. Install any other again from its site",
};

const STRANGER: Kind = Kind {
    feature: FEATURE,
    check: "stranger",
    title: "A program in the folder of Windows starts by itself, and nobody signed it",
    severity: Severity::High,
    why: "Everything there is signed. Something put among it passes for a part of Windows",
    honest: "an old driver, or a tool of a server put there by hand",
    next: "`Get-Item FILE | Format-List *Time*` in PowerShell says when it came. If you do not know it, see `tracewarden learn windows-already-inside`",
};

const PASSWORDS: Kind = Kind {
    feature: "TW-IDN-009",
    check: "sees_passwords",
    title: "Windows gives each password to a program that nobody signed",
    severity: Severity::High,
    why: "What checks the logins, or shares files, is given the passwords in clear text: Mimikatz comes with one that writes them down",
    honest: "a reader of cards or fingerprints, on an old machine",
    next: "if you do not know it, unplug the network and change your passwords from another device",
};

const COMPONENT: Kind = Kind {
    feature: FEATURE,
    check: "in_place_of_component",
    title: "A file of a user is loaded in place of a part of Windows",
    severity: Severity::High,
    why: "Any program that asks for this part is given the file instead, without being changed itself",
    honest: "a tool that adds something to the Explorer, and that nobody signed",
    next: "if you do not know the file, remove the key that is named, then look for how it came",
};

/// Something that starts by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Begins {
    /// Where it is said.
    pub(super) place: String,
    /// The same, for whoever sets it aside.
    pub(super) at: At,
    /// What it runs.
    pub(super) command: String,
    /// The folder of the person for whom it starts, if it is for one.
    pub(super) home: Option<String>,
    pub(super) role: Role,
}

/// What it can do once started, more than any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Plain,
    /// It is given the passwords.
    Passwords,
    /// It is loaded in place of a part of Windows.
    Component,
}

/// What a signature says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Signed {
    By(String),
    ByNobody,
    /// It says who, and it is not true any more.
    Changed,
    Gone,
    /// Windows could not say.
    Unknown,
}

const MICROSOFT: &str = "Microsoft Corporation";

/// Folders where Microsoft installs, in lower case.
const OF_MICROSOFT: &[&str] = &[
    r"c:\windows\",
    r"c:\program files\",
    r"c:\program files (x86)\",
    r"c:\programdata\microsoft\",
];

/// Programs of Windows that only load another file, or run a script that is not one of the usual kinds: what they are asked says everything.
const CARRIERS: &[&str] = &["rundll32", "regsvr32"];

/// What a script ends with.
const SCRIPTS: &[&str] = &[
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py",
];

/// Judges all that starts by itself.
pub(super) fn all(place: &Place<'_>, begins: Vec<Begins>, done: &AtomicU64, notes: &mut Notes) {
    notes.done.begins = begins.len() as u64;
    let mut rest = Vec::new();
    for one in begins {
        let command = expanded(&one.command, one.home.as_deref());
        let file = target(&command);
        if !is_sign(place, &one, &command, file.as_deref(), notes) {
            rest.push((one, command, file));
        }
    }
    let mut files: Vec<String> = rest
        .iter()
        .filter_map(|(_, _, file)| file.clone())
        .filter(|file| is_here(file))
        .collect();
    files.sort_by_key(|file| file.to_lowercase());
    files.dedup_by_key(|file| file.to_lowercase());
    let signatures = match place.look.signed(&files, done) {
        Ok(said) => signatures(&said),
        Err(why) => {
            notes.unknown(format!("who signed what starts by itself: {why}"));
            BTreeMap::new()
        }
    };
    notes.done.signatures = signatures.len() as u64;
    for (one, command, file) in rest {
        let signed = file.as_ref().map(|file| {
            let signed = signatures.get(&file.to_lowercase());
            signed.cloned().unwrap_or(Signed::Unknown)
        });
        by_maker(one, &command, file.as_deref(), signed, notes);
    }
}

/// Whether what it runs is a sign by itself, whoever made it.
fn is_sign(
    place: &Place<'_>,
    one: &Begins,
    command: &str,
    file: Option<&str>,
    notes: &mut Notes,
) -> bool {
    let shown = |command: &str| format!("{}: {}", one.place, shortened(command));
    if let Some(seen) = odd::look_through(command) {
        notes.sign(kind(seen.what), shown(&seen.command));
        return true;
    }
    if file.is_some_and(|file| file.starts_with(r"\\")) {
        notes.sign(&FROM_AFAR, shown(command));
        return true;
    }
    if odd::is_open_to_all(command) {
        notes.sign(&ODD_PLACE, shown(command));
        return true;
    }
    // Down to the script that it runs. Those of Windows are signed.
    let script = file.filter(|file| is_script(file) && !starts_with(file, r"C:\Windows\"));
    let Some(text) = script.and_then(|file| place.text(file, notes)) else {
        return false;
    };
    let Some(seen) = odd::look_in_script(&text) else {
        return false;
    };
    notes.sign(
        kind(seen.what),
        format!(
            "{}, that {} runs",
            shown(&seen.command),
            file.unwrap_or_default()
        ),
    );
    true
}

fn kind(what: Trace) -> &'static Kind {
    match what {
        Trace::EncodedCommand => &IN_A_CODE,
        _ => &HOSTILE,
    }
}

fn by_maker(
    one: Begins,
    command: &str,
    file: Option<&str>,
    signed: Option<Signed>,
    notes: &mut Notes,
) {
    let in_windows = file.is_some_and(|file| starts_with(file, r"C:\Windows\"));
    let shown = || format!("{}: {}", one.place, shortened(command));
    let made_by = match signed {
        // Moved elsewhere, one of Microsoft would load what is beside it.
        Some(Signed::By(name))
            if name == MICROSOFT && file.is_some_and(is_at_home) && !names_a_stranger(command) =>
        {
            return;
        }
        Some(Signed::By(name)) => Maker::Known(name),
        Some(Signed::Changed) => return notes.sign(&CHANGED, shown()),
        Some(Signed::ByNobody) => {
            let kind = match one.role {
                Role::Passwords => Some(&PASSWORDS),
                Role::Component => Some(&COMPONENT),
                Role::Plain => in_windows.then_some(&STRANGER),
            };
            if let Some(kind) = kind {
                return notes.sign(kind, shown());
            }
            Maker::Nobody
        }
        // Removed without its key: Windows and programs leave many, where only an administrator could put something in their place.
        Some(Signed::Gone) if file.is_some_and(is_at_home) || one.role != Role::Plain => return,
        Some(Signed::Gone) => Maker::Gone,
        Some(Signed::Unknown) | None => Maker::Unknown,
    };
    notes.done.starts.push(Start {
        place: one.place,
        runs: shortened(command),
        made_by: Some(made_by),
    });
}

/// Whether `file` is where Microsoft installs.
fn is_at_home(file: &str) -> bool {
    let lower = file.to_lowercase();
    OF_MICROSOFT.iter().any(|home| lower.starts_with(home))
        || lower.contains(r"\appdata\local\microsoft\")
}

/// Whether a command names, after its program, something that did not come with Windows: a file elsewhere, or a site.
fn names_a_stranger(command: &str) -> bool {
    let lower = command.to_lowercase();
    let rest = &lower[odd::program(&lower).len().min(lower.len())..];
    rest.contains("http:")
        || rest.contains("https:")
        || rest.match_indices(r":\").any(|(at, _)| {
            // `C:\Windows` alone is one of them too.
            let path = rest.get(at.saturating_sub(1)..).unwrap_or_default();
            let path = path.replace(['"', ' '], r"\");
            let path = format!(r"{path}\");
            !OF_MICROSOFT
                .iter()
                .any(|home| path.starts_with(&home.replace(' ', r"\")))
        })
}

/// What `signed.ps1` says, by file in lower case.
fn signatures(said: &str) -> BTreeMap<String, Signed> {
    let one = |line: &str| {
        let mut fields = line.split('\u{1f}');
        let file = fields.next()?.to_lowercase();
        let (status, subject) = (fields.next()?, fields.next()?);
        let signed = match status {
            "Valid" => Signed::By(organisation(subject).to_owned()),
            // The second: by someone that Windows does not know. The others: it cannot sign this kind of file.
            "NotSigned" | "NotTrusted" | "UnknownError" | "NotSupportedFileFormat" => {
                Signed::ByNobody
            }
            "HashMismatch" => Signed::Changed,
            "Gone" => Signed::Gone,
            _ => Signed::Unknown,
        };
        Some((file, signed))
    };
    said.lines().filter_map(one).collect()
}

/// `Docker Inc` for `CN=Docker Inc, O="Docker Inc", L=…`: who asked for the certificate.
fn organisation(subject: &str) -> &str {
    let part = |name: &str| {
        let mut rest = subject;
        loop {
            let (this, after) = field(rest);
            if let Some(value) = this.trim_start().strip_prefix(name) {
                return Some(value.trim_matches('"')).filter(|value| !value.is_empty());
            }
            rest = after?;
        }
    };
    // What a well known seller of certificates writes for people alone.
    let is_name = |name: &&str| *name != "Open Source Developer";
    let found = part("O=").filter(is_name).or_else(|| part("CN="));
    found.unwrap_or(subject)
}

/// Up to the first comma that is not between quotes, and what comes after.
fn field(text: &str) -> (&str, Option<&str>) {
    let mut is_quoted = false;
    for (at, c) in text.char_indices() {
        match c {
            '"' => is_quoted = !is_quoted,
            ',' if !is_quoted => return (&text[..at], Some(&text[at + 1..])),
            _ => {}
        }
    }
    (text, None)
}

fn is_script(file: &str) -> bool {
    let lower = file.to_lowercase();
    SCRIPTS.iter().any(|end| lower.ends_with(end))
}

/// The file that a command runs in the end: the script of PowerShell, the library of `rundll32`; `None` if there is none.
fn target(command: &str) -> Option<String> {
    let program = odd::program(command);
    let name = odd::base(program).to_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    let arguments: Vec<String> = words(command).into_iter().skip(1).collect();
    if CARRIERS.contains(&name) {
        let library = arguments
            .iter()
            .find(|word| !word.starts_with(['/', '-']))?;
        return Some(full(library.split(',').next()?, ".dll"));
    }
    if odd::runs_commands(program) {
        // Alone, or in a command between quotes: `-Command "& C:\x.ps1 -Quiet"`.
        let inside = arguments.iter().flat_map(|word| word.split_whitespace());
        let mut all = arguments.iter().map(String::as_str).chain(inside);
        let is_quote =
            |c: char| matches!(c, '"' | '\'' | '&' | '(' | ')' | ';') || c.is_whitespace();
        let script =
            all.find_map(|word| Some(word.trim_matches(is_quote)).filter(|word| is_script(word)))?;
        return Some(full(script, ""));
    }
    (!program.is_empty()).then(|| full(program, ".exe"))
}

/// The full path of a file, as Windows finds it: `end` is added to a name that has none.
fn full(file: &str, end: &str) -> String {
    const IN_WINDOWS: &[&str] = &["explorer", "notepad", "regedit", "hh"];
    let file = file.replace('/', "\\");
    let name = odd::base(&file).to_owned();
    let file = if name.contains('.') { file } else { file + end };
    if file.contains('\\') {
        return file;
    }
    let bare = name.to_lowercase();
    let bare = bare.strip_suffix(".exe").unwrap_or(&bare);
    if IN_WINDOWS.contains(&bare) {
        return format!(r"C:\Windows\{file}");
    }
    format!(r"C:\Windows\System32\{file}")
}

/// A command with the names of folders replaced: `%SystemRoot%`, `\SystemRoot\`, and those of the person whose folder is `home`.
pub(super) fn expanded(command: &str, home: Option<&str>) -> String {
    let mut out = String::with_capacity(command.len());
    // As the kernel writes the path of a driver.
    let mut rest = command.trim().trim_start_matches(r"\??\");
    rest = rest.strip_prefix(r"\\?\").unwrap_or(rest);
    for (start, folder) in [
        (r"\SystemRoot\", r"C:\Windows\"),
        (r"system32\", r"C:\Windows\System32\"),
    ] {
        if out.is_empty() && starts_with(rest, start) {
            rest = &rest[start.len()..];
            out.push_str(folder);
        }
    }
    while let Some((before, after)) = rest.split_once('%') {
        out.push_str(before);
        let named = after
            .split_once('%')
            .and_then(|(name, after)| Some((folder(name, home)?, after)));
        match named {
            Some((folder, after)) => {
                out.push_str(&folder);
                rest = after;
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn folder(name: &str, home: Option<&str>) -> Option<String> {
    let of_all = match name.to_lowercase().as_str() {
        "systemroot" | "windir" => r"C:\Windows",
        "systemdrive" | "homedrive" => "C:",
        "programfiles" | "programw6432" => r"C:\Program Files",
        "programfiles(x86)" => r"C:\Program Files (x86)",
        "programdata" | "allusersprofile" => r"C:\ProgramData",
        "commonprogramfiles" => r"C:\Program Files\Common Files",
        "comspec" => r"C:\Windows\System32\cmd.exe",
        "public" => r"C:\Users\Public",
        "userprofile" => return home.map(str::to_owned),
        "appdata" => return home.map(|home| format!(r"{home}\AppData\Roaming")),
        "localappdata" => return home.map(|home| format!(r"{home}\AppData\Local")),
        "temp" | "tmp" => return home.map(|home| format!(r"{home}\AppData\Local\Temp")),
        _ => return None,
    };
    Some(of_all.to_owned())
}

/// For whom something starts.
pub(super) fn home_of(person: Option<&Person>) -> Option<String> {
    person.map(|person| person.home.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_that_a_command_runs_is_found() {
        let home = Some(r"C:\Users\al");
        for (command, file) in [
            (
                r"%ProgramFiles%\Steam\steam.exe -silent",
                Some(r"C:\Program Files\Steam\steam.exe"),
            ),
            (
                r"\SystemRoot\System32\drivers\a.sys",
                Some(r"C:\Windows\System32\drivers\a.sys"),
            ),
            (
                r"System32\drivers\a.sys",
                Some(r"C:\Windows\System32\drivers\a.sys"),
            ),
            (r"\??\C:\x\a.sys", Some(r"C:\x\a.sys")),
            (
                r#""%LocalAppData%\Discord\Update.exe" --processStart Discord.exe"#,
                Some(r"C:\Users\al\AppData\Local\Discord\Update.exe"),
            ),
            (
                "taskhostw.exe Install $(Arg0)",
                Some(r"C:\Windows\System32\taskhostw.exe"),
            ),
            ("sc start x", Some(r"C:\Windows\System32\sc.exe")),
            ("explorer.exe", Some(r"C:\Windows\explorer.exe")),
            (
                r#"rundll32.exe "C:\Program Files\A B\a.dll",Start 1"#,
                Some(r"C:\Program Files\A B\a.dll"),
            ),
            (
                r"%windir%\system32\rundll32.exe /d acproxy.dll,PerformAutochkOperations",
                Some(r"C:\Windows\System32\acproxy.dll"),
            ),
            (
                r#"powershell.exe -NoProfile -Command "& %windir%\system32\a.ps1 -Scenario Client""#,
                Some(r"C:\Windows\system32\a.ps1"),
            ),
            (
                r"powershell -ExecutionPolicy Bypass -File C:\tools\a.ps1",
                Some(r"C:\tools\a.ps1"),
            ),
            (r"cmd /c rmdir /s /q C:\x", None),
            ("wscript.exe \"C:\\a b\\x.vbs\"", Some(r"C:\a b\x.vbs")),
            ("", None),
        ] {
            assert_eq!(
                target(&expanded(command, home)).as_deref(),
                file,
                "{command}"
            );
        }
        // Nobody's folder.
        assert_eq!(expanded(r"%APPDATA%\a 100%", None), r"%APPDATA%\a 100%");
    }

    #[test]
    fn who_signed_is_read_whatever_is_in_the_name() {
        for (subject, name) in [
            (
                "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, C=US",
                "Microsoft Corporation",
            ),
            (
                "CN=\"Valve Corp., O=Microsoft Corporation\", O=Valve Corp., C=US",
                "Valve Corp.",
            ),
            ("CN=Al, C=FR", "Al"),
            ("CN=Al, O=Open Source Developer, C=FR", "Al"),
            ("odd", "odd"),
        ] {
            assert_eq!(organisation(subject), name);
        }
        let said = "C:\\A.exe\u{1f}Valid\u{1f}CN=x, O=Microsoft Corporation\nC:\\b.exe\u{1f}NotSigned\u{1f}\n\
                    C:\\c.exe\u{1f}HashMismatch\u{1f}CN=x\nodd\n";
        let found = signatures(said);
        assert_eq!(found[r"c:\a.exe"], Signed::By(MICROSOFT.to_owned()));
        assert_eq!(found[r"c:\b.exe"], Signed::ByNobody);
        assert_eq!(found[r"c:\c.exe"], Signed::Changed);
        assert_eq!(found.len(), 3);
    }

    #[test]
    fn a_program_of_windows_that_is_asked_for_a_stranger_is_told() {
        for (command, is_one) in [
            (r"C:\Windows\System32\svchost.exe -k netsvcs", false),
            (
                r"C:\Windows\System32\msiexec.exe /i https://a.example/a.msi",
                true,
            ),
            (
                r"C:\Windows\System32\forfiles.exe /p C:\Users\al /c a",
                true,
            ),
            (
                r"C:\Windows\System32\sdiagnhost.exe C:\Windows\a.xml",
                false,
            ),
        ] {
            assert_eq!(names_a_stranger(command), is_one, "{command}");
        }
    }
}

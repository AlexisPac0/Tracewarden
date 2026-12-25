//! Who can come in, and what the antivirus was told not to look at.

use tw_os::command::odd;
use tw_schema::alert::Severity;

use super::judge::expanded;
use super::registry::OF_THE_LOGIN_SCREEN;
use super::running::Said;
use super::{Key, Kind, Notes, Place, WINDOWS_NT, key_shown, text};

const HIDDEN_ACCOUNT: Kind = Kind {
    feature: "TW-IDN-003",
    check: "hidden_account",
    title: "An account has a name that Windows leaves out of its lists",
    severity: Severity::High,
    why: "`net user` does not show a name that ends with `$`: it is how an account is made to be forgotten",
    honest: "nearly never on a machine of your own",
    next: "`Get-LocalUser` in PowerShell shows it with the others. If nobody knows it, unplug the network and see `tracewarden learn windows-already-inside`",
};

const NOT_SHOWN: Kind = Kind {
    feature: "TW-IDN-003",
    check: "account_not_shown",
    title: "An account is kept off the login screen",
    severity: Severity::Medium,
    why: "Someone who has its password can still come in, by Remote Desktop for example, and you do not see that it exists",
    honest: "the account of a program, such as a database or a tool for backups",
    next: "if you do not know it, `net user NAME /active:no` as an administrator closes it",
};

const IN_PLACE_OF_TOOL: Kind = Kind {
    feature: "TW-IDN-009",
    check: "login_screen_file",
    title: "A tool of the login screen was replaced by a command line",
    severity: Severity::Critical,
    why: "Five times Shift, or the button for accessibility, then gives all rights to whoever is in front of the machine or on Remote Desktop",
    honest: "nearly never; someone who had lost a password, and left it so",
    next: "`sfc /scannow` as an administrator puts it back. Then change your passwords",
};

const LOOKS_AWAY: Kind = Kind {
    feature: "TW-WIN-001",
    check: "antivirus_looks_away",
    title: "The antivirus was told not to look where intruders are",
    severity: Severity::High,
    why: "Nearly every thief of passwords starts by asking Defender not to look at a whole disk, at a home or at PowerShell",
    honest: "a tool or an advice from the Internet, to make a game or a build faster",
    next: "in Windows Security, Virus & threat protection, Manage settings, Exclusions, remove it. Then run a full scan",
};

/// Command lines that an intruder puts in place of a tool of the login screen.
const COMMAND_LINES: &[&str] = &[
    "cmd.exe",
    r"WindowsPowerShell\v1.0\powershell.exe",
    r"..\explorer.exe",
    "taskmgr.exe",
];

/// Folders that are too much to leave out, in lower case and without the last `\`.
const TOO_WIDE: &[&str] = &[
    r"c:\users",
    r"c:\windows",
    r"c:\windows\system32",
    r"c:\windows\syswow64",
    r"c:\programdata",
    r"c:\program files",
    r"c:\program files (x86)",
];

/// Kinds of files that are programs.
const PROGRAMS: &[&str] = &[
    "*", "exe", "dll", "sys", "scr", "com", "msi", "ps1", "bat", "cmd", "vbs", "js", "hta", "lnk",
];

pub(super) fn look(place: &Place<'_>, said: &Said, notes: &mut Notes) {
    for name in said.accounts.iter().filter(|name| name.ends_with('$')) {
        notes.sign(&HIDDEN_ACCOUNT, name.clone());
    }
    let list = format!(r"{WINDOWS_NT}\Winlogon\SpecialAccounts\UserList");
    for (name, shown) in place.values(&list, notes) {
        if shown.first().is_some_and(|shown| shown == "0") {
            notes.sign(&NOT_SHOWN, name);
        }
    }
    login_screen(place, notes);
    exclusions(place, notes);
    keys(place, notes);
}

fn login_screen(place: &Place<'_>, notes: &mut Notes) {
    const SYSTEM: &str = r"C:\Windows\System32";
    let mut read = |name: &str| place.bytes(&format!(r"{SYSTEM}\{name}"), notes);
    let command_lines: Vec<_> = COMMAND_LINES
        .iter()
        .filter_map(|&name| Some((name, read(name)?)))
        .collect();
    let tools: Vec<_> = OF_THE_LOGIN_SCREEN
        .iter()
        .filter_map(|&name| Some((name, read(name)?)))
        .collect();
    for (tool, bytes) in tools {
        if let Some((name, _)) = command_lines.iter().find(|(_, other)| *other == bytes) {
            let name = odd::base(name);
            notes.sign(
                &IN_PLACE_OF_TOOL,
                format!(r"{SYSTEM}\{tool}, which is {name}"),
            );
        }
    }
}

fn exclusions(place: &Place<'_>, notes: &mut Notes) {
    for root in [
        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions",
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
    ] {
        for (kind, shown) in [
            ("Paths", "folder"),
            ("Extensions", "files that end with"),
            ("Processes", "what is opened by"),
        ] {
            for (what, _) in place.values(&format!(r"{root}\{kind}"), notes) {
                let is_wide = match kind {
                    "Paths" => {
                        is_wide(&what)
                            || place
                                .people
                                .iter()
                                .any(|person| is_same(&what, &person.home))
                    }
                    "Extensions" => {
                        PROGRAMS
                            .contains(&what.trim_start_matches(['*', '.']).to_lowercase().as_str())
                            || what == "*"
                    }
                    _ => {
                        let name = odd::base(&what).to_lowercase();
                        odd::runs_commands(&what)
                            || matches!(
                                name.as_str(),
                                "*" | "explorer.exe" | "svchost.exe" | "rundll32.exe"
                            )
                    }
                };
                let found = format!("{shown} {what}");
                if is_wide {
                    notes.sign(&LOOKS_AWAY, found);
                } else {
                    notes.done.unwatched.push(found);
                }
            }
        }
    }
}

/// Whether leaving out `path` leaves out a disk, a folder of the system or one where anyone writes.
fn is_wide(path: &str) -> bool {
    let path = expanded(path, None).to_lowercase();
    let path = path.trim_end_matches(['*', '\\', '/']);
    // `c:`, or all of them.
    path.len() <= 2
        || TOO_WIDE.contains(&path)
        || path.ends_with(r"\appdata")
        || path.ends_with(r"\appdata\local")
        || path.ends_with(r"\appdata\roaming")
        || odd::is_open_to_all(&format!(r"{path}\"))
}

fn is_same(path: &str, folder: &str) -> bool {
    path.trim_end_matches(['*', '\\'])
        .eq_ignore_ascii_case(folder)
}

/// The SSH keys that open this machine, if it has a server.
fn keys(place: &Place<'_>, notes: &mut Notes) {
    let service = place.values(r"HKLM\SYSTEM\CurrentControlSet\Services\sshd", notes);
    if text(&service, "ImagePath").is_none() {
        return;
    }
    let mut files = vec![r"C:\ProgramData\ssh\administrators_authorized_keys".to_owned()];
    for person in &place.people {
        files.push(format!(r"{}\.ssh\authorized_keys", person.home));
    }
    for path in files {
        for line in place.text(&path, notes).unwrap_or_default().lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                notes.done.keys.push(Key {
                    place: path.clone(),
                    key: key_shown(line),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_too_much_to_leave_out_is_told_from_a_folder_of_ones_own() {
        for path in [
            r"C:\",
            "C:",
            r"D:\*",
            r"C:\Users\",
            r"%SystemRoot%",
            r"C:\Users\al\AppData\Local\Temp",
            r"C:\Users\al\AppData\Roaming",
            r"C:\Users\Public\Documents",
            r"C:\Users\*\Downloads",
        ] {
            assert!(is_wide(path), "{path}");
        }
        for path in [
            r"C:\Users\al\source\repos",
            r"D:\games",
            r"C:\ProgramData\Docker",
            r"C:\Program Files\Docker",
        ] {
            assert!(!is_wide(path), "{path}");
        }
    }
}

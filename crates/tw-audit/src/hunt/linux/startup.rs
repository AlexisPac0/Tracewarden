//! TW-EXE-009: what starts by itself, which is how an intruder comes back after a restart.
//!
//! What a package installed in `/usr` is left out: whether it is still the same is looked at by `files`. What is in `/etc` can be changed by
//! its owner, so it is always read.

use tw_schema::alert::Severity;

use super::shell::{self, Odd};
use super::{At, Begin, Kind, Notes, Place, Start};

const FEATURE: &str = "TW-EXE-009";

const NEXT: &str = "do not run it to see: open the file and read what it runs. If you did not put it there, unplug the network, then see `tracewarden learn \
                    already-inside`";

const GIVES_A_SHELL: Kind = Kind {
    feature: FEATURE,
    check: "gives_a_shell",
    title: "Something that starts by itself gives this machine to another",
    severity: Severity::Critical,
    why: "It opens a connection and puts a shell at the end: whoever is there types on this machine, and comes back after each restart",
    honest: "nearly never. A script that waits for a server of yours to answer can look like it",
    next: NEXT,
};

const FETCHES: Kind = Kind {
    feature: FEATURE,
    check: "fetches_and_runs",
    title: "Something that starts by itself fetches a program and runs it",
    severity: Severity::High,
    why: "Whoever holds the other end runs what they like here, and changes it when they like",
    honest: "if you wrote it, for an update for example. A package would be safer",
    next: NEXT,
};

const DISGUISED: Kind = Kind {
    feature: FEATURE,
    check: "disguised",
    title: "Something that starts by itself hides what it runs",
    severity: Severity::High,
    why: "It is written in base64 or the like, so that nobody sees what it does by reading it",
    honest: "rarely: what is honest has no reason to hide",
    next: NEXT,
};

const HIDDEN: Kind = Kind {
    feature: FEATURE,
    check: "odd_place",
    title: "Something that starts by itself runs from where no program should be",
    severity: Severity::High,
    why: "A temporary, hidden or cache folder is where a program is dropped by someone who does not want it to be seen",
    honest: "a tool of yours that you never moved to a better place",
    next: NEXT,
};

const PRELOADS: Kind = Kind {
    feature: "TW-EXE-008",
    check: "preload_at_start",
    title: "Something that starts by itself puts a library into other programs",
    severity: Severity::Medium,
    why: "A library loaded into a program sees all it does, passwords included, and can hide files and processes from it",
    honest: "a tool for games or for memory that you installed by hand",
    next: NEXT,
};

const MINES: Kind = Kind {
    feature: "TW-EXE-013",
    check: "miner_at_start",
    title: "Something that starts by itself mines cryptocurrency",
    severity: Severity::High,
    why: "Someone earns money with your electricity. They got in somewhere, and could do worse",
    honest: "if you mine yourself",
    next: NEXT,
};

const FAKE: Kind = Kind {
    feature: "TW-IDN-009",
    check: "fake_sudo",
    title: "The settings of a shell put something in place of sudo or su",
    severity: Severity::High,
    why: "The next time you type your password, it goes to whoever wrote this line",
    honest: "a shortcut of yours, such as one that runs another tool in its place",
    next: "open the file and read the line. Until then, type `/usr/bin/sudo`",
};

/// Folders of units of systemd. The last ones are of packages.
const UNITS: &[&str] = &[
    "/etc/systemd/system",
    "/etc/systemd/user",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/system",
    "/usr/lib/systemd/user",
];
const UNITS_OF_A_HOME: &[&str] = &[".config/systemd/user", ".local/share/systemd/user"];

/// Tables of cron.
const TABLES: &[&str] = &["/etc/crontab", "/etc/anacrontab"];
const FOLDERS_OF_TABLES: &[&str] = &["/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs"];

/// Folders whose files are all run: each hour, at the start, when the network comes, or when the machine wakes up.
const RUN_ALL: &[&str] = &[
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/var/spool/at",
    "/var/spool/cron/atjobs",
    "/etc/init.d",
    "/etc/rc.d/init.d",
    "/etc/update-motd.d",
    "/etc/NetworkManager/dispatcher.d",
    "/etc/NetworkManager/dispatcher.d/pre-up.d",
    "/etc/NetworkManager/dispatcher.d/pre-down.d",
    "/etc/NetworkManager/dispatcher.d/no-wait.d",
    "/etc/network/if-up.d",
    "/etc/network/if-pre-up.d",
    "/etc/X11/xinit/xinitrc.d",
    "/etc/X11/Xsession.d",
    "/etc/systemd/system-generators",
    "/etc/systemd/user-generators",
    "/run/systemd/system-generators",
    "/usr/local/lib/systemd/system-generators",
    "/usr/lib/systemd/system-generators",
    "/usr/lib/systemd/system-sleep",
    "/usr/lib/systemd/system-shutdown",
];
const RUN: &[&str] = &["/etc/rc.local", "/etc/rc.d/rc.local"];

/// What shells and desktops read when a session opens.
const SETTINGS: &[&str] = &[
    "/etc/profile",
    "/etc/bashrc",
    "/etc/bash.bashrc",
    "/etc/bash.bash_logout",
    "/etc/zshrc",
    "/etc/zshenv",
    "/etc/zprofile",
    "/etc/environment",
    "/etc/fish/config.fish",
];
const FOLDERS_OF_SETTINGS: &[&str] = &[
    "/etc/profile.d",
    "/etc/zsh",
    "/etc/fish/conf.d",
    "/etc/environment.d",
];
const SETTINGS_OF_A_HOME: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".bash_aliases",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".xprofile",
    ".xinitrc",
    ".xsession",
    ".xsessionrc",
    ".ssh/rc",
    ".config/fish/config.fish",
];
const FOLDERS_OF_SETTINGS_OF_A_HOME: &[&str] = &[
    ".bashrc.d",
    ".config/fish/conf.d",
    ".config/environment.d",
    ".config/plasma-workspace/env",
    ".config/autostart-scripts",
];

/// The libraries that every program loads.
const PRELOADED: &str = "/etc/ld.so.preload";

pub(super) fn look(place: &Place<'_>, notes: &mut Notes) {
    for folder in UNITS {
        units(place, folder, notes);
    }
    for home in &place.homes {
        for folder in UNITS_OF_A_HOME {
            units(place, &format!("{home}/{folder}"), notes);
        }
    }
    tables(place, notes);
    let scripts = RUN_ALL.iter().flat_map(|folder| {
        let names = place.names(folder, notes);
        names
            .into_iter()
            .map(move |name| format!("{folder}/{name}"))
    });
    let mut scripts: Vec<String> = scripts.collect();
    scripts.extend(RUN.iter().map(|path| (*path).to_owned()));
    for path in scripts {
        script(place, &path, notes);
    }
    desktop(place, notes);
    udev(place, notes);
    hooks(place, notes);
    settings(place, notes);
    if let Some(text) = place.text(PRELOADED, notes) {
        lines(PRELOADED, &text, notes);
    }
}

/// The files in `folder` whose name ends with one of these.
fn files(place: &Place<'_>, folder: &str, ends: &[&str], notes: &mut Notes) -> Vec<String> {
    let mut names = place.names(folder, notes);
    names.retain(|name| ends.iter().any(|end| name.ends_with(end)));
    names
        .into_iter()
        .map(|name| format!("{folder}/{name}"))
        .collect()
}

/// Whether what is at `path` is worth reading: a package does not change what it put in `/usr`.
fn is_of_a_package(place: &Place<'_>, path: &str) -> bool {
    let is_in_usr = |path: &str| path.starts_with("/usr/") && !path.starts_with("/usr/local/");
    let real = place.tree.real(path.as_bytes());
    let real = real.map_or_else(
        || path.to_owned(),
        |real| String::from_utf8_lossy(&real).into_owned(),
    );
    is_in_usr(&real) && place.is_owned(&real)
}

fn units(place: &Place<'_>, folder: &str, notes: &mut Notes) {
    let mut paths = files(
        place,
        folder,
        &[".service", ".socket", ".mount", ".swap"],
        notes,
    );
    for name in place.names(folder, notes) {
        if name.ends_with(".d") {
            paths.extend(files(place, &format!("{folder}/{name}"), &[".conf"], notes));
        }
    }
    for path in paths {
        if is_of_a_package(place, &path) {
            continue;
        }
        let Some(text) = place.text(&path, notes) else {
            continue;
        };
        notes.done.start_files += 1;
        let is_mine = !place.is_owned(&path);
        for (key, value) in values(&text) {
            if key == "Environment" {
                judge(&path, &value, false, notes);
            }
            if key.starts_with("Exec") && !value.is_empty() {
                command(place, At::Unit(path.clone()), &value, is_mine, notes);
            }
        }
    }
}

/// `Key=value` of each line, those cut by a backslash put together.
fn values(text: &str) -> Vec<(String, String)> {
    let text = text.replace("\\\n", " ");
    let value = |line: &str| {
        let line = line.trim();
        let (key, value) = line.split_once('=')?;
        (!line.starts_with(['#', ';'])).then(|| (key.trim().to_owned(), value.trim().to_owned()))
    };
    text.lines().filter_map(value).collect()
}

fn tables(place: &Place<'_>, notes: &mut Notes) {
    let mut paths: Vec<String> = TABLES.iter().map(|path| (*path).to_owned()).collect();
    for folder in FOLDERS_OF_TABLES {
        paths.extend(files(place, folder, &[""], notes));
    }
    for path in paths {
        let Some(text) = place.text(&path, notes) else {
            continue;
        };
        notes.done.start_files += 1;
        let is_mine = !place.is_owned(&path);
        // Those of the system also say as whom.
        let has_user = path.starts_with("/etc/") && path != "/etc/anacrontab";
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match scheduled(line, has_user, path == "/etc/anacrontab") {
                Some(what) => command(place, line_of(&path, line), what, is_mine, notes),
                None => judge(&path, line, false, notes),
            }
        }
    }
}

/// What a line of cron runs: `*/5 * * * * root /usr/bin/x`, `@reboot /usr/bin/x`. `None` if it sets a variable.
fn scheduled(line: &str, has_user: bool, is_anacron: bool) -> Option<&str> {
    let first = line.split_whitespace().next()?;
    let when = if first.starts_with('@') && !is_anacron {
        1
    } else if first.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '*' | '@' | '-')) {
        // How often in days, the delay and a name.
        if is_anacron { 3 } else { 5 }
    } else {
        return None;
    };
    let mut rest = line;
    for _ in 0..when + usize::from(has_user) {
        rest = rest.trim_start().split_once(char::is_whitespace)?.1;
    }
    Some(rest.trim_start())
}

/// A script that is run as it is.
fn script(place: &Place<'_>, path: &str, notes: &mut Notes) {
    let is_file = place
        .tree
        .meta(path.as_bytes(), true)
        .is_some_and(|meta| meta.is_file());
    if !is_file || is_of_a_package(place, path) {
        return;
    }
    notes.done.start_files += 1;
    // What `at` keeps is run once, with everything the session had.
    let is_known = place.is_owned(path)
        || path.contains("/README")
        || path.ends_with("/.SEQ")
        || path.ends_with("/.placeholder");
    if !is_known {
        notes.done.starts.push(Start {
            place: path.to_owned(),
            runs: "itself".to_owned(),
            made_by: None,
        });
        notes.begins.push(Begin {
            at: At::File(path.to_owned()),
            runs: path.to_owned(),
        });
    }
    inside(place, path, path, notes);
}

fn desktop(place: &Place<'_>, notes: &mut Notes) {
    let mut folders = vec!["/etc/xdg/autostart".to_owned()];
    folders.extend(
        place
            .homes
            .iter()
            .map(|home| format!("{home}/.config/autostart")),
    );
    for folder in folders {
        for path in files(place, &folder, &[".desktop"], notes) {
            let Some(text) = place.text(&path, notes) else {
                continue;
            };
            notes.done.start_files += 1;
            let values = values(&text);
            let is = |wanted: &str| {
                values
                    .iter()
                    .any(|(key, value)| key == wanted && value == "true")
            };
            // Turned off: it is there to hide the one of the system.
            if is("Hidden") {
                continue;
            }
            let is_mine = !place.is_owned(&path);
            for (_, what) in values.iter().filter(|(key, _)| key == "Exec") {
                command(place, At::File(path.clone()), what, is_mine, notes);
            }
        }
    }
}

/// `RUN+="/usr/bin/x"`, when something is plugged in.
fn udev(place: &Place<'_>, notes: &mut Notes) {
    for folder in [
        "/etc/udev/rules.d",
        "/run/udev/rules.d",
        "/usr/lib/udev/rules.d",
    ] {
        for path in files(place, folder, &[".rules"], notes) {
            if is_of_a_package(place, &path) {
                continue;
            }
            let Some(text) = place.text(&path, notes) else {
                continue;
            };
            notes.done.start_files += 1;
            let is_mine = !place.is_owned(&path);
            let text = text.replace("\\\n", " ");
            for line in text
                .lines()
                .filter(|line| !line.trim_start().starts_with('#'))
            {
                for part in line
                    .split("RUN")
                    .skip(1)
                    .chain(line.split("PROGRAM").skip(1))
                {
                    let Some(what) = part
                        .split('"')
                        .nth(1)
                        .filter(|_| !part.starts_with("{builtin}"))
                    else {
                        continue;
                    };
                    command(place, At::File(path.clone()), what, is_mine, notes);
                }
            }
        }
    }
}

/// What runs with another program: before each package of Debian is installed, or in place of loading a module.
fn hooks(place: &Place<'_>, notes: &mut Notes) {
    for path in files(place, "/etc/apt/apt.conf.d", &[""], notes) {
        let Some(text) = place.text(&path, notes) else {
            continue;
        };
        notes.done.start_files += 1;
        let is_mine = !place.is_owned(&path);
        for line in text
            .lines()
            .filter(|line| line.contains("Invoke") || line.contains("Install-Pkgs"))
        {
            let what: Vec<&str> = line.split('"').skip(1).step_by(2).collect();
            for what in what {
                command(place, At::File(path.clone()), what, is_mine, notes);
            }
        }
    }
    for path in files(place, "/etc/modprobe.d", &[".conf"], notes) {
        let Some(text) = place.text(&path, notes) else {
            continue;
        };
        notes.done.start_files += 1;
        for line in text
            .lines()
            .filter_map(|line| line.trim().strip_prefix("install "))
        {
            let what = line.trim_start().split_once(char::is_whitespace);
            if let Some((_, what)) = what {
                judge(&path, what, false, notes);
            }
        }
    }
}

fn settings(place: &Place<'_>, notes: &mut Notes) {
    let mut paths: Vec<String> = SETTINGS.iter().map(|path| (*path).to_owned()).collect();
    for folder in FOLDERS_OF_SETTINGS {
        paths.extend(files(place, folder, &[""], notes));
    }
    for home in &place.homes {
        paths.extend(
            SETTINGS_OF_A_HOME
                .iter()
                .map(|path| format!("{home}/{path}")),
        );
        for folder in FOLDERS_OF_SETTINGS_OF_A_HOME {
            paths.extend(files(place, &format!("{home}/{folder}"), &[""], notes));
        }
    }
    for path in paths {
        let Some(text) = place.text(&path, notes) else {
            continue;
        };
        notes.done.start_files += 1;
        lines(&path, &text, notes);
        judge(&path, &text, true, notes);
        for line in shell::fakes(&text) {
            notes.sign(&FAKE, format!("{path}: {line}"));
        }
    }
}

/// Each line that does something, of a file that a person fills too: which are theirs cannot be told.
fn lines(path: &str, text: &str, notes: &mut Notes) {
    let lines = text.lines().map(str::trim);
    for line in lines.filter(|line| !line.is_empty() && !line.starts_with('#')) {
        notes.begins.push(Begin {
            at: line_of(path, line),
            runs: line.to_owned(),
        });
    }
}

fn line_of(file: &str, line: &str) -> At {
    At::Line {
        file: file.to_owned(),
        line: line.to_owned(),
    }
}

/// What the file of `at` runs: a line of shell, or nearly.
fn command(place: &Place<'_>, at: At, what: &str, is_mine: bool, notes: &mut Notes) {
    let path = &*at.file().unwrap_or_default().to_owned();
    let is_of_snap = what.starts_with("/usr/bin/snap run ");
    if is_mine && !is_of_snap {
        notes.begins.push(Begin {
            at,
            runs: what.to_owned(),
        });
        notes.done.starts.push(Start {
            place: path.to_owned(),
            runs: super::shortened(what),
            made_by: None,
        });
    }
    judge(path, what, false, notes);
    for program in shell::programs(what) {
        let program = match path
            .strip_prefix("/home/")
            .and_then(|rest| rest.split_once('/'))
        {
            Some((user, _)) => program.replacen("%h", &format!("/home/{user}"), 1),
            None => program,
        };
        if program.starts_with('/') && !place.is_owned(&program) {
            inside(place, path, &program, notes);
        }
    }
}

/// Looks in the script at `script`, that the file at `path` runs.
fn inside(place: &Place<'_>, path: &str, script: &str, notes: &mut Notes) {
    // A program is not text, and is often larger than what is read.
    let is_small = place
        .tree
        .meta(script.as_bytes(), true)
        .is_some_and(|meta| meta.len() <= 256 * 1024);
    if !is_small {
        return;
    }
    let Some(text) = place
        .text(script, notes)
        .filter(|text| !text.contains('\0'))
    else {
        return;
    };
    let shown = if path == script {
        path.to_owned()
    } else {
        format!("{path}, which runs {script}")
    };
    judge(&shown, &text, false, notes);
}

fn judge(path: &str, text: &str, is_settings: bool, notes: &mut Notes) {
    for found in shell::odd(text, is_settings) {
        notes.sign(kind(found.odd), format!("{path}: {}", found.text));
    }
}

/// What the hunt says of something odd that a text does.
pub(super) fn kind(odd: Odd) -> &'static Kind {
    match odd {
        Odd::GivesAShell => &GIVES_A_SHELL,
        Odd::FetchesAndRuns => &FETCHES,
        Odd::Disguised => &DISGUISED,
        Odd::Hidden => &HIDDEN,
        Odd::Preloads => &PRELOADS,
        Odd::Mines => &MINES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_cron_runs_is_after_when() {
        let own = |line| scheduled(line, false, false);
        let system = |line| scheduled(line, true, false);
        assert_eq!(own("*/5 * * * * /opt/a  b"), Some("/opt/a  b"));
        assert_eq!(own("@reboot sleep 5; /opt/a"), Some("sleep 5; /opt/a"));
        assert_eq!(
            system("17 *\t* * *\troot\tcd / && run-parts x"),
            Some("cd / && run-parts x")
        );
        assert_eq!(system("@daily root /opt/a"), Some("/opt/a"));
        assert_eq!(
            scheduled(
                "1\t5\tcron.daily\tnice run-parts /etc/cron.daily",
                false,
                true
            ),
            Some("nice run-parts /etc/cron.daily")
        );
        assert_eq!(
            scheduled("@monthly 45 cron.monthly nice x", false, true),
            Some("nice x")
        );
        assert_eq!(own("PATH=/usr/bin"), None);
        assert_eq!(own("* * *"), None);
    }

    #[test]
    fn a_unit_cut_in_lines_is_read_whole() {
        let text = "[Service]\n# ExecStart=/no\nExecStart = /opt/a \\\n  --b\nEnvironment=A=b\n";
        let read = values(text);
        assert_eq!(
            read[0],
            ("ExecStart".to_owned(), "/opt/a    --b".to_owned())
        );
        assert_eq!(read[1], ("Environment".to_owned(), "A=b".to_owned()));
    }
}

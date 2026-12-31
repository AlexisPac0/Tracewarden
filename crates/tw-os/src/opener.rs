//! What a person opens other programs from: a terminal, a browser, the desktop (ADR 0062). The story of an alert begins there.
//!
//! A name is not enough: a thief can call itself `firefox`. On Linux, it counts only in a folder where only root writes. On Windows, many browsers and editors
//! are installed in the folder of their user, so the end of their path is looked at.

/// What kind of program opens others for someone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Opener {
    /// The system itself: a service, a planned task, a login.
    System,
    /// The desktop: a click on an icon.
    Desktop,
    /// A terminal, or the shell in it.
    Terminal,
    /// A browser.
    Browser,
    /// The files of the desktop, or an archive that is open.
    Files,
    /// An editor of code.
    Editor,
    /// A program that opens documents.
    Office,
    /// Mail and messages.
    Messages,
}

impl Opener {
    /// Its name, as in the local API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Desktop => "desktop",
            Self::Terminal => "terminal",
            Self::Browser => "browser",
            Self::Files => "files",
            Self::Editor => "editor",
            Self::Office => "office",
            Self::Messages => "messages",
        }
    }
}

/// By the name of the program, without `.exe`.
const KNOWN: &[(Opener, &[&str])] = &[
    (
        Opener::System,
        &[
            "systemd",
            "systemd-executor",
            "init",
            "crond",
            "cron",
            "anacron",
            "atd",
            "sshd",
            "sshd-session",
            "sshd-auth",
            "login",
            "polkitd",
            "pkttyagent",
            "dbus-broker",
            "dbus-broker-launch",
            "dbus-daemon",
            "udevd",
            "systemd-udevd",
            "services",
            "svchost",
            "wininit",
            "winlogon",
            "userinit",
            "taskhostw",
            "wmiprvse",
            "sihost",
            "smss",
            "csrss",
            "lsass",
            "runtimebroker",
        ],
    ),
    (
        Opener::Desktop,
        &[
            "gnome-shell",
            "gnome-session-binary",
            "gnome-session-service",
            "gnome-session",
            "gdm-session-worker",
            "gdm-wayland-session",
            "gdm-x-session",
            "sddm-helper",
            "plasmashell",
            "kwin_wayland",
            "kwin_x11",
            "krunner",
            "ksmserver",
            "startplasma-wayland",
            "startplasma-x11",
            "xfce4-session",
            "xfce4-panel",
            "cinnamon",
            "mate-panel",
            "sway",
            "hyprland",
            "explorer",
            "startmenuexperiencehost",
            "shellexperiencehost",
            "searchhost",
            "searchapp",
        ],
    ),
    (
        Opener::Terminal,
        &[
            "gnome-terminal-server",
            "gnome-terminal",
            "ptyxis",
            "ptyxis-agent",
            "kgx",
            "konsole",
            "yakuake",
            "xfce4-terminal",
            "xterm",
            "kitty",
            "alacritty",
            "foot",
            "footclient",
            "wezterm-gui",
            "ghostty",
            "tilix",
            "terminator",
            "tmux",
            "tmux: server",
            "screen",
            "windowsterminal",
            "openconsole",
            "conhost",
            "wt",
        ],
    ),
    (
        Opener::Browser,
        &[
            "firefox",
            "firefox-bin",
            "chrome",
            "google-chrome",
            "chromium",
            "chromium-browser",
            "brave",
            "brave-browser",
            "msedge",
            "microsoft-edge",
            "opera",
            "opera_gx",
            "vivaldi",
            "vivaldi-bin",
            "librewolf",
            "zen",
            "epiphany",
        ],
    ),
    (
        Opener::Files,
        &[
            "nautilus",
            "dolphin",
            "thunar",
            "nemo",
            "caja",
            "pcmanfm",
            "file-roller",
            "ark",
            "7zfm",
            "winrar",
        ],
    ),
    (
        Opener::Editor,
        &[
            "code",
            "codium",
            "cursor",
            "windsurf",
            "zed",
            "zed-editor",
            "idea",
            "idea64",
            "pycharm",
            "pycharm64",
            "webstorm",
            "webstorm64",
            "rustrover",
            "rustrover64",
            "devenv",
            "sublime_text",
        ],
    ),
    (
        Opener::Office,
        &[
            "soffice.bin",
            "soffice",
            "evince",
            "papers",
            "okular",
            "winword",
            "excel",
            "powerpnt",
            "onenote",
            "acrobat",
            "acrord32",
        ],
    ),
    (
        Opener::Messages,
        &[
            "thunderbird",
            "evolution",
            "geary",
            "outlook",
            "olk",
            "discord",
            "telegram-desktop",
            "telegram",
            "slack",
            "signal-desktop",
            "signal",
            "whatsapp",
            "teams",
            "ms-teams",
        ],
    ),
];

/// Shells, that open what someone types when they were given nothing to run.
const SHELLS: &[&str] = &[
    "bash",
    "zsh",
    "fish",
    "sh",
    "dash",
    "ksh",
    "nu",
    "cmd",
    "powershell",
    "pwsh",
];

/// Folders where only root puts programs.
const OF_ROOT: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/opt/",
    "/snap/",
    "/app/",
    "/nix/store/",
    "/var/lib/flatpak/",
    "/lib/",
];

/// Folders of Windows where only an administrator does, in lowercase.
const OF_ADMIN: &[&str] = &[
    r"c:\windows\",
    r"c:\program files\",
    r"c:\program files (x86)\",
];

/// Where the installers of browsers, editors and messengers put them for one person, in lowercase: the start of what follows `AppData\`.
const OF_ONE: &[&str] = &[
    r"local\google\chrome\",
    r"local\microsoft\edge\",
    r"local\bravesoftware\",
    r"local\vivaldi\",
    r"local\chromium\",
    r"local\mozilla firefox\",
    r"local\programs\",
    r"local\discord\",
    r"local\slack\",
    r"roaming\telegram desktop\",
];

/// Whether what the program `exe`, that was started with `args`, starts was opened by someone, and from what.
#[must_use]
pub fn of(exe: &str, args: &[&str]) -> Option<Opener> {
    let (name, is_placed) = if exe.starts_with('/') {
        let name = exe.rsplit('/').next().unwrap_or(exe).to_owned();
        (name, OF_ROOT.iter().any(|folder| exe.starts_with(folder)))
    } else {
        let path = exe.to_lowercase();
        let name = path.rsplit('\\').next().unwrap_or(&path);
        let name = name.strip_suffix(".exe").unwrap_or(name).to_owned();
        let of_one = path.split_once(r"\appdata\").map(|(_, rest)| rest);
        let is_of_one =
            of_one.is_some_and(|rest| OF_ONE.iter().any(|folder| rest.starts_with(folder)));
        (
            name,
            is_of_one || OF_ADMIN.iter().any(|folder| path.starts_with(folder)),
        )
    };
    if !is_placed {
        return None;
    }
    // Fedora names `/usr/lib64/firefox/firefox`, Debian `/usr/bin/python3.13`: only the first is asked here.
    let known = KNOWN
        .iter()
        .find(|(_, names)| names.contains(&name.as_str()));
    known.map(|(opener, _)| *opener).or_else(|| {
        (SHELLS.contains(&name.as_str()) && is_typed_in(args)).then_some(Opener::Terminal)
    })
}

/// Whether a shell was given nothing to run: someone types in it. `args` starts with its own name.
fn is_typed_in(args: &[&str]) -> bool {
    args.iter().skip(1).all(|arg| {
        let arg = arg.to_lowercase();
        // `bash --login -i`, `powershell -NoLogo -NoExit`, `cmd /k`: options that change how it opens.
        matches!(
            arg.as_str(),
            "-i" | "-l"
                | "-il"
                | "-li"
                | "--login"
                | "--interactive"
                | "--posix"
                | "-nologo"
                | "-noexit"
                | "-noprofile"
                | "/k"
                | "/d"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_people_open_programs_from_is_known() {
        for (exe, opener) in [
            ("/usr/lib64/firefox/firefox", Opener::Browser),
            ("/opt/google/chrome/chrome", Opener::Browser),
            ("/usr/bin/gnome-shell", Opener::Desktop),
            ("/usr/bin/ptyxis", Opener::Terminal),
            ("/usr/lib/systemd/systemd", Opener::System),
            ("/usr/share/code/code", Opener::Editor),
            (r"C:\Windows\explorer.exe", Opener::Desktop),
            (
                r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.23\WindowsTerminal.exe",
                Opener::Terminal,
            ),
            (
                r"C:\Users\al\AppData\Local\Programs\Microsoft VS Code\Code.exe",
                Opener::Editor,
            ),
            (
                r"C:\Users\al\AppData\Local\Google\Chrome\Application\chrome.exe",
                Opener::Browser,
            ),
        ] {
            assert_eq!(of(exe, &[exe]), Some(opener), "{exe}");
        }
    }

    #[test]
    fn a_name_is_not_enough() {
        for exe in [
            "/tmp/firefox",
            "/home/al/.cache/systemd",
            "/home/al/bash",
            r"C:\Users\al\Downloads\explorer.exe",
            r"C:\Users\al\AppData\Roaming\x\chrome.exe",
            r"C:\Users\al\AppData\Local\Temp\code.exe",
            "/usr/bin/python3.14",
            "firefox",
            "",
        ] {
            assert_eq!(of(exe, &[exe]), None, "{exe}");
        }
    }

    #[test]
    fn a_shell_that_was_given_something_to_run_opens_nothing_for_anyone() {
        assert_eq!(of("/usr/bin/bash", &["bash"]), Some(Opener::Terminal));
        assert_eq!(of("/usr/bin/zsh", &["-zsh", "-l"]), Some(Opener::Terminal));
        assert_eq!(
            of(r"C:\Windows\System32\cmd.exe", &["cmd.exe", "/K"]),
            Some(Opener::Terminal)
        );
        for args in [
            &["bash", "-c", "x"][..],
            &["bash", "x.sh"],
            &["sh", "-s"],
            &["bash", "-i", "x.sh"],
        ] {
            assert_eq!(of("/usr/bin/bash", args), None, "{args:?}");
        }
        let hidden = ["powershell", "-w", "hidden", "-c", "x"];
        assert_eq!(
            of(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                &hidden
            ),
            None
        );
    }
}

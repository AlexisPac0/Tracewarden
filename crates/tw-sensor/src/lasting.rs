//! What makes a program the same one from one start to the next, whatever its version and where it was put this time.
//!
//! An update of Discord, or an AppImage that is started again, is not a new program. Whoever writes in the folder beside could pass for it: it could
//! as well replace the program itself.

/// The path of a program without what changes each time: the version of a Flatpak or of a snap, and the number of a process in
/// the path of one that is not where it says; the folder that an AppImage or `go run` makes at each start; and versions.
pub(crate) fn lasting(program: &str) -> String {
    if program.contains('\\') {
        let parts: Vec<&str> = program.split('\\').collect();
        let parts: Vec<String> = parts
            .iter()
            .enumerate()
            .map(|(at, part)| {
                if is_shelf(part, parts.get(at + 1).copied().unwrap_or_default()) {
                    "*".to_owned()
                } else {
                    lasting_folder(part)
                }
            })
            .collect();
        return parts.join("\\");
    }
    let mut parts: Vec<&str> = program.split('/').collect();
    // `/var/lib/flatpak/app/ID/x86_64/stable/COMMIT/files/…`, or the same in a home.
    let flatpak = parts.windows(2).position(|two| two == ["flatpak", "app"]);
    let changes = match (flatpak, parts.get(1)) {
        (Some(at), _) => at + 5,
        // `/snap/NAME/REVISION/…`
        (None, Some(&"snap")) => 3,
        // `/proc/PID/root/…`
        (None, Some(&"proc")) => 2,
        _ => {
            let parts: Vec<String> = parts
                .iter()
                .enumerate()
                .map(|(at, part)| {
                    let next = parts.get(at + 1).copied().unwrap_or_default();
                    // Where `uv` keeps what it fetched.
                    let is_fetched = at > 0 && parts.get(at - 1) == Some(&"archive-v0");
                    if is_shelf(part, next) || is_fetched {
                        "*".to_owned()
                    } else {
                        unversioned(part)
                    }
                })
                .collect();
            return parts.join("/");
        }
    };
    if let Some(part) = parts.get_mut(changes) {
        *part = "*";
    }
    parts.join("/")
}

/// Whether it is a folder of a cache made by the first letters of a hash, that `next` in it starts with: `43/4361eea4…`.
fn is_shelf(part: &str, next: &str) -> bool {
    part.len() == 2 && is_hash(next) && next.starts_with(part)
}

/// Whether it begins with a hash in hexadecimal, that names a thing after what is in it.
fn is_hash(word: &str) -> bool {
    let word = word.split('-').next().unwrap_or_default();
    word.len() >= 16 && word.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `v22.3.0` as `*`, `chrome-linux-131.0.6778.85` as `chrome-linux-*`, `.mount_Editorx7Ba2Q` as `.mount_Editor*` and `go-build1234` as `go-build*`.
fn unversioned(name: &str) -> String {
    // Six letters by chance, after the first six of the name of the AppImage.
    if let Some(mount) = name.strip_prefix(".mount_") {
        let end = mount.len().saturating_sub(6);
        return format!(".mount_{}*", mount.get(..end).unwrap_or_default());
    }
    // `mktemp` and Python make these.
    if let Some(chance) = name.strip_prefix("tmp") {
        if name.starts_with("tmp.") && name.len() == 14 || !name.contains('.') && chance.len() == 8
        {
            return "tmp*".to_owned();
        }
    }
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if name.strip_prefix("go-build").is_some_and(is_number) {
        return "go-build*".to_owned();
    }
    let is_version = |word: &str| {
        let number = word.strip_prefix('v').unwrap_or(word);
        number.contains('.')
            && number.starts_with(|c: char| c.is_ascii_digit())
            && number.chars().all(|c| c.is_ascii_digit() || c == '.')
            || word.len() >= 4 && is_number(word)
            || is_hash(word)
    };
    name.split_inclusive(['-', '_'])
        .map(|part| {
            let word = part.trim_end_matches(['-', '_']);
            let end = &part[word.len()..];
            format!("{}{end}", if is_version(word) { "*" } else { word })
        })
        .collect()
}

/// `app-1.0.9210` as `app-*`, `4.18.25110.5-0` as `*`, and `Spotify_1.2.3.0_x64__zpd` as `spotify_*_x64__zpd`, for a program of the Store.
/// In lower case, as Windows does not tell capitals apart.
fn lasting_folder(name: &str) -> String {
    let is_version = |part: &str| {
        let is_ours = |c: char| c.is_ascii_digit() || c == '.' || c == '-';
        part.contains('.')
            && part.starts_with(|c: char| c.is_ascii_digit())
            && part.chars().all(is_ours)
    };
    let name = name.to_ascii_lowercase();
    if name.strip_prefix("app-").is_some_and(is_version) {
        return "app-*".to_owned();
    }
    if let Some(start) = made_by_chance(&name) {
        return format!("{start}*");
    }
    // The number of a build, as in `chromium-1260`.
    if let Some((start, number)) = name.rsplit_once('-') {
        if number.len() >= 4 && number.bytes().all(|b| b.is_ascii_digit()) {
            return format!("{start}-*");
        }
    }
    let parts: Vec<&str> = name
        .split('_')
        .map(|part| if is_version(part) { "*" } else { part })
        .collect();
    parts.join("_")
}

/// How the name of a folder that a program of Windows makes at each start begins, if `name`, in lower case, is one: installers, archives that are opened,
/// programs in one file.
fn made_by_chance(name: &str) -> Option<&'static str> {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let is_hex = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit());
    let is_word = |text: &str| text.bytes().all(|b| b.is_ascii_alphanumeric());
    if is_hash(name) {
        return Some("");
    }
    // `{0F3A…}`.
    let inside = name.strip_prefix('{').and_then(|rest| rest.split_once('}'));
    if inside.is_some_and(|(id, _)| id.len() == 36) {
        return Some("{");
    }
    let stem = name.strip_suffix(".tmp");
    // Inno Setup, then NSIS.
    if stem
        .and_then(|stem| stem.strip_prefix("is-"))
        .is_some_and(|rest| rest.len() == 5 && is_word(rest))
    {
        return Some("is-");
    }
    if stem
        .and_then(|stem| stem.strip_prefix("ns"))
        .is_some_and(|rest| (2..=6).contains(&rest.len()) && is_word(rest))
    {
        return Some("ns");
    }
    // 7-Zip, for an archive that installs and for one that is open, then WinRAR.
    for start in ["7zs", "7zo"] {
        if name
            .strip_prefix(start)
            .is_some_and(|rest| is_hex(rest.strip_suffix(".tmp").unwrap_or(rest)))
        {
            return Some(start);
        }
    }
    if name.starts_with("rar$") {
        return Some("rar$");
    }
    // PyInstaller, Go, and what Python makes.
    if name.strip_prefix("_mei").is_some_and(is_number) {
        return Some("_mei");
    }
    if name.strip_prefix("go-build").is_some_and(is_number) {
        return Some("go-build");
    }
    let is_tmp = name
        .strip_prefix("tmp")
        .is_some_and(|rest| rest.len() == 8 && !rest.contains('.'));
    is_tmp.then_some("tmp")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_changes_each_time_does_not_make_it_new() {
        let app = "/var/lib/flatpak/app/org.x.Y/x86_64/stable";
        let home = "/home/a/.local/share/flatpak/app/org.x.Y/x86_64/stable";
        for (one, other) in [
            (
                format!("{app}/0a1b/files/bin/y"),
                format!("{app}/2c3d/files/bin/y"),
            ),
            (
                format!("{home}/0a1b/files/bin/y"),
                format!("{home}/2c3d/files/bin/y"),
            ),
            ("/snap/x/12/bin/x".to_owned(), "/snap/x/13/bin/x".to_owned()),
            ("/proc/12/root/x".to_owned(), "/proc/13/root/x".to_owned()),
        ] {
            assert_eq!(lasting(&one), lasting(&other));
        }
        for (one, other) in [
            (
                format!("{app}/0a1b/files/bin/y"),
                format!("{app}/0a1b/files/bin/z"),
            ),
            (
                "/var/lib/flatpak/app/a/x/s/1/f".to_owned(),
                "/var/lib/flatpak/app/b/x/s/1/f".to_owned(),
            ),
            ("/snap/x/12/bin/x".to_owned(), "/snap/y/12/bin/x".to_owned()),
            ("/opt/snap/12/x".to_owned(), "/opt/snap/13/x".to_owned()),
            ("/usr/bin/a".to_owned(), "/usr/bin/b".to_owned()),
        ] {
            assert_ne!(lasting(&one), lasting(&other));
        }
        for odd in ["", "/", "unknown", "/snap", "/proc/1", "/a/flatpak/app"] {
            // Nothing to leave out, and no panic.
            assert!(lasting(odd).len() <= odd.len());
        }
    }

    #[test]
    fn a_version_or_a_folder_made_by_chance_does_not_make_it_new() {
        for (path, expected) in [
            (
                "/home/al/.nvm/versions/node/v22.3.0/bin/node",
                "/home/al/.nvm/versions/node/*/bin/node",
            ),
            (
                "/home/al/.cache/puppeteer/chrome/linux-131.0.6778.85/chrome-linux64/chrome",
                "/home/al/.cache/puppeteer/chrome/linux-*/chrome-linux64/chrome",
            ),
            (
                "/home/al/.rustup/toolchains/1.85.0-x86_64-unknown-linux-gnu/bin/cargo",
                "/home/al/.rustup/toolchains/*-x86_64-unknown-linux-gnu/bin/cargo",
            ),
            (
                "/home/al/.local/share/x/versions/2.1.3",
                "/home/al/.local/share/x/versions/*",
            ),
            (
                "/tmp/.mount_Editorx7Ba2Q/usr/bin/editor",
                "/tmp/.mount_Editor*/usr/bin/editor",
            ),
            ("/tmp/.mount_x", "/tmp/.mount_*"),
            (
                "/tmp/go-build2815/b001/exe/main",
                "/tmp/go-build*/b001/exe/main",
            ),
            (
                "/home/al/.cache/go-build/43/4361eea4e48f005ef994b68c919c9b6f-d/main",
                "/home/al/.cache/go-build/*/*-d/main",
            ),
            (
                "/home/al/.cache/uv/archive-v0/OlL8zfQ2kR/bin/tool",
                "/home/al/.cache/uv/archive-v0/*/bin/tool",
            ),
            (
                "/home/al/.cache/ms-playwright/chromium_headless_shell-1260/chrome",
                "/home/al/.cache/ms-playwright/chromium_headless_shell-*/chrome",
            ),
            (
                "/tmp/appimage_extracted_fc41551e8543821636b0b0d5a8d2cdd1/AppRun",
                "/tmp/appimage_extracted_*/AppRun",
            ),
            ("/tmp/tmp.JpsDAHqvYk/rustup-init", "/tmp/tmp*/rustup-init"),
            ("/tmp/tmpab1_d2ef/x", "/tmp/tmp*/x"),
            // Not versions, nor chance.
            ("/tmp/tmpfiles/x", "/tmp/tmpfiles/x"),
            ("/home/al/ab/abc-64/x", "/home/al/ab/abc-64/x"),
            ("/usr/bin/python3.14", "/usr/bin/python3.14"),
            ("/home/al/go-build/x-2/y_3", "/home/al/go-build/x-2/y_3"),
            ("/home/al/.mount/a--b__", "/home/al/.mount/a--b__"),
        ] {
            assert_eq!(lasting(path), expected);
        }
    }

    #[test]
    fn a_new_version_on_windows_does_not_make_it_new() {
        for (path, expected) in [
            (
                r"C:\Users\Al\AppData\Local\Discord\app-1.0.9210\Discord.exe",
                r"c:\users\al\appdata\local\discord\app-*\discord.exe",
            ),
            (
                r"C:\X\Platform\4.18.25110.5-0\X.exe",
                r"c:\x\platform\*\x.exe",
            ),
            (r"C:\A.B_1.2.3.0_x64__zp\B.exe", r"c:\a.b_*_x64__zp\b.exe"),
            (r"C:\T\is-K3F0Q.tmp\setup.tmp", r"c:\t\is-*\setup.tmp"),
            (r"C:\T\nsw8A1B.tmp\x.exe", r"c:\t\ns*\x.exe"),
            (r"C:\T\7zS4F2B01AC\x.exe", r"c:\t\7zs*\x.exe"),
            (r"C:\T\7zO0C1D2E3F\x.exe", r"c:\t\7zo*\x.exe"),
            (r"C:\T\Rar$EXa1234.5678\x.exe", r"c:\t\rar$*\x.exe"),
            (
                r"C:\T\{0A1B2C3D-0A1B-0A1B-0A1B-0A1B2C3D4E5F}\.cr\x.exe",
                r"c:\t\{*\.cr\x.exe",
            ),
            (r"C:\T\_MEI123402\x.exe", r"c:\t\_mei*\x.exe"),
            (r"C:\T\tmpab1_d2ef\x.exe", r"c:\t\tmp*\x.exe"),
            (
                r"C:\Al\go-build\7e\7e6a398b7f166b6ba8468d70-d\x.exe",
                r"c:\al\go-build\*\*\x.exe",
            ),
            (r"C:\T\go-build12\b001\x.exe", r"c:\t\go-build*\b001\x.exe"),
            (
                r"C:\ms-playwright\chromium-1260\chrome-win\chrome.exe",
                r"c:\ms-playwright\chromium-*\chrome-win\chrome.exe",
            ),
            // Names that people chose.
            (
                r"C:\T\ns.tmp\is-it.tmp\x.exe",
                r"c:\t\ns.tmp\is-it.tmp\x.exe",
            ),
            (r"C:\7zip\{x}\tmpfiles\x.exe", r"c:\7zip\{x}\tmpfiles\x.exe"),
            (
                r"C:\python3.12\2024\app-x\1.exe",
                r"c:\python3.12\2024\app-x\1.exe",
            ),
        ] {
            assert_eq!(lasting(path), expected);
        }
    }
}

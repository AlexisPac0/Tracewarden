//! Where passwords, keys and tokens are in a home of Windows (ADR 0034).
//!
//! `tw-sensor` asks Windows to say who reads them, and `tw-core` knows by the path what was read. Linux has its own list, in `tw-sensor`.

use tw_schema::Secret;

/// Files of a home that hold a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// What they hold.
    pub secret: Secret,
    /// Their folder in the home, empty for the home itself. A `*` stands for one folder of any name.
    pub folder: &'static str,
    /// Their names. A `*` at the start or at the end stands for anything.
    pub names: &'static [&'static str],
}

impl Place {
    /// Whether a file of this name, in such a folder, is one. Capitals do not count.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        // The public half of a key is no secret.
        !name.ends_with(".pub")
            && self.names.iter().any(|known| {
                let known = known.to_ascii_lowercase();
                match (known.strip_prefix('*'), known.strip_suffix('*')) {
                    (Some(end), _) => name.ends_with(end),
                    (_, Some(start)) => name.starts_with(start),
                    _ => known == name,
                }
            })
    }

    fn is_folder(&self, folder: &str) -> bool {
        let mut parts = folder.split('\\');
        let is_so = self.folder.split('\\').all(|wanted| {
            parts
                .next()
                .is_some_and(|part| wanted == "*" || wanted.eq_ignore_ascii_case(part))
        });
        is_so && parts.next().is_none()
    }
}

/// The passwords of Firefox, the key they are locked with, and its cookies.
const FIREFOX: &[&str] = &[
    "logins.json",
    "logins-backup.json",
    "key4.db",
    "cookies.sqlite",
];

/// The same for Chrome, with the cards it fills in forms.
const CHROME: &[&str] = &["Login Data", "Login Data For Account", "Web Data"];

const COOKIES: &[&str] = &["Cookies"];

macro_rules! chrome {
    ($($folder:literal),* $(,)?) => {
        &[$(
            Place { secret: Secret::Browser, folder: concat!($folder, r"\*"), names: CHROME },
            Place { secret: Secret::Browser, folder: concat!($folder, r"\*\Network"), names: COOKIES },
        )*]
    };
}

macro_rules! firefox {
    ($($folder:literal),* $(,)?) => {
        &[$(Place { secret: Secret::Browser, folder: concat!(r"AppData\Roaming\", $folder, r"\Profiles\*"), names: FIREFOX },)*]
    };
}

const OF_CHROME: &[Place] = chrome![
    r"AppData\Local\Google\Chrome\User Data",
    r"AppData\Local\Google\Chrome Beta\User Data",
    r"AppData\Local\Google\Chrome SxS\User Data",
    r"AppData\Local\Chromium\User Data",
    r"AppData\Local\BraveSoftware\Brave-Browser\User Data",
    r"AppData\Local\Microsoft\Edge\User Data",
    r"AppData\Local\Vivaldi\User Data",
    r"AppData\Roaming\Opera Software\Opera Stable",
    r"AppData\Roaming\Opera Software\Opera GX Stable",
];

const OF_FIREFOX: &[Place] = firefox![
    r"Mozilla\Firefox",
    "Thunderbird",
    "librewolf",
    "Waterfox",
    "zen",
];

const fn place(secret: Secret, folder: &'static str, names: &'static [&'static str]) -> Place {
    Place {
        secret,
        folder,
        names,
    }
}

const OTHERS: &[Place] = &[
    // Opera without a profile of its own.
    place(
        Secret::Browser,
        r"AppData\Roaming\Opera Software\Opera Stable",
        CHROME,
    ),
    place(
        Secret::Browser,
        r"AppData\Roaming\Opera Software\Opera GX Stable",
        CHROME,
    ),
    place(Secret::SshKey, ".ssh", &["id_*"]),
    // What Windows itself keeps, for shared folders and remote machines.
    place(
        Secret::Keyring,
        r"AppData\Local\Microsoft\Credentials",
        &["*"],
    ),
    place(
        Secret::Keyring,
        r"AppData\Roaming\Microsoft\Credentials",
        &["*"],
    ),
    place(
        Secret::GpgKey,
        r"AppData\Roaming\gnupg\private-keys-v1.d",
        &["*.key"],
    ),
    place(
        Secret::PackageToken,
        "",
        &[".npmrc", ".yarnrc.yml", ".pypirc"],
    ),
    place(
        Secret::PackageToken,
        r"AppData\Local\pnpm\config",
        &["auth.ini"],
    ),
    place(
        Secret::PackageToken,
        ".cargo",
        &["credentials.toml", "credentials"],
    ),
    place(Secret::GitToken, "", &[".git-credentials"]),
    place(
        Secret::GitToken,
        r"AppData\Roaming\GitHub CLI",
        &["hosts.yml"],
    ),
    place(Secret::GitToken, r"AppData\Local\glab-cli", &["config.yml"]),
    place(Secret::ServerKey, ".aws", &["credentials"]),
    place(Secret::ServerKey, r".aws\sso\cache", &["*.json"]),
    place(Secret::ServerKey, r".aws\cli\cache", &["*.json"]),
    place(
        Secret::ServerKey,
        r"AppData\Roaming\gcloud",
        &[
            "credentials.db",
            "access_tokens.db",
            "application_default_credentials.json",
        ],
    ),
    place(
        Secret::ServerKey,
        ".azure",
        &[
            "msal_token_cache.json",
            "msal_token_cache.bin",
            "service_principal_entries.json",
        ],
    ),
    place(
        Secret::ServerKey,
        r"AppData\Roaming\terraform.d",
        &["credentials.tfrc.json"],
    ),
    place(Secret::ServerKey, ".kube", &["config"]),
    place(Secret::ServerKey, ".docker", &["config.json"]),
];

/// Every place.
pub fn places() -> impl Iterator<Item = &'static Place> {
    OF_CHROME.iter().chain(OF_FIREFOX).chain(OTHERS)
}

/// The home that `path` is in, as `C:\Users\al`, and the rest; `None` if it is in none. The folder that all share is not one.
#[must_use]
pub fn split_home(path: &str) -> Option<(&str, &str)> {
    const HOMES: &str = r":\users\";
    let start = path.get(1..=HOMES.len())?;
    if !start.eq_ignore_ascii_case(HOMES) {
        return None;
    }
    let from = 1 + HOMES.len();
    let end = from + path[from..].find('\\')?;
    let (home, rest) = (&path[..end], &path[end + 1..]);
    (!home[from..].eq_ignore_ascii_case("public")).then_some((home, rest))
}

/// What the file `path` holds, if it is in one of the places of a home.
#[must_use]
pub fn kind_of(path: &str) -> Option<Secret> {
    let (_, rest) = split_home(path)?;
    let (folder, name) = rest.rsplit_once('\\').unwrap_or(("", rest));
    places()
        .find(|place| place.is_folder(folder) && place.has(name))
        .map(|place| place.secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_known_by_its_path() {
        for (path, kind) in [
            (
                r"C:\Users\al\AppData\Local\Google\Chrome\User Data\Default\Login Data",
                Some(Secret::Browser),
            ),
            (
                r"c:\users\AL\appdata\local\google\chrome\user data\Profile 2\Network\cookies",
                Some(Secret::Browser),
            ),
            (
                r"D:\Users\al\AppData\Roaming\Mozilla\Firefox\Profiles\x1.default\logins.json",
                Some(Secret::Browser),
            ),
            (
                r"C:\Users\al\AppData\Roaming\Opera Software\Opera Stable\Login Data",
                Some(Secret::Browser),
            ),
            (r"C:\Users\al\.ssh\id_ed25519", Some(Secret::SshKey)),
            (r"C:\Users\al\.ssh\id_ed25519.pub", None),
            (r"C:\Users\al\.ssh\known_hosts", None),
            (
                r"C:\Users\al\AppData\Local\Microsoft\Credentials\DFBE70A7E5CC19A398EBF1B96859CE5D",
                Some(Secret::Keyring),
            ),
            (r"C:\Users\al\.npmrc", Some(Secret::PackageToken)),
            (r"C:\Users\al\.git-credentials", Some(Secret::GitToken)),
            (r"C:\Users\al\.kube\config", Some(Secret::ServerKey)),
            // Elsewhere, or deeper.
            (r"C:\Users\al\project\.npmrc", None),
            (r"C:\Users\Public\.npmrc", None),
            (
                r"C:\Users\al\AppData\Local\Google\Chrome\User Data\a\b\Login Data",
                None,
            ),
            (r"C:\.npmrc", None),
            (r"C:\Users\al", None),
            ("", None),
            ("é:\\users\\al\\.npmrc", None),
        ] {
            assert_eq!(kind_of(path), kind, "{path}");
        }
    }

    #[test]
    fn a_home_is_told_from_what_is_in_it() {
        assert_eq!(
            split_home(r"C:\Users\al b\Documents\x"),
            Some((r"C:\Users\al b", r"Documents\x"))
        );
        assert_eq!(split_home(r"C:\Users\PUBLIC\x"), None);
        assert_eq!(split_home(r"C:\Usersé"), None);
    }
}

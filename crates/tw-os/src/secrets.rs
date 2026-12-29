//! Where passwords, keys and tokens are in a home of Windows (ADR 0034).
//!
//! `tw-sensor` asks Windows to say who reads them, and `tw-core` knows by the path what was read. Linux has its own list, in `tw-sensor`, and shares with
//! this one what the extensions of a browser are ([`EXTENSIONS`], ADR 0055).

use tw_schema::Secret;

/// Files of a home that hold a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// What they hold.
    pub secret: Secret,
    /// Their folder in the home, empty for the home itself. A `*` stands for one folder of any name, and [`WALLETS`] and [`MANAGERS`] for those of some extensions.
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
        let is_so = self
            .folder
            .split('\\')
            .all(|wanted| parts.next().is_some_and(|part| stands_for(wanted, part)));
        is_so && parts.next().is_none()
    }
}

/// In a [`Place`], stands for the folder of any extension that keeps a wallet of cryptocurrency.
pub const WALLETS: &str = "{wallets}";

/// The same for those that keep passwords.
pub const MANAGERS: &str = "{managers}";

/// The extensions of Chrome and of those made from it whose own files are worth stealing: the most used ones. Chrome names the folder of each by its number
/// in the store.
pub const EXTENSIONS: &[(&str, &str, &str)] = &[
    (WALLETS, "nkbihfbeogaeaoehlefnkodbefgpgknn", "MetaMask"),
    (WALLETS, "bfnaelmomeimhlpmgjnjophhpkkoljpa", "Phantom"),
    (
        WALLETS,
        "hnfanknocfeofbddgcijnmhnfnkdnaad",
        "Coinbase Wallet",
    ),
    (WALLETS, "egjidjbpglichdcondbcbdnbeeppgdph", "Trust Wallet"),
    (WALLETS, "acmacodkjbdgmoleebolmdjonilkdbch", "Rabby"),
    (WALLETS, "mcohilncbfahbmgdjkbpemcciiolgcge", "OKX Wallet"),
    (WALLETS, "dmkamcknogkgcdfhhbddcghachkejeap", "Keplr"),
    (WALLETS, "ibnejdfjmmkpcnlpebklmnkoeoihofec", "TronLink"),
    (WALLETS, "bhhhlbepdkbapadjdnnojkbgioiodbic", "Solflare"),
    (WALLETS, "fnjhmkhhmkbjkkabndcnnogagogbneec", "Ronin"),
    (WALLETS, "aeachknmefphepccionboohckonoeemg", "Coin98"),
    (WALLETS, "opcgpfmipidbgpenhmajoajpbobppdil", "Slush"),
    (WALLETS, "ejjladinnckdgjemekebdpeokbikhfci", "Petra"),
    (WALLETS, "ffnbelfdoeiohenkjibnmadjiehjhajb", "Yoroi"),
    (WALLETS, "hpglfhgfnhbgpjdenjgmdgoeiappafln", "Guarda"),
    // In the store of Edge.
    (WALLETS, "ejbalbakoplchlghecdalmeeeajnimhm", "MetaMask"),
    (WALLETS, "pbpjkcldjiffchgbbndmhojiacbgflha", "OKX Wallet"),
    (MANAGERS, "nngceckbapebfimnlniiiahkandclblb", "Bitwarden"),
    (MANAGERS, "hdokiejnpimakedhajhdlcegeplioahd", "LastPass"),
    (MANAGERS, "aeblfdkhhhdcdjpifhhbdiojplfjncoa", "1Password"),
    (MANAGERS, "fdjamakpfbbddfjaooikfcpapjohcfmg", "Dashlane"),
    (MANAGERS, "eiaeiblijfjekdanodkjadfinkhbfgcd", "NordPass"),
    (MANAGERS, "ghmbeldphafepmbegfdlkpapadhbakde", "Proton Pass"),
    (MANAGERS, "pnlccmojcmeohlpggmfnbbiapkmbliob", "RoboForm"),
    // In the store of Edge.
    (MANAGERS, "jbkfoedolllekgbhcbcoahefnbanhhlh", "Bitwarden"),
    (MANAGERS, "bbcinlkgjjkejfdpemiealijmmooekmp", "LastPass"),
    (MANAGERS, "dppgmdbiimibapkepcbdbmkaabgiofem", "1Password"),
];

/// The names that a decoy may have, in the home or in a folder of it that is not hidden (ADR 0056). A file that has one is a decoy only if it has the mark that
/// `tw-deception` puts in it: anyone may have a file called this.
pub const DECOYS: &[&str] = &[
    "passwords.txt",
    "mots de passe.txt",
    "wallet private key.txt",
    "wallet cle privee.txt",
    "rootkey.csv",
];

/// Whether `part`, in the folder of a [`Place`], stands for several folders.
#[must_use]
pub fn is_several(part: &str) -> bool {
    ["*", WALLETS, MANAGERS].contains(&part)
}

/// Whether `part`, in the folder of a [`Place`], stands for the folder `name`. Capitals do not count.
#[must_use]
pub fn stands_for(part: &str, name: &str) -> bool {
    match part {
        "*" => true,
        WALLETS | MANAGERS => EXTENSIONS
            .iter()
            .any(|(kind, number, _)| *kind == part && number.eq_ignore_ascii_case(name)),
        _ => part.eq_ignore_ascii_case(name),
    }
}

/// The files of a LevelDB, where Chrome and what is made with Electron keep their settings. The others that it has hold none.
pub const LEVELDB: &[&str] = &["*.ldb", "*.log"];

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
            Place { secret: Secret::Wallet, folder: concat!($folder, r"\*\Local Extension Settings\{wallets}"), names: LEVELDB },
            Place { secret: Secret::Browser, folder: concat!($folder, r"\*\Local Extension Settings\{managers}"), names: LEVELDB },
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

/// What the coding assistants keep of their owner's account.
const OF_ASSISTANTS: &[Place] = &[
    place(Secret::AiToken, ".claude", &[".credentials.json"]),
    place(
        Secret::AiToken,
        ".codex",
        &["auth.json", ".credentials.json"],
    ),
    place(
        Secret::AiToken,
        ".gemini",
        &["oauth_creds.json", "gemini-credentials.json"],
    ),
    place(Secret::AiToken, ".copilot", &["config.json"]),
    place(
        Secret::AiToken,
        r"AppData\Local\github-copilot",
        &["apps.json", "hosts.json"],
    ),
    place(
        Secret::AiToken,
        r".local\share\opencode",
        &["auth.json", "opencode.db"],
    ),
    place(Secret::AiToken, ".qwen", &["oauth_creds.json"]),
    place(Secret::AiToken, r"AppData\Roaming\Cursor", &["auth.json"]),
    place(
        Secret::AiToken,
        r"AppData\Roaming\Cursor\User\globalStorage",
        EDITOR,
    ),
    place(
        Secret::AiToken,
        r"AppData\Roaming\Windsurf\User\globalStorage",
        EDITOR,
    ),
];

/// Where an editor made from VS Code keeps its own settings, and the copy it makes of them.
const EDITOR: &[&str] = &["state.vscdb", "state.vscdb.backup"];

/// The wallets of cryptocurrency that are programs of their own.
const OF_WALLETS: &[Place] = &[
    place(Secret::Wallet, r"AppData\Local\Bitcoin", &["wallet.dat"]),
    place(
        Secret::Wallet,
        r"AppData\Local\Bitcoin\wallets",
        &["wallet.dat"],
    ),
    place(
        Secret::Wallet,
        r"AppData\Local\Bitcoin\wallets\*",
        &["wallet.dat"],
    ),
    place(Secret::Wallet, r"AppData\Roaming\Bitcoin", &["wallet.dat"]),
    place(
        Secret::Wallet,
        r"AppData\Roaming\Bitcoin\wallets",
        &["wallet.dat"],
    ),
    place(
        Secret::Wallet,
        r"AppData\Roaming\Bitcoin\wallets\*",
        &["wallet.dat"],
    ),
    place(
        Secret::Wallet,
        r"AppData\Roaming\Litecoin\wallets\*",
        &["wallet.dat"],
    ),
    place(Secret::Wallet, r"AppData\Roaming\Dogecoin", &["wallet.dat"]),
    place(Secret::Wallet, r"AppData\Roaming\Electrum\wallets", &["*"]),
    place(
        Secret::Wallet,
        r"AppData\Roaming\Exodus\exodus.wallet",
        &["*.seco", "passphrase.json"],
    ),
    place(
        Secret::Wallet,
        r"AppData\Roaming\atomic\Local Storage\leveldb",
        LEVELDB,
    ),
    place(
        Secret::Wallet,
        r"AppData\Roaming\Guarda\Local Storage\leveldb",
        LEVELDB,
    ),
    place(
        Secret::Wallet,
        r"AppData\Roaming\Sparrow\wallets",
        &["*.mv.db", "*.json"],
    ),
    place(
        Secret::Wallet,
        r"AppData\Roaming\WalletWasabi\Client\Wallets",
        &["*.json"],
    ),
    place(
        Secret::Wallet,
        r"AppData\Local\Coinomi\Coinomi\wallets",
        &["*"],
    ),
    place(Secret::Wallet, r"Documents\Monero\wallets\*", &["*.keys"]),
    place(
        Secret::Wallet,
        r"AppData\Local\Ethereum\keystore",
        &["UTC--*"],
    ),
    place(
        Secret::Wallet,
        r"AppData\Roaming\Ethereum\keystore",
        &["UTC--*"],
    ),
    place(Secret::Wallet, r".config\solana", &["id.json"]),
];

/// Where someone stays logged in.
const OF_SESSIONS: &[Place] = &[
    place(
        Secret::Session,
        r"AppData\Roaming\discord\Local Storage\leveldb",
        LEVELDB,
    ),
    place(
        Secret::Session,
        r"AppData\Roaming\discordcanary\Local Storage\leveldb",
        LEVELDB,
    ),
    place(
        Secret::Session,
        r"AppData\Roaming\discordptb\Local Storage\leveldb",
        LEVELDB,
    ),
    // The key that the rest of the folder is locked with.
    place(
        Secret::Session,
        r"AppData\Roaming\Telegram Desktop\tdata",
        TELEGRAM,
    ),
    // From the store of Windows.
    place(
        Secret::Session,
        r"AppData\Local\Packages\TelegramMessengerLLP.TelegramDesktop_t4vj0pshhgkwm\LocalCache\Roaming\Telegram Desktop UWP\tdata",
        TELEGRAM,
    ),
    place(Secret::Session, r"AppData\Local\Steam", &["local.vdf"]),
    place(Secret::Session, r"AppData\Roaming\Signal", &["config.json"]),
    place(Secret::Session, r"AppData\Roaming\Slack\Network", COOKIES),
    place(
        Secret::Session,
        r"AppData\Roaming\Slack\Local Storage\leveldb",
        LEVELDB,
    ),
];

/// The key of Telegram, that the rest of its folder is locked with. The copy that it makes ends in `s` too.
const TELEGRAM: &[&str] = &["key_datas"];

/// Decoys. The mark in the file says which are (`tw-deception`): whoever looks for them has to read it.
const OF_DECOYS: &[Place] = &[
    place(Secret::Decoy, "", DECOYS),
    place(Secret::Decoy, "*", DECOYS),
];

/// Every place.
pub fn places() -> impl Iterator<Item = &'static Place> {
    [
        OF_CHROME,
        OF_FIREFOX,
        OTHERS,
        OF_ASSISTANTS,
        OF_WALLETS,
        OF_SESSIONS,
        OF_DECOYS,
    ]
    .into_iter()
    .flatten()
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
            (r"C:\Users\al\passwords.txt", Some(Secret::Decoy)),
            (r"C:\Users\al\Documents\Passwords.txt", Some(Secret::Decoy)),
            (r"C:\Users\al\Documents\work\passwords.txt", None),
            (r"C:\Users\al\.git-credentials", Some(Secret::GitToken)),
            (r"C:\Users\al\.kube\config", Some(Secret::ServerKey)),
            (
                r"C:\Users\al\.claude\.credentials.json",
                Some(Secret::AiToken),
            ),
            (r"C:\Users\al\.claude\settings.json", None),
            (
                r"C:\Users\al\AppData\Roaming\Cursor\User\globalStorage\state.vscdb",
                Some(Secret::AiToken),
            ),
            (
                r"C:\Users\al\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000005.ldb",
                Some(Secret::Wallet),
            ),
            (
                r"C:\Users\al\AppData\Local\Microsoft\Edge\User Data\Default\Local Extension Settings\jbkfoedolllekgbhcbcoahefnbanhhlh\000003.log",
                Some(Secret::Browser),
            ),
            (
                r"C:\Users\al\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\cjpalhdlnbpafiamejdnhcphjbkeiagm\000003.log",
                None,
            ),
            (
                r"C:\Users\al\AppData\Roaming\Electrum\wallets\savings",
                Some(Secret::Wallet),
            ),
            (
                r"C:\Users\al\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb",
                Some(Secret::Session),
            ),
            (
                r"C:\Users\al\AppData\Roaming\Telegram Desktop\tdata\key_datas",
                Some(Secret::Session),
            ),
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

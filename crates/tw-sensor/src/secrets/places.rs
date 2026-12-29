//! Where secrets are, in each home, and the marks that make the kernel ask.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::OFlag;
use tw_os::secrets::{LEVELDB, MANAGERS, WALLETS, is_several, stands_for};
use tw_program::homes;
use tw_schema::Secret;

use self::decoys::Called;
use crate::files::look::Place;

mod decoys;

/// The passwords of Firefox, the key they are locked with, and its cookies, those just written included.
const FIREFOX: &[&str] = &[
    "logins.json",
    "logins-backup.json",
    "key4.db",
    "cookies.sqlite",
    "cookies.sqlite-wal",
];

/// The same for Chrome, with the cards it fills in forms.
const CHROME: &[&str] = &[
    "Login Data",
    "Login Data For Account",
    "Cookies",
    "Web Data",
];

/// Where Firefox and those made from it keep their profiles, in a home or in what stands for one.
const FIREFOX_PROFILES: &[&str] = &[
    ".mozilla/firefox",
    ".config/mozilla/firefox",
    ".librewolf",
    ".config/librewolf/librewolf",
    ".waterfox",
    ".zen",
    ".config/zen",
    ".thunderbird",
];

/// Where Chrome and those made from it keep theirs, in the folder of settings.
const CHROME_PROFILES: &[&str] = &[
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-unstable",
    "chromium",
    "BraveSoftware/Brave-Browser",
    "microsoft-edge",
    "vivaldi",
    "opera",
];

/// Most names followed at one `*`, and most files watched in all: past that, someone is filling a folder.
const MAX_NAMES: usize = 256;
const MAX_FILES: usize = 4096;

/// A private key of SSH: its public half ends in `.pub`, which [`Kind::has`] leaves out.
const SSH: &[&str] = &["id_*"];

/// GNOME Keyring and KWallet.
const KEYRINGS: &[&str] = &["*.keyring", "*.keystore", "*.kwl"];

const GNUPG: &[&str] = &["*.key"];

/// Where the tools of a developer leave what opens their accounts: the folder in a home, and the files there.
const TOKENS: &[(Secret, &str, &[&str])] = &[
    (
        Secret::PackageToken,
        ".",
        &[".npmrc", ".yarnrc.yml", ".pypirc"],
    ),
    (Secret::PackageToken, ".config/pnpm", &["auth.ini"]),
    (
        Secret::PackageToken,
        ".cargo",
        &["credentials.toml", "credentials"],
    ),
    (Secret::GitToken, ".", &[".git-credentials"]),
    (Secret::GitToken, ".config/git", &["credentials"]),
    (Secret::GitToken, ".config/gh", &["hosts.yml"]),
    (Secret::GitToken, ".config/glab-cli", &["config.yml"]),
    (Secret::ServerKey, ".aws", &["credentials"]),
    (Secret::ServerKey, ".aws/sso/cache", &["*.json"]),
    (Secret::ServerKey, ".aws/cli/cache", &["*.json"]),
    (
        Secret::ServerKey,
        ".config/gcloud",
        &[
            "credentials.db",
            "access_tokens.db",
            "application_default_credentials.json",
        ],
    ),
    (
        Secret::ServerKey,
        ".azure",
        &[
            "msal_token_cache.json",
            "msal_token_cache.bin",
            "service_principal_entries.json",
        ],
    ),
    (
        Secret::ServerKey,
        ".terraform.d",
        &["credentials.tfrc.json"],
    ),
    (Secret::ServerKey, ".kube", &["config"]),
    (Secret::ServerKey, ".docker", &["config.json"]),
    (Secret::ServerKey, ".config/containers", &["auth.json"]),
];

/// Folders of a home, and the files there.
type Places = &'static [(&'static str, &'static [&'static str])];

/// What the coding assistants keep of their owner's account (ADR 0055).
const ASSISTANTS: Places = &[
    (".claude", &[".credentials.json"]),
    (".codex", &["auth.json", ".credentials.json"]),
    (".gemini", &["oauth_creds.json", "gemini-credentials.json"]),
    (".copilot", &["config.json"]),
    (".config/github-copilot", &["apps.json", "hosts.json"]),
    (".local/share/opencode", &["auth.json", "opencode.db"]),
    (".qwen", &["oauth_creds.json"]),
    (".config/goose", &["secrets.yaml"]),
    (".config/cursor", &["auth.json"]),
    (".config/Cursor/User/globalStorage", EDITOR),
    (".config/Windsurf/User/globalStorage", EDITOR),
];

/// Where an editor made from VS Code keeps its own settings, and the copy it makes of them.
const EDITOR: &[&str] = &["state.vscdb", "state.vscdb.backup"];

/// The wallets of cryptocurrency that are programs of their own.
const OWN_WALLETS: Places = &[
    (".bitcoin", WALLET),
    (".bitcoin/wallets", WALLET),
    (".bitcoin/wallets/*", WALLET),
    (".var/app/org.bitcoincore.bitcoin-qt/data", WALLET),
    (".var/app/org.bitcoincore.bitcoin-qt/data/wallets", WALLET),
    (".var/app/org.bitcoincore.bitcoin-qt/data/wallets/*", WALLET),
    (".litecoin", WALLET),
    (".litecoin/wallets/*", WALLET),
    (".dogecoin", WALLET),
    (ELECTRUM, ANY),
    (ELECTRUM_FLATPAK, ANY),
    (".config/Exodus/exodus.wallet", EXODUS),
    (
        ".var/app/io.exodus.Exodus/config/Exodus/exodus.wallet",
        EXODUS,
    ),
    (".config/atomic/Local Storage/leveldb", LEVELDB),
    (".config/Guarda/Local Storage/leveldb", LEVELDB),
    (".sparrow/wallets", &["*.mv.db", "*.json"]),
    (".walletwasabi/client/Wallets", &["*.json"]),
    ("Monero/wallets/*", &["*.keys"]),
    (
        ".var/app/org.getmonero.Monero/Monero/wallets/*",
        &["*.keys"],
    ),
    (".ethereum/keystore", &["UTC--*"]),
    (".config/solana", &["id.json"]),
];

const WALLET: &[&str] = &["wallet.dat"];

const EXODUS: &[&str] = &["*.seco", "passphrase.json"];

/// Electrum names its wallets as their owner wants.
const ELECTRUM: &str = ".electrum/wallets";
const ELECTRUM_FLATPAK: &str = ".var/app/org.electrum.electrum/.electrum/wallets";
const ANY: &[&str] = &["*"];

/// Where someone stays logged in.
const SESSIONS: Places = &[
    (".config/discord/Local Storage/leveldb", LEVELDB),
    (".config/discordcanary/Local Storage/leveldb", LEVELDB),
    (".config/discordptb/Local Storage/leveldb", LEVELDB),
    (".config/vesktop/sessionData/Local Storage/leveldb", LEVELDB),
    (
        ".var/app/com.discordapp.Discord/config/discord/Local Storage/leveldb",
        LEVELDB,
    ),
    (
        ".var/app/dev.vencord.Vesktop/config/vesktop/sessionData/Local Storage/leveldb",
        LEVELDB,
    ),
    (
        "snap/discord/*/.config/discord/Local Storage/leveldb",
        LEVELDB,
    ),
    (".local/share/TelegramDesktop/tdata", TELEGRAM),
    (
        ".var/app/org.telegram.desktop/data/TelegramDesktop/tdata",
        TELEGRAM,
    ),
    (
        "snap/telegram-desktop/*/.local/share/TelegramDesktop/tdata",
        TELEGRAM,
    ),
    (".local/share/Steam", STEAM),
    (".steam/debian-installation", STEAM),
    (".var/app/com.valvesoftware.Steam/.local/share/Steam", STEAM),
    ("snap/steam/common/.local/share/Steam", STEAM),
    (".config/Signal", SIGNAL),
    (".var/app/org.signal.Signal/config/Signal", SIGNAL),
    ("snap/signal-desktop/*/.config/Signal", SIGNAL),
    (".config/Slack", &["Cookies"]),
    (".config/Slack/Local Storage/leveldb", LEVELDB),
    (".var/app/com.slack.Slack/config/Slack", &["Cookies"]),
    (
        ".var/app/com.slack.Slack/config/Slack/Local Storage/leveldb",
        LEVELDB,
    ),
];

/// The key that the rest of the folder of Telegram is locked with.
const TELEGRAM: &[&str] = &["key_datas"];

const STEAM: &[&str] = &["local.vdf"];

const SIGNAL: &[&str] = &["config.json"];

/// What the assistants, the wallets and the sessions are, with where they are.
const TODAY: [(Secret, Places); 3] = [
    (Secret::AiToken, ASSISTANTS),
    (Secret::Wallet, OWN_WALLETS),
    (Secret::Session, SESSIONS),
];

/// The home itself, as a folder to look in.
const HOME: &str = ".";

/// What a folder holds: a kind of secret, and the names it goes by there. A name starts or ends with `*` for
/// anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Kind {
    secret: Secret,
    names: &'static [&'static str],
}

impl Kind {
    pub(super) fn secret(self) -> Secret {
        self.secret
    }

    /// Whether a file of this name, in such a folder, is a secret.
    pub(super) fn has(self, name: &str) -> bool {
        is_one_of(self.names, name)
    }
}

fn is_one_of(names: &[&str], name: &str) -> bool {
    !name.ends_with(".pub")
        && names.iter().any(
            |known| match (known.strip_prefix('*'), known.strip_suffix('*')) {
                (Some(end), _) => name.ends_with(end),
                (_, Some(start)) => name.starts_with(start),
                _ => *known == name,
            },
        )
}

/// Whether a file may be a secret, from its name, and from its folder where any name is one.
pub(super) fn may_be(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let is_in = |folder: &str| path.parent().is_some_and(|parent| parent.ends_with(folder));
    let today = TODAY.iter().flat_map(|(_, places)| *places);
    [FIREFOX, CHROME, SSH, KEYRINGS, GNUPG, LEVELDB]
        .into_iter()
        .chain(TOKENS.iter().map(|(_, _, names)| *names))
        .chain(today.map(|(_, names)| *names))
        .filter(|names| *names != ANY)
        .any(|names| is_one_of(names, name))
        || is_in(ELECTRUM)
}

/// The folders to look in, in a home. A `*` stands for each name there is, and [`WALLETS`] and [`MANAGERS`] for those of some extensions.
fn folders() -> Vec<(Kind, String)> {
    let mut all = Vec::new();
    let firefox = Kind {
        secret: Secret::Browser,
        names: FIREFOX,
    };
    let chrome = Kind {
        secret: Secret::Browser,
        names: CHROME,
    };
    // Flatpak gives each program a home of its own, and so does Snap.
    for (home, settings) in [
        ("", ".config/"),
        (".var/app/*/", ".var/app/*/config/"),
        ("snap/*/common/", "snap/*/common/"),
        ("snap/*/*/", "snap/*/*/.config/"),
    ] {
        for profiles in FIREFOX_PROFILES {
            all.push((firefox, format!("{home}{profiles}/*")));
        }
        if !home.is_empty() {
            // Where Flatpak puts what is in `~/.config` elsewhere.
            all.push((firefox, format!("{settings}mozilla/firefox/*")));
        }
        for profiles in CHROME_PROFILES {
            for inside in ["", "/*", "/*/Network"] {
                all.push((chrome, format!("{settings}{profiles}{inside}")));
            }
            for (secret, extensions) in [(Secret::Wallet, WALLETS), (Secret::Browser, MANAGERS)] {
                let names = LEVELDB;
                let folder =
                    format!("{settings}{profiles}/*/Local Extension Settings/{extensions}");
                all.push((Kind { secret, names }, folder));
            }
        }
    }
    let others = [
        (Secret::SshKey, ".ssh", SSH),
        (Secret::Keyring, ".local/share/keyrings", KEYRINGS),
        // Since Fedora 45, where oo7 took the place of GNOME Keyring.
        (Secret::Keyring, ".local/share/keyrings/v1", KEYRINGS),
        (Secret::Keyring, ".local/share/kwalletd", KEYRINGS),
        (Secret::GpgKey, ".gnupg/private-keys-v1.d", GNUPG),
    ];
    for (secret, folder, names) in others.iter().chain(TOKENS) {
        let kind = Kind {
            secret: *secret,
            names,
        };
        all.push((kind, (*folder).to_owned()));
    }
    for (secret, places) in TODAY {
        for (folder, names) in places {
            all.push((Kind { secret, names }, (*folder).to_owned()));
        }
    }
    all
}

/// A file: its device and its inode.
pub(super) type FileId = (u64, u64);

/// What is watched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Watched {
    /// The secrets, by what they are: a name can change.
    pub(super) files: HashMap<FileId, (Secret, String)>,
    /// The folders they are in, which are watched for those to come. Not those of the decoys: people work there.
    pub(super) folders: BTreeMap<String, (Kind, FileId)>,
    /// The files that have the name of a decoy, and whether each is one.
    called: Called,
}

/// Looks for every secret of the machine at `root`. `mark` is given each file and folder that `before` did not
/// have. What could not be looked at is given to `hidden`, with the reason.
pub(super) fn look(
    root: &Path,
    before: &Watched,
    mark: &mut dyn FnMut(&File, bool) -> io::Result<()>,
    hidden: &mut dyn FnMut(&str, &io::Error),
) -> Watched {
    let mut watched = Watched::default();
    let passwd = match fs::read(root.join("etc/passwd")) {
        Ok(passwd) => String::from_utf8_lossy(&passwd).into_owned(),
        Err(error) => {
            hidden("/etc/passwd", &error);
            return before.clone();
        }
    };
    let marked: HashSet<FileId> = before
        .files
        .keys()
        .copied()
        .chain(before.folders.values().map(|(_, id)| *id))
        .collect();
    let folders = folders();
    for home in homes(&passwd) {
        let place = match Place::home(&root.join(home.trim_start_matches('/'))) {
            Ok(place) => place,
            // An account whose home was never made.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                hidden(&home, &error);
                continue;
            }
        };
        for (kind, pattern) in &folders {
            for folder in expand(&place, pattern) {
                let mut look = Look {
                    place: &place,
                    home: &home,
                    marked: &marked,
                    watched: &mut watched,
                    mark,
                    hidden,
                };
                look.folder(*kind, &folder);
            }
        }
        let mut look = Look {
            place: &place,
            home: &home,
            marked: &marked,
            watched: &mut watched,
            mark,
            hidden,
        };
        look.decoys(&before.called);
    }
    watched
}

struct Look<'a> {
    place: &'a Place,
    home: &'a str,
    marked: &'a HashSet<FileId>,
    watched: &'a mut Watched,
    mark: &'a mut dyn FnMut(&File, bool) -> io::Result<()>,
    hidden: &'a mut dyn FnMut(&str, &io::Error),
}

impl Look<'_> {
    /// Watches the secrets of a folder, and the folder if it has any.
    fn folder(&mut self, kind: Kind, folder: &str) {
        // Two patterns can lead to it.
        if self
            .watched
            .folders
            .contains_key(&format!("{}/{folder}", self.home))
        {
            return;
        }
        let names = match self.place.list(Path::new(folder)) {
            Ok(names) => names,
            Err(Errno::ENOENT | Errno::ENOTDIR) => return,
            Err(error) => return self.hide(folder, &error.into()),
        };
        let mut found = false;
        for name in names.iter().filter(|name| kind.has(name)) {
            let path = match folder {
                HOME => name.clone(),
                _ => format!("{folder}/{name}"),
            };
            match self.secret(kind.secret, &path) {
                Ok(is_there) => found |= is_there,
                Err(error) => self.hide(&path, &error),
            }
        }
        // Not the home itself: each program that starts reads its settings there, and would wait for us. A secret
        // written anew there is found at the next look.
        if !found || folder == HOME {
            return;
        }
        let watched = self.open(folder).and_then(|opened| {
            let Some((file, id)) = opened else {
                return Ok(());
            };
            self.watch(&file, id, true)?;
            let path = format!("{}/{folder}", self.home);
            self.watched.folders.insert(path, (kind, id));
            Ok(())
        });
        if let Err(error) = watched {
            self.hide(folder, &error);
        }
    }

    /// Watches a secret; returns whether it is there.
    fn secret(&mut self, secret: Secret, path: &str) -> io::Result<bool> {
        if self.watched.files.len() >= MAX_FILES {
            return Err(io::Error::other(format!("more than {MAX_FILES} secrets")));
        }
        let Some((file, id)) = self.open(path)? else {
            return Ok(false);
        };
        let kind = file.metadata()?.file_type();
        if kind.is_symlink() {
            return Err(io::Error::other("it is a link, and is not followed"));
        }
        if !kind.is_file() {
            return Ok(false);
        }
        self.watch(&file, id, false)?;
        let path = format!("{}/{path}", self.home);
        self.watched.files.insert(id, (secret, path));
        Ok(true)
    }

    fn hide(&mut self, path: &str, error: &io::Error) {
        (self.hidden)(&format!("{}/{path}", self.home), error);
    }

    /// Holds a file without opening it.
    fn open(&self, path: &str) -> io::Result<Option<(File, FileId)>> {
        let file = match self.place.at(Path::new(path), OFlag::O_PATH) {
            Ok(file) => File::from(file),
            // Gone since the folder was listed.
            Err(Errno::ENOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let meta = file.metadata()?;
        Ok(Some((file, (meta.dev(), meta.ino()))))
    }

    fn watch(&mut self, file: &File, id: FileId, is_folder: bool) -> io::Result<()> {
        if self.marked.contains(&id) {
            return Ok(());
        }
        (self.mark)(file, is_folder)
    }
}

/// The folders that `pattern` stands for. Those that cannot be listed have none.
fn expand(place: &Place, pattern: &str) -> Vec<String> {
    let mut found = vec![String::new()];
    let mut parts = pattern.split('/').peekable();
    while let Some(part) = parts.next() {
        found = found
            .into_iter()
            .flat_map(|folder| {
                let join = |name: &str| match folder.is_empty() {
                    true => name.to_owned(),
                    false => format!("{folder}/{name}"),
                };
                if !is_several(part) {
                    return vec![join(part)];
                }
                let names = place.list(Path::new(&folder)).unwrap_or_default();
                let names = names.iter().filter(|name| stands_for(part, name));
                let names = names.take(MAX_NAMES);
                names.map(|name| join(name)).collect()
            })
            .collect();
        // Nothing to look for further down in a folder that is not there.
        if parts.peek().is_some() && !is_several(part) {
            found.retain(|folder| place.at(Path::new(folder), OFlag::O_PATH).is_ok());
        }
    }
    found
}

/// What the file at `path` is.
pub(super) fn id(path: &Path) -> Option<FileId> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// The name of an open file for calls that take a path: the file itself, wherever it is by now.
pub(super) fn itself(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

#[cfg(test)]
mod tests;

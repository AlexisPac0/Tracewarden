//! Whose secret a file is, from where it is.

use tw_os::secrets;

/// What a file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Place {
    /// Which title says it.
    pub(super) kind: &'static str,
    /// The program or the service it belongs to, if the title names it.
    pub(super) name: &'static str,
}

/// The browsers, by a part of the path of their profiles. Those made from another one come first.
const BROWSERS: &[(&str, &str)] = &[
    ("thunderbird", "Thunderbird"),
    ("librewolf", "LibreWolf"),
    ("waterfox", "Waterfox"),
    ("zen/", "Zen"),
    ("firefox", "Firefox"),
    ("google-chrome", "Chrome"),
    ("google/chrome", "Chrome"),
    ("bravesoftware", "Brave"),
    ("microsoft-edge", "Edge"),
    ("microsoft/edge", "Edge"),
    ("vivaldi", "Vivaldi"),
    ("opera", "Opera"),
    ("chromium", "Chromium"),
];

/// What browsers call the file of their passwords, or of the key that opens them, and the one of their cookies.
const PASSWORDS: &[&str] = &[
    "logins.json",
    "logins-backup.json",
    "key4.db",
    "login data",
    "login data for account",
];
const COOKIES: &[&str] = &["cookies.sqlite", "cookies.sqlite-wal", "cookies"];

/// The other secrets, by a part of their path.
const OTHERS: &[(&str, &str, &str)] = &[
    ("/.ssh/", "yours", ""),
    ("/keyrings/", "keyring", ""),
    ("/kwalletd/", "keyring", ""),
    ("/microsoft/credentials/", "keyring", ""),
    ("gnupg/", "gnupg", ""),
    ("/.npmrc", "yours", "npm"),
    ("/.yarnrc.yml", "yours", "npm"),
    ("/pnpm/", "yours", "npm"),
    ("/.pypirc", "yours", "PyPI"),
    ("/.cargo/", "yours", "crates.io"),
    ("/gh/hosts.yml", "yours", "GitHub"),
    ("/github cli/", "yours", "GitHub"),
    ("/glab-cli/", "yours", "GitLab"),
    ("/.git-credentials", "yours", "Git"),
    ("/git/credentials", "yours", "Git"),
    ("/.aws/", "yours", "AWS"),
    ("/gcloud/", "yours", "Google Cloud"),
    ("/.azure/", "yours", "Azure"),
    ("terraform.d/", "yours", "Terraform"),
    ("/.kube/", "yours", "Kubernetes"),
    ("/.docker/", "yours", "Docker"),
    ("/containers/", "yours", "Podman"),
    // What thieves take since 2026 (ADR 0055): the coding assistants.
    ("/.claude/", "yours", "Claude"),
    ("/.codex/", "yours", "Codex"),
    ("/.gemini/", "yours", "Gemini"),
    ("/.copilot/", "yours", "Copilot"),
    ("/github-copilot/", "yours", "Copilot"),
    ("/opencode/", "yours", "opencode"),
    ("/.qwen/", "yours", "Qwen"),
    ("/goose/", "yours", "Goose"),
    ("/cursor/", "yours", "Cursor"),
    ("/windsurf/", "yours", "Windsurf"),
    // The wallets.
    ("bitcoin", "wallet", "Bitcoin"),
    ("/litecoin/", "wallet", "Litecoin"),
    ("/.litecoin/", "wallet", "Litecoin"),
    ("dogecoin/", "wallet", "Dogecoin"),
    ("electrum/wallets/", "wallet", "Electrum"),
    ("/exodus.wallet/", "wallet", "Exodus"),
    ("/atomic/", "wallet", "Atomic"),
    ("/guarda/", "wallet", "Guarda"),
    ("sparrow/wallets/", "wallet", "Sparrow"),
    ("walletwasabi/", "wallet", "Wasabi"),
    ("/coinomi/", "wallet", "Coinomi"),
    ("/monero/", "wallet", "Monero"),
    ("ethereum/", "wallet", "Ethereum"),
    ("/solana/", "wallet", "Solana"),
    // Where someone stays logged in.
    ("/discord", "session", "Discord"),
    ("/vesktop/", "session", "Discord"),
    ("/tdata/", "session", "Telegram"),
    ("/steam/local.vdf", "session", "Steam"),
    ("/signal/", "session", "Signal"),
    ("/slack/", "session", "Slack"),
];

/// Where Chrome keeps what its extensions write, each in a folder that has its number.
const EXTENSIONS: &str = "/local extension settings/";

/// What the file at `path` holds, if it is in `home`: only then is it the reader's.
pub(super) fn of(path: &str, home: &str) -> Option<Place> {
    let inside = inside(path, home)?.replace('\\', "/").to_lowercase();
    let name = inside.rsplit('/').next()?;
    let kind = match name {
        name if PASSWORDS.contains(&name) => Some("passwords"),
        name if COOKIES.contains(&name) => Some("cookies"),
        _ => None,
    };
    if let Some((_, extension)) = inside.split_once(EXTENSIONS) {
        let (number, _) = extension.split_once('/')?;
        let (kind, _, name) = secrets::EXTENSIONS
            .iter()
            .find(|(_, known, _)| *known == number)?;
        let kind = if *kind == secrets::WALLETS {
            "wallet"
        } else {
            "passwords"
        };
        return Some(Place { kind, name });
    }
    let browser = BROWSERS.iter().find(|(part, _)| inside.contains(part));
    // Slack has cookies too, and is no browser.
    if let Some((kind, (_, name))) = kind.zip(browser) {
        return Some(Place { kind, name });
    }
    let (_, kind, name) = OTHERS.iter().find(|(part, _, _)| inside.contains(part))?;
    Some(Place { kind, name })
}

/// What comes after `home` in `path`, with the `/` or `\` in front; `None` if it is not in it.
pub(super) fn inside<'a>(path: &'a str, home: &str) -> Option<&'a str> {
    if home.is_empty() {
        return None;
    }
    let (start, inside) = path.split_at_checked(home.len())?;
    // Windows makes no difference between `C:\Users` and `c:\users`.
    let same = if cfg!(windows) {
        start.eq_ignore_ascii_case(home)
    } else {
        start == home
    };
    (same && inside.starts_with(['/', '\\'])).then_some(inside)
}

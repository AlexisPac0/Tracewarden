//! Which files are secrets, on a machine made of a few of them.

use std::os::unix::fs::symlink;

use super::*;

struct Machine(tempfile::TempDir);

impl Machine {
    fn new() -> Self {
        let machine = Self(tempfile::tempdir().unwrap());
        machine.write("/etc/passwd");
        let passwd = "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n\
                      gone:x:1001:1001::/home/gone:/bin/sh\n";
        fs::write(machine.path("/etc/passwd"), passwd).unwrap();
        fs::create_dir_all(machine.path("/root")).unwrap();
        machine
    }

    fn path(&self, path: &str) -> std::path::PathBuf {
        self.0.path().join(path.trim_start_matches('/'))
    }

    fn write(&self, path: &str) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "x").unwrap();
    }

    /// What is found, how many marks were asked for, and what is hidden.
    fn look(&self, before: &Watched) -> (Watched, usize, Vec<String>) {
        let (mut marks, mut hidden) = (0, Vec::new());
        let watched = look(
            self.0.path(),
            before,
            &mut |_, _| {
                marks += 1;
                Ok(())
            },
            &mut |path, _| hidden.push(path.to_owned()),
        );
        (watched, marks, hidden)
    }
}

fn paths(watched: &Watched) -> Vec<(&str, &str)> {
    let mut all: Vec<(&str, &str)> = watched
        .files
        .values()
        .map(|(secret, path)| (secret.as_str(), path.as_str()))
        .collect();
    all.sort_unstable();
    all
}

#[test]
fn each_browser_is_found_wherever_it_comes_from() {
    let machine = Machine::new();
    let found = [
        "/home/alice/.mozilla/firefox/ab12.default-release/logins.json",
        "/home/alice/.mozilla/firefox/ab12.default-release/key4.db",
        "/home/alice/.mozilla/firefox/ab12.default-release/cookies.sqlite",
        "/home/alice/.config/mozilla/firefox/cd34.default/cookies.sqlite-wal",
        "/home/alice/.var/app/org.mozilla.firefox/.mozilla/firefox/x.y/key4.db",
        "/home/alice/.var/app/org.mozilla.firefox/config/mozilla/firefox/x.y/key4.db",
        "/home/alice/snap/firefox/common/.mozilla/firefox/x.y/logins.json",
        "/home/alice/.thunderbird/z.default/logins.json",
        "/home/alice/.config/google-chrome/Default/Login Data",
        "/home/alice/.config/google-chrome/Profile 1/Cookies",
        "/home/alice/.config/google-chrome/Default/Network/Cookies",
        "/home/alice/.config/BraveSoftware/Brave-Browser/Default/Web Data",
        "/home/alice/.config/opera/Login Data",
        "/home/alice/.var/app/com.google.Chrome/config/google-chrome/Default/Cookies",
        "/home/alice/snap/chromium/common/chromium/Default/Cookies",
        "/home/alice/snap/brave/412/.config/BraveSoftware/Brave-Browser/Default/Cookies",
    ];
    let left_out = [
        "/home/alice/.mozilla/firefox/profiles.ini",
        "/home/alice/.mozilla/firefox/ab12.default-release/places.sqlite",
        "/home/alice/.config/google-chrome/Default/History",
        "/home/alice/.config/other/Default/Cookies",
        "/home/alice/logins.json",
    ];
    for path in found.iter().chain(&left_out) {
        machine.write(path);
    }
    let (watched, marks, hidden) = machine.look(&Watched::default());
    let mut expected: Vec<(&str, &str)> = found.iter().map(|path| ("browser", *path)).collect();
    expected.sort_unstable();
    assert_eq!(paths(&watched), expected);
    assert_eq!(
        hidden,
        [] as [&str; 0],
        "no error for homes that are not there"
    );
    assert_eq!(watched.folders.len(), 14);
    assert_eq!(marks, found.len() + 14);
    // The second time, nothing is new.
    let (again, marks, _) = machine.look(&watched);
    assert_eq!((again, marks), (watched, 0));
}

#[test]
fn keys_and_keyrings_are_found_and_their_public_halves_left_out() {
    let machine = Machine::new();
    for path in [
        "/root/.ssh/id_rsa",
        "/home/alice/.ssh/id_ed25519",
        "/home/alice/.ssh/id_ed25519.pub",
        "/home/alice/.ssh/id_work",
        "/home/alice/.ssh/known_hosts",
        "/home/alice/.ssh/config",
        "/home/alice/.local/share/keyrings/login.keyring",
        "/home/alice/.local/share/keyrings/user.keystore",
        "/home/alice/.local/share/keyrings/v1/login.keyring",
        "/home/alice/.local/share/keyrings/default",
        "/home/alice/.local/share/kwalletd/kdewallet.kwl",
        "/home/alice/.gnupg/private-keys-v1.d/0A.key",
        "/home/alice/.gnupg/pubring.kbx",
    ] {
        machine.write(path);
    }
    let (watched, ..) = machine.look(&Watched::default());
    assert_eq!(
        paths(&watched),
        [
            ("gpg_key", "/home/alice/.gnupg/private-keys-v1.d/0A.key"),
            ("keyring", "/home/alice/.local/share/keyrings/login.keyring"),
            ("keyring", "/home/alice/.local/share/keyrings/user.keystore"),
            (
                "keyring",
                "/home/alice/.local/share/keyrings/v1/login.keyring"
            ),
            ("keyring", "/home/alice/.local/share/kwalletd/kdewallet.kwl"),
            ("ssh_key", "/home/alice/.ssh/id_ed25519"),
            ("ssh_key", "/home/alice/.ssh/id_work"),
            ("ssh_key", "/root/.ssh/id_rsa"),
        ]
    );
}

#[test]
fn a_link_leads_nowhere_and_is_told() {
    let machine = Machine::new();
    machine.write("/etc/ssh/id_host");
    machine.write("/home/alice/.ssh/id_real");
    symlink(
        machine.path("/etc/ssh/id_host"),
        machine.path("/home/alice/.ssh/id_link"),
    )
    .unwrap();
    symlink(machine.path("/etc/ssh"), machine.path("/home/alice/.gnupg")).unwrap();
    // A pipe or a folder with the right name is no secret either.
    fs::create_dir(machine.path("/home/alice/.ssh/id_folder")).unwrap();
    let pipe = machine.path("/home/alice/.ssh/id_pipe");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let (watched, _, hidden) = machine.look(&Watched::default());
    assert_eq!(paths(&watched), [("ssh_key", "/home/alice/.ssh/id_real")]);
    assert_eq!(
        hidden,
        [
            "/home/alice/.ssh/id_link",
            "/home/alice/.gnupg/private-keys-v1.d"
        ]
    );
}

#[test]
fn what_cannot_be_marked_is_not_taken_for_watched() {
    let machine = Machine::new();
    machine.write("/home/alice/.ssh/id_a");
    machine.write("/home/alice/.ssh/id_b");
    let mut hidden = Vec::new();
    let mut first = true;
    let watched = look(
        machine.0.path(),
        &Watched::default(),
        &mut |_, _| match std::mem::take(&mut first) {
            true => Err(io::Error::other("no room")),
            false => Ok(()),
        },
        &mut |path, error| hidden.push(format!("{path}: {error}")),
    );
    assert_eq!(paths(&watched), [("ssh_key", "/home/alice/.ssh/id_b")]);
    assert_eq!(hidden, ["/home/alice/.ssh/id_a: no room"]);
    // It is tried again.
    let (all, marks, _) = machine.look(&watched);
    assert_eq!((all.files.len(), marks), (2, 1));
}

#[test]
fn without_the_list_of_accounts_what_was_watched_still_is() {
    let machine = Machine::new();
    machine.write("/home/alice/.ssh/id_a");
    let (watched, ..) = machine.look(&Watched::default());
    fs::remove_file(machine.path("/etc/passwd")).unwrap();
    let (again, _, hidden) = machine.look(&watched);
    assert_eq!((again, hidden), (watched, vec!["/etc/passwd".to_owned()]));
}

#[test]
fn the_tokens_of_a_developer_are_found_and_the_settings_beside_them_left_out() {
    let machine = Machine::new();
    let found = [
        ("git_token", "/home/alice/.config/gh/hosts.yml"),
        ("git_token", "/home/alice/.config/git/credentials"),
        ("git_token", "/home/alice/.config/glab-cli/config.yml"),
        ("git_token", "/home/alice/.git-credentials"),
        ("package_token", "/home/alice/.cargo/credentials.toml"),
        ("package_token", "/home/alice/.config/pnpm/auth.ini"),
        ("package_token", "/home/alice/.npmrc"),
        ("package_token", "/home/alice/.pypirc"),
        ("package_token", "/root/.npmrc"),
        ("server_key", "/home/alice/.aws/credentials"),
        ("server_key", "/home/alice/.aws/sso/cache/0a1b.json"),
        ("server_key", "/home/alice/.azure/msal_token_cache.json"),
        ("server_key", "/home/alice/.config/containers/auth.json"),
        (
            "server_key",
            "/home/alice/.config/gcloud/application_default_credentials.json",
        ),
        ("server_key", "/home/alice/.docker/config.json"),
        ("server_key", "/home/alice/.kube/config"),
        (
            "server_key",
            "/home/alice/.terraform.d/credentials.tfrc.json",
        ),
    ];
    let left_out = [
        "/home/alice/.bashrc",
        "/home/alice/.gitconfig",
        "/home/alice/.aws/config",
        "/home/alice/.cargo/config.toml",
        "/home/alice/.config/gh/config.yml",
        "/home/alice/.config/git/config",
        "/home/alice/.docker/daemon.json",
        "/home/alice/.kube/cache/discovery.json",
        "/home/alice/project/.npmrc",
    ];
    for path in found.iter().map(|(_, path)| path).chain(&left_out) {
        machine.write(path);
    }
    let (watched, _, hidden) = machine.look(&Watched::default());
    assert_eq!(paths(&watched), found);
    assert_eq!(hidden, [] as [&str; 0]);
    // The home is not: each shell would wait when it reads its settings.
    for home in ["/home/alice", "/home/alice/.", "/root", "/root/."] {
        assert!(!watched.folders.contains_key(home), "{home}");
    }
    assert!(watched.folders.contains_key("/home/alice/.aws"));
}

#[test]
fn a_name_is_whole_unless_a_star_says_otherwise() {
    let has = |names, name| {
        let secret = Secret::SshKey;
        Kind { secret, names }.has(name)
    };
    assert!(has(&["config"], "config") && !has(&["config"], "config.d"));
    assert!(has(&["*.json"], "a.json") && !has(&["*.json"], "a.json.bak"));
    assert!(has(SSH, "id_work") && !has(SSH, "my_id_work") && !has(SSH, "id_work.pub"));
    let may_be = |path: &str| may_be(Path::new(path));
    assert!(may_be("/home/a/.npmrc") && may_be("/home/a/.ssh/id_x") && !may_be("/home/a/.bashrc"));
    // Electrum names its wallets as their owner wants.
    assert!(
        may_be("/home/a/.electrum/wallets/savings") && !may_be("/home/a/.electrum/recent_servers")
    );
}

#[test]
fn what_thieves_take_today_is_found() {
    let machine = Machine::new();
    let found = [
        ("ai_token", "/home/alice/.claude/.credentials.json"),
        ("ai_token", "/home/alice/.codex/auth.json"),
        (
            "ai_token",
            "/home/alice/.config/Cursor/User/globalStorage/state.vscdb",
        ),
        ("ai_token", "/home/alice/.config/github-copilot/apps.json"),
        ("ai_token", "/home/alice/.gemini/oauth_creds.json"),
        ("ai_token", "/home/alice/.local/share/opencode/auth.json"),
        (
            "session",
            "/home/alice/.config/discord/Local Storage/leveldb/000005.ldb",
        ),
        ("session", "/home/alice/.local/share/Steam/local.vdf"),
        (
            "session",
            "/home/alice/.var/app/org.telegram.desktop/data/TelegramDesktop/tdata/key_datas",
        ),
        (
            "session",
            "/home/alice/snap/signal-desktop/712/.config/Signal/config.json",
        ),
        ("wallet", "/home/alice/.bitcoin/wallet.dat"),
        ("wallet", "/home/alice/.bitcoin/wallets/savings/wallet.dat"),
        (
            "wallet",
            "/home/alice/.config/Exodus/exodus.wallet/seed.seco",
        ),
        ("wallet", "/home/alice/.electrum/wallets/default_wallet"),
        (
            "wallet",
            "/home/alice/.ethereum/keystore/UTC--2026-12-01T08-00-00.0Z--ab",
        ),
        ("wallet", "/home/alice/Monero/wallets/main/main.keys"),
    ];
    let left_out = [
        "/home/alice/.claude/settings.json",
        "/home/alice/.codex/config.toml",
        "/home/alice/.bitcoin/debug.log",
        "/home/alice/.electrum/config",
        "/home/alice/.config/discord/Local Storage/leveldb/CURRENT",
        "/home/alice/.config/Signal/ephemeral.json",
        "/home/alice/.local/share/Steam/config/loginusers.vdf",
        "/home/alice/Monero/wallets/main/main.address.txt",
        "/home/alice/project/auth.json",
    ];
    for path in found.iter().map(|(_, path)| path).chain(&left_out) {
        machine.write(path);
    }
    let (watched, _, hidden) = machine.look(&Watched::default());
    assert_eq!(paths(&watched), found);
    assert_eq!(hidden, [] as [&str; 0]);
}

#[test]
fn the_extensions_that_keep_a_wallet_or_passwords_are_found_among_the_others() {
    let machine = Machine::new();
    let profile = "/home/alice/.config/google-chrome/Profile 1/Local Extension Settings";
    let (metamask, bitwarden) = (
        "nkbihfbeogaeaoehlefnkodbefgpgknn",
        "nngceckbapebfimnlniiiahkandclblb",
    );
    for file in [
        format!("{metamask}/000003.log"),
        format!("{metamask}/000005.ldb"),
        format!("{metamask}/MANIFEST-000001"),
        format!("{bitwarden}/000003.log"),
        "cjpalhdlnbpafiamejdnhcphjbkeiagm/000003.log".to_owned(),
    ] {
        machine.write(&format!("{profile}/{file}"));
    }
    let brave = ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Default";
    let brave = format!("/home/alice/{brave}/Local Extension Settings/{metamask}/000003.log");
    machine.write(&brave);
    let (watched, ..) = machine.look(&Watched::default());
    let (of_bitwarden, log, table) = (
        format!("{profile}/{bitwarden}/000003.log"),
        format!("{profile}/{metamask}/000003.log"),
        format!("{profile}/{metamask}/000005.ldb"),
    );
    assert_eq!(
        paths(&watched),
        [
            ("browser", of_bitwarden.as_str()),
            ("wallet", log.as_str()),
            ("wallet", table.as_str()),
            ("wallet", brave.as_str()),
        ]
    );
}

#[test]
fn a_decoy_is_known_by_its_mark_and_a_file_of_the_owner_is_not_watched() {
    let machine = Machine::new();
    // A file of theirs with the name of a decoy, and others of all sorts.
    machine.write("/home/alice/passwords.txt");
    machine.write("/home/alice/Documents/notes.txt");
    machine.write("/home/alice/.hidden/passwords.txt");
    fs::create_dir(machine.path("/home/alice/Music")).unwrap();
    fs::create_dir(machine.path("/home/alice/Music/passwords.txt")).unwrap();
    symlink("/", machine.path("/home/alice/Disk")).unwrap();
    let none = Watched::default();
    let (before, marks, hidden) = machine.look(&none);
    assert_eq!((paths(&before).len(), marks), (0, 0));
    assert!(hidden.is_empty(), "{hidden:?}");

    let home = machine.path("/home/alice");
    let _ = tw_deception::put(&home, tw_deception::Wording::French);
    let (watched, marks, _) = machine.look(&before);
    let found = [
        ("decoy", "/home/alice/Documents/mots de passe.txt"),
        ("decoy", "/home/alice/Documents/rootkey.csv"),
        ("decoy", "/home/alice/Documents/wallet cle privee.txt"),
    ];
    // The files alone: whoever works in their documents waits for nobody.
    assert_eq!((paths(&watched), marks), (found.to_vec(), 3));
    assert!(watched.folders.is_empty());
    // A second look asks for nothing more.
    let (again, marks, _) = machine.look(&watched);
    assert_eq!((&again, marks), (&watched, 0));

    // One that its owner writes in is theirs, even if it keeps its size.
    let path = machine.path("/home/alice/Documents/mots de passe.txt");
    let mine = fs::read_to_string(&path).unwrap().replace("gmail", "gmeil");
    fs::write(&path, mine.trim_end().to_owned() + "x").unwrap();
    assert_eq!(paths(&machine.look(&again).0), found[1..]);
    // Too large to be one.
    fs::write(&path, " ".repeat(5000)).unwrap();
    assert_eq!(paths(&machine.look(&again).0), found[1..]);
}

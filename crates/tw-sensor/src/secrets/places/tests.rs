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

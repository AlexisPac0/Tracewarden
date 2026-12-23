//! A machine made of a few files, with the database of packages that describes them.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};

use md5::{Digest as _, Md5};

use super::*;

struct Fake(tempfile::TempDir);

impl Fake {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn path(&self, path: &str) -> std::path::PathBuf {
        self.0.path().join(path.trim_start_matches('/'))
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn remove(&self, path: &str) {
        fs::remove_file(self.path(path)).unwrap();
    }

    /// Installs a package of Debian with these files, each holding its own path.
    fn dpkg(&self, name: &str, files: &[&str]) {
        let mut sums = String::new();
        for path in files {
            self.write(path, path);
            let sum = Md5::digest(path.as_bytes());
            let sum: String = sum.iter().map(|byte| format!("{byte:02x}")).collect();
            sums += &format!("{sum}  {}\n", path.trim_start_matches('/'));
        }
        let info = |kind: &str| format!("/var/lib/dpkg/info/{name}.{kind}");
        self.write(&info("md5sums"), &sums);
        self.write(&info("list"), &format!("/.\n/usr\n{}\n", files.join("\n")));
    }

    fn compare(&self) -> Comparison {
        compare_packages(&Machine::at(self.0.path()), &AtomicU64::new(0)).unwrap()
    }
}

fn paths(list: &[Difference]) -> Vec<&str> {
    list.iter().map(|d| d.path.as_str().unwrap()).collect()
}

#[test]
fn a_changed_program_is_found_and_the_rest_is_silent() {
    let fake = Fake::new();
    fake.dpkg("openssh-client", &["/usr/bin/ssh", "/usr/bin/scp"]);
    fake.dpkg("bash", &["/usr/bin/bash", "/usr/share/doc/bash/README"]);
    // Debian does not say who owned a file: nobody can tell that it changed.
    let machine = Machine::at(fake.0.path()).with_another_root();
    let clean = compare_packages(&machine, &AtomicU64::new(0)).unwrap();
    assert_eq!((clean.packages, clean.files), (2, 4));
    assert_eq!(
        clean,
        Comparison {
            packages: 2,
            files: 4,
            ..Comparison::default()
        }
    );
    // One byte more, and one other byte.
    fake.write("/usr/bin/ssh", "/usr/bin/ssh!");
    fake.write("/usr/bin/bash", "/usr/bin/bush");
    fake.remove("/usr/bin/scp");
    fake.remove("/usr/share/doc/bash/README");
    let found = fake.compare();
    assert_eq!(paths(&found.changed), ["/usr/bin/bash", "/usr/bin/ssh"]);
    assert_eq!(found.changed[0].package, "bash");
    assert_eq!(found.changed[0].changes, [Change::Content]);
    assert_eq!(paths(&found.missing), ["/usr/bin/scp"]);
    assert_eq!((found.missing_documentation, found.unreadable), (1, 0));
}

#[test]
fn a_link_or_a_pipe_in_place_of_a_file_is_not_followed_nor_opened() {
    let fake = Fake::new();
    fake.dpkg("coreutils", &["/usr/bin/ls", "/usr/bin/cat", "/usr/bin/id"]);
    // A copy of the right content elsewhere: the file is a link all the same.
    fake.write("/tmp/ls", "/usr/bin/ls");
    fake.remove("/usr/bin/ls");
    symlink("/tmp/ls", fake.path("/usr/bin/ls")).unwrap();
    fake.remove("/usr/bin/cat");
    nix::unistd::mkfifo(&fake.path("/usr/bin/cat"), nix::sys::stat::Mode::S_IRWXU).unwrap();
    let found = fake.compare();
    assert_eq!(paths(&found.changed), ["/usr/bin/cat", "/usr/bin/ls"]);
    assert!(found.changed.iter().all(|d| d.changes == [Change::Kind]));
}

#[test]
fn links_to_folders_mean_those_of_the_machine_not_ours() {
    let fake = Fake::new();
    fake.dpkg("bash", &["/usr/bin/bash"]);
    // As since the folders of `/` moved into `/usr`: the package may still say `/bin`.
    fake.dpkg("old", &["/usr/bin/old"]);
    for kind in ["md5sums", "list"] {
        let file = format!("/var/lib/dpkg/info/old.{kind}");
        let text = fs::read_to_string(fake.path(&file)).unwrap();
        fake.write(&file, &text.replace("usr/bin/old", "bin/old"));
    }
    symlink("/usr/bin", fake.path("/bin")).unwrap();
    let found = fake.compare();
    assert_eq!((found.files, found.missing.len()), (2, 0));
    assert_eq!(paths(&found.changed), [] as [&str; 0]);
}

#[test]
fn a_file_given_to_another_package_is_not_looked_at_twice() {
    let fake = Fake::new();
    // `new` replaced a file of `old`, which is then in its list no more.
    fake.dpkg("old", &["/usr/bin/tool", "/usr/bin/other"]);
    fake.write("/var/lib/dpkg/info/old.list", "/.\n/usr/bin/other\n");
    fake.dpkg("new:amd64", &["/usr/bin/tool"]);
    fake.write("/usr/bin/tool", "changed");
    let found = fake.compare();
    assert_eq!(found.files, 2);
    assert_eq!(found.changed.len(), 1);
    assert_eq!(found.changed[0].package, "new:amd64");
}

#[test]
fn a_diverted_file_is_looked_for_where_it_went() {
    let fake = Fake::new();
    fake.dpkg("words", &["/usr/share/dict/words"]);
    fake.dpkg("vim:amd64", &["/usr/bin/vim"]);
    fake.write("/usr/share/dict/words.real", "/usr/share/dict/words");
    fake.write("/usr/share/dict/words", "of the owner");
    // The second is by the package itself, which keeps the path.
    fake.write(
        "/var/lib/dpkg/diversions",
        "/usr/share/dict/words\n/usr/share/dict/words.real\n:\n\
         /usr/bin/vim\n/usr/bin/vim.other\nvim\n",
    );
    let found = fake.compare();
    assert_eq!((found.changed.len(), found.missing.len()), (0, 0));
    fake.write("/usr/share/dict/words.real", "changed");
    assert_eq!(
        paths(&fake.compare().changed),
        ["/usr/share/dict/words.real"]
    );
}

#[test]
fn a_setting_changed_is_not_an_alarm() {
    let fake = Fake::new();
    fake.dpkg("cron", &["/etc/cron.allow", "/etc/cron.deny"]);
    fake.write("/var/lib/dpkg/info/cron.conffiles", "/etc/cron.allow\n");
    fake.write("/etc/cron.allow", "mine");
    fake.write("/etc/cron.deny", "mine");
    let found = fake.compare();
    assert_eq!(paths(&found.settings), ["/etc/cron.allow"]);
    assert_eq!(paths(&found.changed), ["/etc/cron.deny"]);
    // A link in its place is another matter: it can lead anywhere.
    fake.remove("/etc/cron.allow");
    symlink("/tmp/x", fake.path("/etc/cron.allow")).unwrap();
    let found = fake.compare();
    assert_eq!(found.settings, []);
    assert_eq!(found.changed[0].changes, [Change::Kind]);
}

#[test]
fn a_hash_is_read_whole_or_not_at_all() {
    assert_eq!(hexadecimal::<2>(b"0aFf"), Some([0x0a, 0xff]));
    for bad in ["0aff0", "0aff00", "0a", "0afg", "", "+a+f"] {
        assert_eq!(hexadecimal::<2>(bad.as_bytes()), None, "{bad}");
    }
}

#[test]
fn what_cannot_be_compared_is_counted_and_what_is_damaged_left_out() {
    let fake = Fake::new();
    fake.dpkg("good", &["/usr/bin/good"]);
    fake.write("/var/lib/dpkg/info/silent.list", "/usr/bin/x\n");
    fake.write("/var/lib/dpkg/info/odd.list", "/a\n/b\n/c\n");
    let short = "0123456789abcdef";
    let not_hex = "z".repeat(32);
    fake.write(
        "/var/lib/dpkg/info/odd.md5sums",
        &format!("{short}  a\n{not_hex}  b\n\u{e9}\n+{}  c\n", "1".repeat(31)),
    );
    let found = fake.compare();
    assert_eq!((found.packages, found.silent_packages), (2, 1));
    assert_eq!((found.files, found.changed.len()), (1, 0));
}

#[test]
fn permissions_and_owner_are_compared_when_they_are_known() {
    let fake = Fake::new();
    fake.write("/usr/bin/tool", "tool");
    let tree = Tree::open(fake.0.path()).unwrap();
    let set = |mode: u32| {
        let path = fake.path("/usr/bin/tool");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let uid = nix::unistd::getuid().as_raw();
    let changes = |mode: u32, root: u32| {
        let expected = Expected {
            path: b"/usr/bin/tool".to_vec(),
            content: Content::Md5(Md5::digest("tool").into()),
            mode: Some(0o100_000 | mode),
            of_root: true,
            role: Role::Other,
        };
        match compare::look(&tree, &expected, root) {
            Seen::Same => Vec::new(),
            Seen::Changed(changes) => changes,
            Seen::Missing | Seen::Unreadable => panic!("it is there"),
        }
    };
    set(0o755);
    assert_eq!(changes(0o755, uid), []);
    assert_eq!(changes(0o755, uid + 1), [Change::Owner]);
    for mode in [0o4755, 0o2755, 0o6755] {
        set(mode);
        assert_eq!(changes(0o755, uid), [Change::Setuid]);
        assert_eq!(changes(mode, uid), []);
    }
    set(0o757);
    assert_eq!(changes(0o755, uid), [Change::WritableByAll]);
    // Tighter than the package made it: somebody was careful.
    set(0o700);
    assert_eq!(changes(0o4755, uid), []);
}

#[test]
fn a_machine_without_packages_says_so() {
    let fake = Fake::new();
    let error = compare_packages(&Machine::at(fake.0.path()), &AtomicU64::new(0)).unwrap_err();
    assert!(matches!(error, PackagesError::NoDatabase));
    let nowhere = Machine::at(&fake.path("/nowhere"));
    let error = compare_packages(&nowhere, &AtomicU64::new(0)).unwrap_err();
    assert!(matches!(error, PackagesError::Read { .. }));
}

#[test]
fn many_packages_are_all_compared_and_counted() {
    let fake = Fake::new();
    for n in 0..200 {
        fake.dpkg(&format!("p{n}"), &[&format!("/usr/lib/{n}")]);
        fake.write(&format!("/usr/lib/{n}"), "changed");
    }
    let done = AtomicU64::new(0);
    let found = compare_packages(&Machine::at(fake.0.path()), &done).unwrap();
    assert_eq!(done.load(Ordering::Relaxed), 200);
    assert_eq!((found.packages, found.changed.len()), (200, 200));
    assert!(found.changed.is_sorted_by_key(|d| d.path.clone()));
}

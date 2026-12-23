//! The true path of a program, against what it says.

use std::os::unix::fs::{PermissionsExt as _, symlink};

use super::*;

struct Machine(tempfile::TempDir);

impl Machine {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn write(&self, path: &str) -> File {
        let path = self.0.path().join(path.trim_start_matches('/'));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "x").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        File::open(path).unwrap()
    }

    fn path(&self, programs: &mut Programs, says: &str, program: File) -> String {
        let running = Running {
            pid: 42,
            says: PathBuf::from(says),
            program,
            parent: 1,
            user: 1000,
        };
        programs.path(&running, self.0.path(), &["/home/alice".to_owned()])
    }
}

fn we_are_root() -> bool {
    nix::unistd::geteuid().is_root()
}

#[test]
fn a_program_of_this_machine_is_found_from_its_root() {
    let ours = Running::of(std::process::id()).unwrap();
    let path = Programs::default().path(&ours, machine(), &[]);
    assert_eq!(path, std::env::current_exe().unwrap().to_str().unwrap());
    assert!(machine().join("etc/passwd").exists());
}

#[test]
fn a_program_is_at_its_path_only_if_it_is_the_same_file() {
    let machine = Machine::new();
    let mut programs = Programs::default();
    let firefox = machine.write("/usr/lib64/firefox/firefox");
    let python = machine.write("/usr/bin/python3");
    let says = "/usr/lib64/firefox/firefox";
    assert_eq!(machine.path(&mut programs, says, firefox), says);
    // In a world of its own, it was put at the path of the other.
    assert_eq!(
        machine.path(&mut programs, says, python),
        "/proc/42/root/usr/lib64/firefox/firefox"
    );
    // In a container, there may be nothing here at that path.
    let other = machine.write("/elsewhere/ssh");
    assert_eq!(
        machine.path(&mut programs, "/opt/ssh", other),
        "/proc/42/root/opt/ssh"
    );
    // Run from memory.
    let memory = machine.write("/x");
    fs::remove_file(machine.0.path().join("x")).unwrap();
    let is_ours = we_are_root();
    let path = machine.path(&mut programs, "/memfd:x (deleted)", memory);
    assert_eq!(path == "/proc/42/root/memfd:x (deleted)", !is_ours);
}

#[test]
fn a_program_replaced_by_an_update_keeps_its_path_if_it_is_of_root() {
    let machine = Machine::new();
    let mut programs = Programs::default();
    let old = machine.write("/usr/bin/firefox");
    fs::remove_file(machine.0.path().join("usr/bin/firefox")).unwrap();
    machine.write("/usr/bin/firefox");
    let path = machine.path(&mut programs, "/usr/bin/firefox (deleted)", old);
    if we_are_root() {
        assert_eq!(path, "/usr/bin/firefox");
        // One that others could have written could be anything.
        let odd = machine.write("/usr/bin/odd");
        odd.set_permissions(fs::Permissions::from_mode(0o777))
            .unwrap();
        fs::remove_file(machine.0.path().join("usr/bin/odd")).unwrap();
        assert_eq!(
            machine.path(&mut programs, "/usr/bin/firefox (deleted)", odd),
            "/proc/42/root/usr/bin/firefox (deleted)"
        );
    } else {
        assert_eq!(path, "/proc/42/root/usr/bin/firefox (deleted)");
    }
    // The end of the name is only believed of a file that has no name any more. This one may also get the inode of
    // a program that is gone, and is not taken for it.
    let named = machine.write("/usr/bin/x (deleted)");
    assert_eq!(
        machine.path(&mut programs, "/usr/bin/x (deleted)", named),
        "/usr/bin/x (deleted)"
    );
}

#[test]
fn a_flatpak_is_found_on_the_machine() {
    let machine = Machine::new();
    let mut programs = Programs::default();
    let version = "x86_64/stable/0a1b";
    let system =
        format!("/var/lib/flatpak/app/org.mozilla.firefox/{version}/files/lib/firefox/firefox");
    let home = format!("/home/alice/.local/share/flatpak/app/org.x.Browser/{version}/files/bin/x");
    machine.write("/var/lib/flatpak/app/org.other/x86_64/stable/9/files/lib/firefox/firefox");
    let firefox = machine.write(&system);
    let browser = machine.write(&home);
    let apps = machine
        .0
        .path()
        .join("var/lib/flatpak/app/org.mozilla.firefox");
    symlink("x86_64/stable", apps.join("current")).unwrap();
    let held = firefox.try_clone().unwrap();
    assert_eq!(
        machine.path(&mut programs, "/app/lib/firefox/firefox", firefox),
        system
    );
    assert_eq!(machine.path(&mut programs, "/app/bin/x", browser), home);
    // An update moves it away while it runs.
    let removed = machine.0.path().join("var/lib/flatpak/removed");
    fs::rename(apps, &removed).unwrap();
    let path = machine.path(&mut programs, "/app/lib/firefox/firefox", held);
    let expected = match we_are_root() {
        true => system.as_str(),
        false => "/proc/42/root/app/lib/firefox/firefox",
    };
    assert_eq!(path, expected);
    let nowhere = machine.write("/tmp/firefox");
    assert_eq!(
        machine.path(&mut programs, "/app/lib/firefox/firefox", nowhere),
        "/proc/42/root/app/lib/firefox/firefox"
    );
}

#[test]
fn the_parent_and_the_user_are_read_past_the_name() {
    let status = "Name:\tUid:\\n0\nUmask:\t0022\nState:\tR (running)\nTgid:\t7\nPid:\t7\nPPid:\t3\n\
                  Uid:\t1000\t0\t0\t0\nGid:\t5\t5\t5\t5\n";
    assert_eq!(parent_and_user(status).unwrap(), (3, 1000));
    for bad in ["", "PPid:\t1\n", "PPid:\tx\nUid:\t1\n", "Uid:\t0\n"] {
        assert!(parent_and_user(bad).is_err(), "{bad:?}");
    }
    let ours = fs::read_to_string("/proc/self/status").unwrap();
    let parent = std::os::unix::process::parent_id();
    let user = nix::unistd::getuid().as_raw();
    assert_eq!(parent_and_user(&ours).unwrap(), (parent, user));
}

#[test]
fn only_people_and_root_have_a_home_to_watch() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
                  alice:x:1000:1000:A,B:/home/alice/:/bin/bash\n\
                  toor:x:0:0::/root:/bin/sh\n\
                  nobody:x:65534:65534::/nonexistent:/bin/false\n\
                  none:x:1001:1001:::/bin/sh\n\
                  slash:x:1002:1002::/:/bin/sh\n\
                  odd:x:1003\n\nword\n";
    assert_eq!(Vec::from_iter(homes(passwd)), ["/home/alice", "/root"]);
}

#[test]
fn two_names_never_read_the_same() {
    let read = |bytes: &[u8]| readable(OsStr::from_bytes(bytes));
    // As systemd writes them: left alone.
    assert_eq!(
        read(br"dev-disk-by\x2duuid.swap"),
        r"dev-disk-by\x2duuid.swap"
    );
    assert_eq!(read(b"a\xffb"), r"a\xffb");
    assert_eq!(read(b"a\\xff\xff"), r"a\\xff\xff");
    assert_ne!(read(b"\xff"), read(b"\xfe"));
}

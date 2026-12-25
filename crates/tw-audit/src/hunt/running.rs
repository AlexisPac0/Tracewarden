//! What runs now: processes that pass for others, that have no file any more, or that someone elsewhere types in.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read as _;

use tw_program::sockets;
use tw_schema::alert::Severity;

use super::shell::shortened;
use super::{Kind, Notes, Place};

const FROM_MEMORY: Kind = Kind {
    feature: "TW-EXE-011",
    check: "from_memory",
    title: "A program runs from memory, without a file",
    severity: Severity::High,
    why: "There is nothing to find on the disk: this is the reason to do it",
    honest: "a container that is starting",
    next: "before you end it, keep a copy: `sudo cp /proc/PID/exe ~/kept`. Then `sudo kill PID`",
};

const REMOVED: Kind = Kind {
    feature: "TW-EXE-006",
    check: "file_removed",
    title: "A program runs from a temporary folder, and its file was removed",
    severity: Severity::High,
    why: "It starts, then removes itself, so that nobody finds it",
    honest: "an installer that is still at work",
    next: "before you end it, keep a copy: `sudo cp /proc/PID/exe ~/kept`. Then `sudo kill PID`",
};

const TEMPORARY: Kind = Kind {
    feature: "TW-EXE-005",
    check: "runs_from_temporary",
    title: "A program runs from a temporary folder",
    severity: Severity::Medium,
    why: "Anyone can write there, so this is where things are dropped",
    honest: "an installer, or a project that you are building",
    next: "`ps -fp PID` says what started it, and when",
};

const PASSES_FOR_THE_KERNEL: Kind = Kind {
    feature: "TW-EXE-007",
    check: "passes_for_the_kernel",
    title: "A program passes for a part of the kernel",
    severity: Severity::High,
    why: "`[kworker/0:1]` is in every list of processes, and nobody looks at it. The real ones have no file: this one has",
    honest: "nearly never",
    next: "keep a copy, `sudo cp /proc/PID/exe ~/kept`, then find what starts it: the signs above, or `sudo systemctl status PID`",
};

const PASSES_FOR_ANOTHER: Kind = Kind {
    feature: "TW-EXE-007",
    check: "passes_for_another",
    title: "A program passes for one of the system",
    severity: Severity::High,
    why: "Its first argument, which lists of processes show, is the path of a program that it is not. BPFDoor does it",
    honest: "a few tools that start another in their place",
    next: "keep a copy, `sudo cp /proc/PID/exe ~/kept`, then find what starts it: `sudo systemctl status PID`",
};

const SHELL_FROM_AFAR: Kind = Kind {
    feature: "TW-EXE-004",
    check: "shell_from_afar",
    title: "A shell takes its orders from the network",
    severity: Severity::Critical,
    why: "Someone types in it from another machine, now",
    honest: "nearly never: SSH does not work this way",
    next: "unplug the network. Then change your passwords from another device, and see `tracewarden learn already-inside`",
};

const LISTENS_TO_ALL: Kind = Kind {
    feature: "TW-NET-023",
    check: "listens_to_all",
    title: "A program reads everything that comes from the network",
    severity: Severity::High,
    why: "Backdoors such as BPFDoor wait this way: no port is open, and a packet of a certain form wakes them up",
    honest: "a tool to look at the network, installed by hand",
    next: "keep a copy, `sudo cp /proc/PID/exe ~/kept`, then find what starts it: `sudo systemctl status PID`",
};

const LOADED: Kind = Kind {
    feature: "TW-EXE-008",
    check: "preload_of_a_process",
    title: "A library was put into a program of the system that runs",
    severity: Severity::High,
    why: "It sees all that this program does, passwords included",
    honest: "a tool for memory or for debugging, that you installed by hand",
    next: "find what starts it: `sudo systemctl status PID`",
};

const MINES: Kind = Kind {
    feature: "TW-EXE-013",
    check: "miner",
    title: "A program that runs mines cryptocurrency",
    severity: Severity::High,
    why: "Someone earns money with your electricity. They got in somewhere, and could do worse",
    honest: "if you mine yourself",
    next: "find what starts it before you end it, or it comes back: the signs above, or `sudo systemctl status PID`",
};

/// How the names of the threads of the kernel begin.
const OF_THE_KERNEL: &[&str] = &[
    "kworker",
    "kswapd",
    "ksoftirqd",
    "kthreadd",
    "migration/",
    "rcu_",
    "khugepaged",
    "kauditd",
    "kdevtmpfs",
    "jbd2",
    "kblockd",
    "kcompactd",
    "kintegrityd",
    "scsi_eh",
    "irq/",
    "khungtaskd",
    "kthrotld",
    "watchdogd",
];

const SHELLS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "busybox",
];

const FOLDERS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];

/// Most bytes read of the arguments of a process, or of its variables.
const MAX_BYTES: u64 = 128 * 1024;

/// A process, as the kernel shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Process {
    pid: u32,
    user: u32,
    /// The name it has, which it can change.
    name: String,
    /// The path of its program; empty for a thread of the kernel.
    exe: String,
    /// Whether the file of its program is gone.
    is_removed: bool,
    /// Its arguments, which it can change too.
    args: String,
    /// The libraries put into it by a variable.
    preload: String,
    /// Whether it is in the world of a container or of a sandbox.
    is_apart: bool,
    /// The connections its input and output go to, on another machine.
    far: Option<String>,
    /// Whether it reads everything that comes from the network.
    listens_to_all: bool,
}

pub(super) fn look(place: &Place<'_>, notes: &mut Notes) {
    let all = processes();
    notes.done.processes = all.len() as u64;
    let silent = |process: &&Process| process.exe.is_empty() && !process.args.is_empty();
    match all.iter().filter(silent).count() {
        0 => {}
        _ if !tw_os::is_admin() => notes.unknown(super::NOT_ROOT.to_owned()),
        count => notes.unknown(format!(
            "the program of {count} processes, that the kernel does not name"
        )),
    }
    for process in &all {
        judge(process, &|path| place.is_owned(path), notes);
    }
}

fn judge(process: &Process, is_owned: &dyn Fn(&str) -> bool, notes: &mut Notes) {
    let what = if process.args.is_empty() {
        &process.name
    } else {
        &process.args
    };
    let shown = format!("{} {}: {}", process.pid, process.exe, shortened(what));
    let base = process.exe.rsplit('/').next().unwrap_or_default();
    if let Some(far) = process.far.as_ref().filter(|_| SHELLS.contains(&base)) {
        notes.sign(&SHELL_FROM_AFAR, format!("{shown}, connected to {far}"));
    }
    let args = process.args.to_ascii_lowercase();
    if ["stratum+tcp:", "stratum+ssl:", "--donate-level", "xmrig"]
        .iter()
        .any(|sign| args.contains(sign))
    {
        notes.sign(&MINES, shown.clone());
    }
    if process.exe.is_empty() || process.is_apart {
        return;
    }
    let is_named_so = |name: &str| OF_THE_KERNEL.iter().any(|start| name.starts_with(start));
    let in_brackets = process
        .args
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'));
    if is_named_so(&process.name) || in_brackets.is_some_and(|(name, _)| is_named_so(name)) {
        notes.sign(&PASSES_FOR_THE_KERNEL, shown.clone());
    }
    // `/usr/sbin/smartd -n`, for a program that is elsewhere and that no package installed.
    let says = process.args.split(' ').next().unwrap_or_default();
    let is_of_the_system = ["/usr/bin/", "/usr/sbin/", "/usr/lib"]
        .iter()
        .any(|folder| says.starts_with(folder));
    if is_of_the_system
        && !is_owned(&process.exe)
        && says.rsplit('/').next() != Some(base)
        && !process.exe.starts_with("/usr/")
    {
        notes.sign(&PASSES_FOR_ANOTHER, shown.clone());
    }
    let is_temporary = FOLDERS.iter().any(|folder| process.exe.starts_with(folder))
        && !process.exe.contains("/.mount_");
    if process.exe.starts_with("/memfd:") {
        // Containers start from a copy of `runc` in memory, that they cannot change.
        if !["/memfd:runc", "/memfd:crun"]
            .iter()
            .any(|known| process.exe.starts_with(known))
        {
            notes.sign(&FROM_MEMORY, shown.clone());
        }
    } else if is_temporary {
        notes.sign(
            if process.is_removed {
                &REMOVED
            } else {
                &TEMPORARY
            },
            shown.clone(),
        );
    }
    if process.listens_to_all && !is_owned(&process.exe) {
        notes.sign(&LISTENS_TO_ALL, shown.clone());
    }
    let is_strange = |library: &str| library.starts_with('/') && !is_owned(library);
    if process.user < crate::checks::accounts::FIRST_USER
        && process.preload.split([':', ' ']).any(is_strange)
    {
        notes.sign(&LOADED, format!("{shown}, with {}", process.preload));
    }
}

/// Every process of the machine. What cannot be read of one is empty.
fn processes() -> Vec<Process> {
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    let pids = entries.filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    let ours = fs::read_link("/proc/self/ns/pid").ok();
    let mut networks: HashMap<String, Network> = HashMap::new();
    pids.filter_map(|pid: u32| {
        let read = |file: &str| text(&format!("/proc/{pid}/{file}"));
        let status = read("status")?;
        let field = |name: &str| {
            let line = status.lines().find_map(|line| line.strip_prefix(name))?;
            Some(line.split_whitespace().next()?.to_owned())
        };
        let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
        let exe = exe
            .map(|exe| exe.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (exe, is_removed) = match exe.strip_suffix(" (deleted)") {
            Some(path) => (path.to_owned(), true),
            None => (exe, false),
        };
        let network = fs::read_link(format!("/proc/{pid}/ns/net")).ok();
        let network = network.map(|name| {
            let name = name.to_string_lossy().into_owned();
            &*networks.entry(name).or_insert_with(|| Network::of(pid))
        });
        let sockets = |link: std::path::PathBuf| sockets::number(link.to_str()?);
        let held: HashSet<u64> = if network.is_some_and(|network| !network.packets.is_empty()) {
            let files = fs::read_dir(format!("/proc/{pid}/fd"))
                .into_iter()
                .flatten()
                .flatten();
            files
                .filter_map(|file| sockets(fs::read_link(file.path()).ok()?))
                .collect()
        } else {
            HashSet::new()
        };
        let far = |file: u32| {
            let link = fs::read_link(format!("/proc/{pid}/fd/{file}")).ok()?;
            network?.far.get(&sockets(link)?).cloned()
        };
        let environ = read("environ").unwrap_or_default();
        Some(Process {
            pid,
            user: field("Uid:")?.parse().ok()?,
            name: read("comm").unwrap_or_default().trim_end().to_owned(),
            exe,
            is_removed,
            args: read("cmdline")
                .unwrap_or_default()
                .trim_end_matches('\0')
                .replace('\0', " "),
            preload: environ
                .split('\0')
                .find_map(|one| one.strip_prefix("LD_PRELOAD="))
                .unwrap_or_default()
                .to_owned(),
            is_apart: ours.is_some() && fs::read_link(format!("/proc/{pid}/ns/pid")).ok() != ours,
            far: far(0).filter(|_| far(1).is_some()),
            listens_to_all: network
                .is_some_and(|network| network.packets.iter().any(|packet| held.contains(packet))),
        })
    })
    .collect()
}

fn text(path: &str) -> Option<String> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The sockets of a network: a container has one of its own.
#[derive(Debug, Default)]
struct Network {
    /// Those connected to another machine, by number, with its address.
    far: HashMap<u64, String>,
    /// Those that read everything.
    packets: HashSet<u64>,
}

impl Network {
    fn of(pid: u32) -> Self {
        let read = |file: &str| text(&format!("/proc/{pid}/net/{file}")).unwrap_or_default();
        let (four, six) = (read("tcp"), read("tcp6"));
        let far = sockets::connected(&four).chain(sockets::connected(&six));
        Self {
            far: far
                .filter(|(to, _)| !to.ip().is_loopback())
                .map(|(to, inode)| (inode, to.to_string()))
                .collect(),
            packets: packets(&read("packet")).collect(),
        }
    }
}

/// The numbers of the sockets in what `/proc/net/packet` holds: the last column.
fn packets(text: &str) -> impl Iterator<Item = u64> + '_ {
    text.lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().last()?.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signs(process: Process) -> Vec<&'static str> {
        let mut notes = Notes::default();
        judge(&process, &|path| path.starts_with("/usr/"), &mut notes);
        notes.finish().signs.iter().map(|sign| sign.check).collect()
    }

    fn process(exe: &str) -> Process {
        Process {
            pid: 42,
            user: 1000,
            name: "x".to_owned(),
            exe: exe.to_owned(),
            args: exe.to_owned(),
            ..Process::default()
        }
    }

    #[test]
    fn a_process_is_judged_by_what_the_kernel_says_of_it() {
        let far = Some("203.0.113.7:4444".to_owned());
        assert_eq!(
            signs(Process {
                far: far.clone(),
                ..process("/usr/bin/bash")
            }),
            ["shell_from_afar"]
        );
        assert_eq!(
            signs(Process {
                far,
                ..process("/usr/bin/curl")
            }),
            [""; 0]
        );
        assert_eq!(
            signs(Process {
                is_removed: true,
                ..process("/memfd:x")
            }),
            ["from_memory"]
        );
        assert_eq!(
            signs(Process {
                is_removed: true,
                ..process("/memfd:runc_cloned:/proc/self/exe")
            }),
            [""; 0]
        );
        assert_eq!(
            signs(Process {
                is_removed: true,
                ..process("/dev/shm/x")
            }),
            ["file_removed"]
        );
        // Updated while it runs, which every browser does.
        assert_eq!(
            signs(Process {
                is_removed: true,
                ..process("/usr/lib64/firefox/firefox")
            }),
            [""; 0]
        );
        assert_eq!(signs(process("/tmp/x")), ["runs_from_temporary"]);
        assert_eq!(signs(process("/tmp/.mount_aB3x/usr/bin/app")), [""; 0]);
        assert_eq!(
            signs(Process {
                is_apart: true,
                ..process("/tmp/x")
            }),
            [""; 0]
        );
        let kernel = |name: &str, args: &str| {
            signs(Process {
                name: name.to_owned(),
                args: args.to_owned(),
                ..process("/home/al/x")
            })
        };
        assert_eq!(kernel("kworker/0:1", "x"), ["passes_for_the_kernel"]);
        assert_eq!(kernel("x", "[kswapd0] -c"), ["passes_for_the_kernel"]);
        assert_eq!(kernel("celeryd", "[celeryd: w@h:MainProcess]"), [""; 0]);
        let says = |args: &str, exe: &str| {
            signs(Process {
                args: args.to_owned(),
                ..process(exe)
            })
        };
        assert_eq!(
            says("/usr/sbin/smartd -n -q never", "/opt/x"),
            ["passes_for_another"]
        );
        assert_eq!(says("/usr/sbin/smartd -n", "/usr/sbin/smartd"), [""; 0]);
        assert_eq!(
            says("/usr/bin/python3 a.py", "/home/al/.pyenv/bin/python3"),
            [""; 0]
        );
        // A real one has no file.
        assert_eq!(
            signs(Process {
                name: "kworker/0:1".to_owned(),
                args: String::new(),
                ..process("")
            }),
            [""; 0]
        );
        let listens = |exe: &str| {
            signs(Process {
                listens_to_all: true,
                ..process(exe)
            })
        };
        assert_eq!(listens("/opt/x"), ["listens_to_all"]);
        assert_eq!(listens("/usr/sbin/NetworkManager"), [""; 0]);
        let preload = |user, preload: &str| {
            signs(Process {
                user,
                preload: preload.to_owned(),
                ..process("/usr/sbin/sshd")
            })
        };
        assert_eq!(preload(0, "/opt/x.so"), ["preload_of_a_process"]);
        assert_eq!(preload(0, "/usr/lib64/x.so"), [""; 0]);
        assert_eq!(preload(1000, "/home/al/.steam/x.so"), [""; 0]);
        assert_eq!(
            signs(Process {
                args: "x -o stratum+tcp://a:3".to_owned(),
                ..process("/opt/x")
            }),
            ["miner"]
        );
    }

    #[test]
    fn this_test_is_among_the_processes() {
        let all = processes();
        let us = all
            .iter()
            .find(|process| process.pid == std::process::id())
            .unwrap();
        assert_eq!(us.exe, std::env::current_exe().unwrap().to_str().unwrap());
        assert!(!us.is_apart && !us.is_removed && us.far.is_none() && !us.listens_to_all);
    }

    #[test]
    fn the_sockets_that_read_everything_are_numbered() {
        let text = "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n0000000000000000 3      3    0003   2     1 0      0      24601 \n";
        assert_eq!(packets(text).collect::<Vec<_>>(), [24601]);
    }
}

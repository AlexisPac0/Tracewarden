//! What hides in the kernel: a process or a module that is there and is in no list, and functions put in place of others.
//!
//! A rootkit hides by changing what a list says. It seldom changes everything that says the same.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::thread;

use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use tw_schema::alert::Severity;

use super::{Kind, Notes, Place};

const HIDDEN_PROCESS: Kind = Kind {
    feature: "TW-KRN-007",
    check: "hidden_process",
    title: "A process runs and is in no list",
    severity: Severity::Critical,
    why: "The kernel answers for it, and /proc does not show it: a rootkit hides it",
    honest: "never, as far as we know",
    next: "nothing that this machine says can be believed. Unplug it, and see `tracewarden learn already-inside`",
};

const HIDDEN_MODULE: Kind = Kind {
    feature: "TW-KRN-002",
    check: "hidden_module",
    title: "A module of the kernel is loaded and is in no list",
    severity: Severity::Critical,
    why: "Rootkits take themselves out of the list that `lsmod` shows, and forget another",
    honest: "never, as far as we know",
    next: "nothing that this machine says can be believed. Unplug it, and see `tracewarden learn already-inside`",
};

const MODULE_WITHOUT_FILE: Kind = Kind {
    feature: "TW-KRN-002",
    check: "module_without_file",
    title: "A module of the kernel is loaded, and its file is nowhere",
    severity: Severity::High,
    why: "Someone loaded it from another folder, or removed its file after",
    honest: "a driver that you are writing, or one that was removed since the last restart",
    next: "`modinfo NAME` and `sudo dmesg | grep NAME` say more. A restart takes it away, unless something loads it again",
};

const REPLACED: Kind = Kind {
    feature: "TW-KRN-006",
    check: "replaced_function",
    title: "A function of the kernel was put in place of another",
    severity: Severity::High,
    why: "Rootkits of these years do it to change what the kernel says of files, processes and connections",
    honest: "a kernel that is updated without a restart, or a tool such as SystemTap",
    next: "the module is named between brackets. If you do not know it, unplug the machine, and see `tracewarden learn already-inside`",
};

pub(super) fn look(_: &Place<'_>, notes: &mut Notes) {
    for pid in hidden_processes() {
        let name = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        notes.sign(
            &HIDDEN_PROCESS,
            format!("{pid} {}", name.trim_end()).trim_end().to_owned(),
        );
    }
    modules(notes);
    match fs::read_to_string("/sys/kernel/tracing/enabled_functions") {
        Ok(text) => {
            for line in text.lines().filter(|line| is_replaced(line)) {
                notes.sign(&REPLACED, super::shell::shortened(line.trim()));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            notes.unknown(super::NOT_ROOT.to_owned());
        }
        // Not every kernel has it.
        Err(_) => {}
    }
}

/// The numbers of the processes that are there and that `/proc` does not list.
fn hidden_processes() -> Vec<u32> {
    let most = fs::read_to_string("/proc/sys/kernel/pid_max").ok();
    let most: u32 = most
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(32_768);
    let listed = listed();
    let threads =
        u32::try_from(thread::available_parallelism().map_or(1, |n| n.get().min(8))).unwrap_or(1);
    let answers = thread::scope(|scope| {
        let part = |first: u32| {
            (first..=most)
                .step_by(threads as usize)
                .filter(|pid| !listed.contains(pid) && answers(*pid))
                .collect::<Vec<_>>()
        };
        let workers: Vec<_> = (1..=threads)
            .map(|first| scope.spawn(move || part(first)))
            .collect();
        workers
            .into_iter()
            .filter_map(|worker| worker.join().ok())
            .flatten()
            .collect::<Vec<u32>>()
    });
    unlisted(answers, &self::listed(), thread_of, answers_still)
}

/// Among those that `answers` and were not listed before, the ones that still are not, and that are a process.
fn unlisted(
    answers: Vec<u32>,
    listed: &HashSet<u32>,
    thread_of: impl Fn(u32) -> Option<u32>,
    still: impl Fn(u32) -> bool,
) -> Vec<u32> {
    let is_hidden = |pid: &u32| {
        !listed.contains(pid)
            && match thread_of(*pid) {
                // Threads are not in the list, and that is right.
                Some(process) => process == *pid,
                None => true,
            }
            // Not one that ended meanwhile.
            && still(*pid)
    };
    let mut hidden: Vec<u32> = answers.into_iter().filter(is_hidden).collect();
    hidden.sort_unstable();
    hidden
}

fn listed() -> HashSet<u32> {
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    entries
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect()
}

/// Whether the kernel knows a process or a thread of this number. No signal is sent.
fn answers(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    matches!(kill(Pid::from_raw(pid), None), Ok(()) | Err(Errno::EPERM))
}

fn answers_still(pid: u32) -> bool {
    // One that was born between the two lists is in the next one.
    answers(pid) && !listed().contains(&pid) && answers(pid)
}

/// The process that this thread is of, or itself; `None` if the kernel does not say it.
fn thread_of(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))?
        .trim()
        .parse()
        .ok()
}

fn modules(notes: &mut Notes) {
    let Ok(text) = fs::read_to_string("/proc/modules") else {
        return;
    };
    let listed: BTreeSet<&str> = text
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let shown = fs::read_dir("/sys/module").into_iter().flatten().flatten();
    // Those that are part of the kernel have no state.
    let shown = shown.filter(|entry| entry.path().join("initstate").exists());
    let shown: BTreeSet<String> = shown
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    let again = fs::read_to_string("/proc/modules").unwrap_or_default();
    let is_listed_now = |name: &str| {
        again
            .lines()
            .any(|line| line.split_whitespace().next() == Some(name))
    };
    for name in shown.iter().filter(|name| !listed.contains(&***name)) {
        // Loaded meanwhile, or on its way out.
        if !is_listed_now(name)
            && Path::new("/sys/module")
                .join(name)
                .join("initstate")
                .exists()
        {
            notes.sign(&HIDDEN_MODULE, name.clone());
        }
    }
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut files = HashSet::new();
    names_of_modules(
        &Path::new("/lib/modules").join(release.trim()),
        12,
        &mut files,
    );
    // No file at all: a container, or a kernel that was removed since it started.
    if files.is_empty() {
        return;
    }
    for name in listed.iter().filter(|name| !files.contains(**name)) {
        notes.sign(&MODULE_WITHOUT_FILE, (*name).to_owned());
    }
}

/// The names of the modules under `folder`: `nf_nat` for `nf-nat.ko.xz`.
fn names_of_modules(folder: &Path, depth: usize, names: &mut HashSet<String>) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() && depth > 0 {
            names_of_modules(&entry.path(), depth - 1, names);
        } else if let Some((name, _)) = entry.file_name().to_string_lossy().split_once(".ko") {
            names.insert(name.replace('-', "_"));
        }
    }
}

/// Whether this line of `enabled_functions` is of a function that another took the place of:
/// `__x64_sys_getdents64 (1) R I  tramp: 0xffffffffc0a5b000 (thunk+0x0/0x50 [odd]) ->…`.
fn is_replaced(line: &str) -> bool {
    let flags = line
        .split_whitespace()
        .skip(2)
        .take_while(|word| word.len() == 1);
    // `klp` is what updates a kernel without a restart.
    flags.into_iter().any(|flag| flag == "I") && !line.contains("klp_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_in_no_list_is_told_and_a_thread_is_not() {
        let listed = HashSet::from([1, 10]);
        let of = |pid| match pid {
            11 => Some(10),
            20 => Some(20),
            _ => None,
        };
        // 11 is a thread of 10; 20 and 21 hide, one of them from /proc whole; 22 ended.
        assert_eq!(
            unlisted(vec![21, 10, 11, 20, 22], &listed, of, |pid| pid != 22),
            [20, 21]
        );
    }

    #[test]
    fn nothing_hides_on_the_machine_that_runs_this() {
        assert_eq!(hidden_processes(), [0_u32; 0]);
        assert!(answers(std::process::id()) && !answers(u32::MAX));
        assert_eq!(thread_of(std::process::id()), Some(std::process::id()));
    }

    #[test]
    fn a_replaced_function_is_told_from_one_that_is_watched() {
        let replaced = "__x64_sys_getdents64 (1) R I     \ttramp: 0xffffffffc0a5b000 (thunk+0x0/0x50 [odd]) ->ftrace_ops_assist_func+0x0/0xf0";
        assert!(is_replaced(replaced));
        for line in [
            "tcp_v4_connect (1)            \ttramp: 0xffffffffc02e5000 (bpf_tramp_1) ->x",
            "inet_csk_accept (2) R   D   M \ttramp: ftrace_regs_caller+0x0/0x65",
            "cmdline_proc_show (1) R I     \ttramp: 0xffffffffc0a5b000 (klp_ftrace_handler+0x0/0x260)->x",
            "",
        ] {
            assert!(!is_replaced(line), "{line}");
        }
    }

    #[test]
    fn a_module_is_known_by_the_name_of_its_file() {
        let folder = tempfile::tempdir().unwrap();
        fs::create_dir_all(folder.path().join("kernel/net")).unwrap();
        for name in ["kernel/net/nf-nat.ko.xz", "kernel/a.ko", "modules.dep"] {
            fs::write(folder.path().join(name), "").unwrap();
        }
        let mut names = HashSet::new();
        names_of_modules(folder.path(), 5, &mut names);
        assert_eq!(names, HashSet::from(["nf_nat".to_owned(), "a".to_owned()]));
    }
}

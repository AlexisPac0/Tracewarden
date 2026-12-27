//! Which script a process runs, on Linux: a program such as Python says nothing of what is done.

use tw_os::script;
use tw_program::readable;
use tw_schema::FilePath;

use crate::exec::Recent;

/// The script that the process `pid`, started by `ppid`, runs with the interpreter `exe`; `None` if it is another program, or runs none.
pub(crate) fn of(recent: &Recent, pid: u32, ppid: u32, exe: &FilePath) -> Option<FilePath> {
    // As the kernel saw it start. A copy of a process runs the same as the one it comes from, until it starts something.
    for pid in [pid, ppid] {
        if let Some((process, script)) = recent.running(pid) {
            if process.exe == *exe {
                return script;
            }
        }
    }
    let script = script::of_process(pid, exe.as_str())?;
    FilePath::new(readable(script.as_os_str())).ok()
}

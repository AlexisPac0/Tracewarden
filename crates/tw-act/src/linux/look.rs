//! What the kernel says of a process. Nothing here comes from the process itself but the path of its program, which `tw-program`
//! checks.

use std::fs;
use std::path::Path;

use tw_os::{control, family};
use tw_program::{Programs, Running, homes_of, machine};
use tw_schema::act::Seen;
use tw_schema::{FilePath, ToolName};

/// Most open files looked at.
pub(crate) const MAX_FILES: usize = 4096;

/// What decides whether a process may be paused.
#[derive(Debug, Clone)]
pub(crate) struct Facts {
    pub(crate) process: Seen,
    /// When it started, in nanoseconds of the clock of the machine.
    pub(crate) started: i128,
    /// Its control group: where systemd put it.
    pub(crate) group: String,
    /// Whether it holds the screen.
    pub(crate) draws: bool,
    /// The tool that it is, if it lets someone elsewhere control this machine.
    pub(crate) tool: Option<ToolName>,
}

/// Looks at the process `pid`; `None` if it is gone.
pub(crate) fn look(pid: u32, programs: &mut Programs) -> Option<Facts> {
    let running = Running::of(pid)?;
    let exe = programs.path(&running, machine(), &homes_of(Path::new("/")));
    let read = |name: &str| fs::read_to_string(format!("/proc/{pid}/{name}")).ok();
    let started = family::started(pid)?;
    // An AppImage can have any name. What it holds has its own.
    let tool = control::tool_of(running.inside_image().unwrap_or(&exe), &[]);
    // Where its file is not known, the path inside is better than nothing.
    let shown = exe.strip_prefix(&format!("/proc/{pid}/root"));
    let exe = tool.as_ref().and(shown).unwrap_or(&exe).to_owned();
    Some(Facts {
        tool,
        process: Seen {
            uid: running.user,
            exe: FilePath::new(exe).ok()?,
        },
        started,
        group: group(&read("cgroup")?)?.to_owned(),
        draws: draws(pid),
    })
}

/// The control group, from `cgroup`: the one of version 2, which systemd uses.
pub(crate) fn group(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|line| line.strip_prefix("0::"))
}

/// Whether it has the graphics card open to show something, as the desktop does. Others use `/dev/dri/renderD*`, which only computes.
fn draws(pid: u32) -> bool {
    let Ok(files) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    files.take(MAX_FILES).flatten().any(|file| {
        fs::read_link(file.path())
            .is_ok_and(|path| path.to_string_lossy().starts_with("/dev/dri/card"))
    })
}

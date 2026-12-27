//! The programs of Windows that we ask, always by their full path: one with the same name elsewhere is never started.

use std::io;
use std::os::windows::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

/// `CREATE_NO_WINDOW`: a program without a console, such as the application, would show one for each.
const NO_WINDOW: u32 = 0x0800_0000;

/// The program `name` of the system, such as `netstat`.
#[must_use]
pub fn command(name: &str) -> Command {
    command_at(Path::new(&format!(r"C:\Windows\System32\{name}.exe")))
}

/// The program at `path`, a full path, without a window.
#[must_use]
pub fn command_at(path: &Path) -> Command {
    let mut command = Command::new(path);
    command.creation_flags(NO_WINDOW).stdin(Stdio::null());
    command
}

/// The PowerShell of Windows, with `script`, which can hold `'` and no `"`. Nothing in the variables of whoever asks changes what it does.
///
/// `script` uses no command of a module, such as `New-Object` or `Add-Type`: without these variables, PowerShell first looks through all the modules of the machine,
/// which takes minutes on some.
#[must_use]
pub fn powershell(script: &str) -> Command {
    let mut command = command(r"WindowsPowerShell\v1.0\powershell");
    command
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
        .arg(script)
        .env_clear()
        .env("SystemRoot", r"C:\Windows");
    command
}

/// Runs it, and gives what it printed.
///
/// # Errors
///
/// Fails if it cannot be started, or says that it failed.
pub fn run(command: &mut Command) -> io::Result<String> {
    let done = command.output()?;
    if !done.status.success() {
        let said = String::from_utf8_lossy(&done.stderr);
        let program = command.get_program().to_string_lossy();
        let message = format!("{program} failed ({}): {}", done.status, said.trim());
        return Err(io::Error::other(message));
    }
    // In the characters of the console: only ASCII can be counted on.
    Ok(String::from_utf8_lossy(&done.stdout).into_owned())
}

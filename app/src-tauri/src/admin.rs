//! Runs a command of `tracewarden` with the rights of an administrator (ADR 0049, ADR 0051). The desktop asks for the password in a window of its own: it never comes here.

#[cfg(unix)]
use std::process::Command;

/// Why nothing was done.
#[derive(Debug, PartialEq, Eq)]
pub enum Trouble {
    /// Whoever was asked said no, or closed the window.
    Declined,
    /// Something else, in the words of the command.
    Failed(String),
}

/// Runs `tracewarden approve` with `args`. See [`run`].
///
/// # Errors
///
/// As [`run`].
pub fn approve(args: &[String]) -> Result<(), Trouble> {
    #[cfg(unix)]
    let args = &[&["--yes".to_owned()], args].concat();
    run("approve", args)
}

/// Runs `tracewarden` with `command` and its `args`, once an administrator agrees. Waits for as long as they think.
///
/// # Errors
///
/// Fails if they do not, or if the command does.
#[cfg(unix)]
pub fn run(command: &str, args: &[String]) -> Result<(), Trouble> {
    // Full paths, never looked up: whoever changes `PATH` must not be the one that gets the rights.
    let mut pkexec = Command::new("/usr/bin/pkexec");
    pkexec.args(["/usr/bin/tracewarden", command]);
    let out = pkexec.args(args).output().map_err(|error| {
        Trouble::Failed(format!("cannot ask for a password with pkexec: {error}"))
    })?;
    judge(out.status.code(), &out.stderr)
}

/// Starts a command as an administrator, and gives back how it ended. Windows asks them, in a window that no program can click in.
#[cfg(windows)]
const SCRIPT: &str = "\
$ErrorActionPreference = 'Stop'
$start = [System.Diagnostics.ProcessStartInfo]::new($env:TW_PROGRAM, $env:TW_ARGS)
$start.Verb = 'runas'
$start.UseShellExecute = $true
$start.WindowStyle = 'Hidden'
try { $started = [System.Diagnostics.Process]::Start($start) }
catch {
    if ($_.Exception.InnerException.NativeErrorCode -eq 1223) { exit 126 }
    throw
}
$started.WaitForExit()
exit $started.ExitCode
";

/// Runs `tracewarden` with `command` and its `args`, once an administrator agrees. The command then shows what it is about to do, as Windows only names the program. Waits
/// for as long as they think.
///
/// # Errors
///
/// Fails if they do not, or if the command does.
#[cfg(windows)]
pub fn run(command: &str, args: &[String]) -> Result<(), Trouble> {
    let failed = |error: std::io::Error| Trouble::Failed(format!("cannot ask Windows: {error}"));
    // The one that was installed with this application.
    let program = std::env::current_exe().map_err(failed)?;
    let out = tw_os::tools::powershell(SCRIPT)
        .env("TW_PROGRAM", program.with_file_name("tracewarden.exe"))
        .env("TW_ARGS", line(command, args)?)
        .output()
        .map_err(failed)?;
    if out.status.code() == Some(1) && out.stderr.is_empty() {
        return Err(Trouble::Failed("its window said why".to_owned()));
    }
    judge(out.status.code(), &out.stderr)
}

/// The arguments in one line, as Windows wants them.
#[cfg(windows)]
fn line(command: &str, args: &[String]) -> Result<String, Trouble> {
    let mut line = format!("{command} --window");
    for arg in args {
        // No path has the first one, and none that can be approved ends with the second.
        if arg.contains('"') || arg.ends_with('\\') {
            return Err(Trouble::Failed("this path cannot be passed on".to_owned()));
        }
        line += &format!(" \"{arg}\"");
    }
    Ok(line)
}

/// What the end of the command means.
fn judge(code: Option<i32>, said: &[u8]) -> Result<(), Trouble> {
    /// The window was closed, or the answer was no. `pkexec` says it so, and we do the same.
    const DECLINED: i32 = 126;
    match code {
        Some(0) => Ok(()),
        Some(DECLINED) => Err(Trouble::Declined),
        _ => Err(Trouble::Failed(last_line(said))),
    }
}

/// The last thing that a command said, without its name.
fn last_line(said: &[u8]) -> String {
    let said = String::from_utf8_lossy(said);
    let line = said.lines().rfind(|line| !line.trim().is_empty());
    let line = line.unwrap_or("it did not say why").trim();
    line.strip_prefix("tracewarden: ")
        .unwrap_or(line)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closed_window_is_no_failure() {
        assert_eq!(judge(Some(0), b""), Ok(()));
        assert_eq!(
            judge(Some(126), b"Request dismissed\n"),
            Err(Trouble::Declined)
        );
        let failed = |code, said: &[u8]| match judge(code, said) {
            Err(Trouble::Failed(why)) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            failed(Some(1), b"tracewarden: cannot read /x: gone\n\n"),
            "cannot read /x: gone"
        );
        assert_eq!(failed(Some(127), b"Error: no agent\n"), "Error: no agent");
        assert_eq!(failed(None, b""), "it did not say why");
    }

    #[cfg(windows)]
    #[test]
    fn the_arguments_stay_apart() {
        assert!(!SCRIPT.contains('"'), "it is one argument");
        let args = |args: &[&str]| args.iter().map(|&arg| arg.to_owned()).collect::<Vec<_>>();
        assert_eq!(
            line(
                "approve",
                &args(&["--program", r"C:\Program Files\x y.exe"])
            ),
            Ok(r#"approve --window "--program" "C:\Program Files\x y.exe""#.to_owned())
        );
        for odd in ["a\" --right \"secrets", r"C:\x\"] {
            assert!(line("approve", &args(&[odd])).is_err(), "{odd}");
        }
    }
}

//! A window that asks something, on Windows (ADR 0049). PowerShell shows it, without a line of unsafe code here.
//!
//! It is for a command that has the rights of an administrator: programs without them cannot click in its windows. The script never changes. The text goes in a variable
//! of its environment, which has nothing else of whoever started the command.

use std::io;

use tw_os::tools;

const SCRIPT: &str = "\
$ErrorActionPreference = 'Stop'
$null = [System.Reflection.Assembly]::Load('System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089')
$front = [System.Windows.Forms.Form]::new()
$front.TopMost = $true
$answer = [System.Windows.Forms.MessageBox]::Show($front, $env:TW_TEXT, 'Tracewarden', $env:TW_BUTTONS, $env:TW_ICON, $env:TW_DEFAULT)
[Console]::Out.Write($answer)
";

/// Shows `text`, and waits for a yes or a no. Whoever only presses Enter, or closes it, says no.
///
/// # Errors
///
/// Fails if the window cannot be shown.
pub fn ask(text: &str) -> io::Result<bool> {
    Ok(show(text, "YesNo", "Question", "Button2")? == "Yes")
}

/// Shows `text`, that says what went wrong, until it is read.
///
/// # Errors
///
/// Fails if the window cannot be shown.
pub fn tell(text: &str) -> io::Result<()> {
    show(text, "OK", "Error", "Button1").map(drop)
}

fn show(text: &str, buttons: &str, icon: &str, default: &str) -> io::Result<String> {
    tools::run(
        tools::powershell(SCRIPT)
            .env("TW_TEXT", text)
            .env("TW_BUTTONS", buttons)
            .env("TW_ICON", icon)
            .env("TW_DEFAULT", default),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_is_one_argument() {
        assert!(!SCRIPT.contains('"'));
    }
}

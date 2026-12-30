//! With rules of the firewall of Windows. One that blocks wins over all those that allow, and cuts what is open already.
//!
//! They are made and taken away through the object that Windows has for it, from PowerShell: there is no other way without unsafe code (ADR 0031). They are looked at in the
//! registry, where Windows keeps them, which takes no time.

use std::io;

use tw_schema::{FilePath, ToolName};

use super::{KeptOut, NO_FIREWALL};
use crate::registry::Hive;
use crate::tools;

/// Where Windows keeps the rules, each as a line: `v2.33|Action=Block|Active=TRUE|Dir=Out|Name=…|`.
const RULES: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

/// The name of the two rules that cut everything.
const CUT: &str = "Tracewarden cut the network";

/// The name of those that shut one program out, before its path. The script has it too.
const OUT: &str = "Tracewarden shut out ";

/// What follows the name of a tool in the description of its rules. The script has it too.
const CONTROLS: &str = " lets someone control this machine";

/// How the description starts of those that the owner asked for. The script has it too.
const NAMED: &str = "Its owner had it stopped.";

/// What the script answers when no rule would do anything.
const IS_OFF: i32 = 3;

/// The functions of the scripts below. `Block` adds a rule for each way, about one program or about all. For the script of `tw-act` that holds a process,
/// `ShutOut` followed by the path of a program keeps it out of the network, and says whether it could. The name of a tool that lets someone control this machine
/// comes after, if it is one (ADR 0052), then whether its owner had it stopped (ADR 0061): it is written in the rule.
pub const FUNCTIONS: &str = "\
$ErrorActionPreference = 'Stop'
$policy = [Activator]::CreateInstance([type]::GetTypeFromProgID('HNetCfg.FwPolicy2'))
function IsOff {
    $now = $policy.CurrentProfileTypes
    foreach ($one in 1, 2, 4) { if (($now -band $one) -and -not $policy.FirewallEnabled($one)) { return $true } }
    return $false
}
function Take($name) { foreach ($time in 1..4) { $policy.Rules.Remove($name) } }
function Block($name, $what, $program) {
    Take $name
    foreach ($way in 2, 1) {
        $rule = [Activator]::CreateInstance([type]::GetTypeFromProgID('HNetCfg.FWRule'))
        $rule.Name = $name
        $rule.Description = $what
        $rule.Grouping = 'Tracewarden'
        if ($program) { $rule.ApplicationName = $program }
        $rule.Direction = $way
        $rule.Action = 0
        $rule.Profiles = 0x7fffffff
        $rule.Enabled = $true
        $policy.Rules.Add($rule)
    }
}
function ShutOut($program, $tool, $named) {
    if (IsOff) { return $false }
    $why = 'It read passwords. To let it in: tracewarden resume, as an administrator.'
    if ($named) { $why = 'Its owner had it stopped. To let it in: tracewarden resume, as an administrator.' }
    if ($tool) { $why = $tool + ' lets someone control this machine. If it is yours: tracewarden approve, as an administrator.' }
    Block ('Tracewarden shut out ' + $program) $why $program
    return $true
}
";

/// Cuts all that goes to or comes from another machine, now.
///
/// # Errors
///
/// Fails without the right to, or with the kind `NotFound` if the firewall is off.
pub fn cut() -> io::Result<()> {
    let script = format!(
        "{FUNCTIONS}
if (IsOff) {{ exit {IS_OFF} }}
$at = [DateTime]::UtcNow.ToString('yyyyMMddHHmmss')
Block '{CUT}' ($at + ' To give it back: tracewarden internet on, as an administrator, or a restart.')"
    );
    let done = tools::powershell(&script).output()?;
    match done.status.code() {
        Some(0) => Ok(()),
        Some(IS_OFF) => Err(io::Error::new(io::ErrorKind::NotFound, NO_FIREWALL)),
        _ => Err(failed(&done.stderr)),
    }
}

/// Gives the network back. Nothing is wrong if it was not cut.
///
/// # Errors
///
/// Fails without the right to.
pub fn give_back() -> io::Result<()> {
    run(&format!("{FUNCTIONS}\nTake '{CUT}'"))
}

/// Gives the network back if it was cut before this machine started: a restart is the way out for whoever has no password at hand.
///
/// # Errors
///
/// Fails without the right to.
pub fn forget_old_cut() -> io::Result<()> {
    if !is_cut()? {
        return Ok(());
    }
    run(&format!(
        "{FUNCTIONS}
$since = [Management.ManagementDateTimeConverter]::ToDateTime(([wmi]'Win32_OperatingSystem=@').LastBootUpTime).ToUniversalTime().ToString('yyyyMMddHHmmss')
if ([string]::CompareOrdinal($policy.Rules.Item('{CUT}').Description.Substring(0, 14), $since) -lt 0) {{ Take '{CUT}' }}"
    ))
}

/// Whether we cut it.
///
/// # Errors
///
/// Fails without the right to look.
pub fn is_cut() -> io::Result<bool> {
    Ok(rules()?.iter().any(|(name, _)| name == CUT))
}

/// Lets in a program that was shut out.
///
/// # Errors
///
/// Fails without the right to.
pub fn let_in(program: &FilePath) -> io::Result<()> {
    let script = format!("{FUNCTIONS}\nTake ('{OUT}' + $env:TW_PROGRAM)");
    tools::run(tools::powershell(&script).env("TW_PROGRAM", program.as_str())).map(|_| ())
}

/// The programs that are shut out of the network, each once.
///
/// # Errors
///
/// Fails without the right to look.
pub fn shut_out_programs() -> io::Result<Vec<KeptOut>> {
    let mut programs: Vec<KeptOut> = Vec::new();
    for (name, why) in rules()? {
        let program = name
            .strip_prefix(OUT)
            .and_then(|path| FilePath::new(path).ok());
        if let Some(program) =
            program.filter(|new| programs.iter().all(|known| known.program != *new))
        {
            let tool = why
                .split_once(CONTROLS)
                .and_then(|(tool, _)| ToolName::new(tool).ok());
            programs.push(KeptOut {
                program,
                tool,
                named: why.starts_with(NAMED),
            });
        }
    }
    Ok(programs)
}

fn run(script: &str) -> io::Result<()> {
    tools::run(&mut tools::powershell(script)).map(|_| ())
}

fn failed(said: &[u8]) -> io::Error {
    let said = String::from_utf8_lossy(said);
    let why = said.lines().find(|line| !line.trim().is_empty());
    io::Error::other(
        why.unwrap_or("PowerShell did not say why")
            .trim()
            .to_owned(),
    )
}

/// The name and the description of the rules that are on and block.
fn rules() -> io::Result<Vec<(String, String)>> {
    let values = Hive::Machine.values(RULES)?.unwrap_or_default();
    let lines = values.iter().filter_map(|(_, texts)| texts.first());
    Ok(lines.filter_map(|line| read(line)).collect())
}

fn read(line: &str) -> Option<(String, String)> {
    let of = |name: &str| {
        line.split('|')
            .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
    };
    let is_on = of("Action") == Some("Block") && of("Active") == Some("TRUE");
    is_on.then(|| {
        (
            of("Name").unwrap_or_default().to_owned(),
            of("Desc").unwrap_or_default().to_owned(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scripts_can_be_given_as_an_argument() {
        for script in [FUNCTIONS, CUT, OUT] {
            assert!(!script.contains('"') && script.is_ascii());
        }
        assert!(FUNCTIONS.contains(&format!("'{OUT}'")), "the same name");
        assert!(
            FUNCTIONS.contains(&format!("$tool + '{CONTROLS}.")),
            "the same words"
        );
        assert!(FUNCTIONS.contains(&format!("'{NAMED} ")), "the same start");
    }

    #[test]
    fn a_rule_is_read() {
        let line = r"v2.33|Action=Block|Active=TRUE|Dir=Out|App=C:\x y.exe|Name=Tracewarden shut out C:\x y.exe|Desc=It=1|EmbedCtxt=Tracewarden|";
        let (name, why) = read(line).unwrap();
        assert_eq!(name, r"Tracewarden shut out C:\x y.exe");
        assert_eq!(why, "It=1");
        for other in [
            line.replace("Block", "Allow"),
            line.replace("TRUE", "FALSE"),
            String::new(),
        ] {
            assert_eq!(read(&other), None);
        }
        // Those of this machine.
        assert!(!is_cut().unwrap());
    }
}

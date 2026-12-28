# Holds the process NUMBER, and says what it is on one line, then what its maker wrote in its program. The answer is `end`, and `out` to shut its program out of
# the network, one or both, then the name of the tool that lets someone control this machine, if it is one.
# Started by tw-act for each request. While it is held, its number cannot go to another process. No quote other than ' can be used here.
$ErrorActionPreference = 'Stop'
$in = [IO.StreamReader]::new([Console]::OpenStandardInput())
$out = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), [Text.UTF8Encoding]::new($false))
$out.AutoFlush = $true
$out.NewLine = [string][char]10
function Why($failed) { $failed.Exception.Message -replace '[\r\n]', ' ' }
try { $process = [Diagnostics.Process]::GetProcessById(NUMBER) } catch { $out.WriteLine('gone'); exit }
try {
    # Asked for first: all that follows is about this handle.
    $null = $process.Handle
    $started = ($process.StartTime.ToUniversalTime().Ticks - 621355968000000000) * 100
    $owner = ([wmi]'Win32_Process.Handle=''NUMBER''').GetOwnerSid().Sid
    # The whole name of each folder, and not the short one that Windows still gives them: C:\Users\RUNNER~1.
    $path = [IO.Path]::GetFullPath($process.MainModule.FileName)
    $out.WriteLine('{0} {1} {2} {3}', $process.SessionId, $started, $owner, $path)
    $said = ''
    try { $it = [Diagnostics.FileVersionInfo]::GetVersionInfo($path); $said = $it.OriginalFilename + '|' + $it.ProductName } catch { }
    $out.WriteLine(($said -replace '[\r\n]', ' '))
} catch {
    $what = 'refused'
    try { if ($process.HasExited) { $what = 'gone' } } catch { }
    $out.WriteLine($what)
    exit
}
$order = [string]$in.ReadLine()
if ($order -notmatch '^(end)?( out)? (.*)$') { exit }
$end = $matches[1]; $cut = $matches[2]; $tool = $matches[3]
if ($end) {
    try {
        $process.Kill()
        if ($process.WaitForExit(5000)) { $out.WriteLine('ended') } else { $out.WriteLine('refused it is still there after five seconds') }
    } catch {
        if ($process.HasExited) { $out.WriteLine('gone') } else { $out.WriteLine('refused ' + (Why $_)) }
    }
}
if (-not $cut) { exit }
# Only now: ending it comes first.
FIREWALL
try {
    if (ShutOut $path $tool) { $out.WriteLine('out') } else { $out.WriteLine('in the firewall of Windows is off') }
} catch { $out.WriteLine('in ' + (Why $_)) }

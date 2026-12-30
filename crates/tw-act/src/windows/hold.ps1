# Holds the process NUMBER, and says what it is on one line, then what its maker wrote in its program. The answer is one of two:
# - `end`, and `out` to shut its program out of the network, one or both, then the name of the tool that lets someone control this machine, if it is one;
# - `all`: a person named it, and what it started is ended with it. Each time, those found are said, and the answer has the places of those to end. The last answer
#   has the places of those whose program is to be shut out.
# Started by tw-act for each request. While it is held, its number cannot go to another process. No quote other than ' can be used here.
$ErrorActionPreference = 'Stop'
$in = [IO.StreamReader]::new([Console]::OpenStandardInput())
$out = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), [Text.UTF8Encoding]::new($false))
$out.AutoFlush = $true
$out.NewLine = [string][char]10
function Why($failed) { $failed.Exception.Message -replace '[\r\n]', ' ' }
function Facts($process, $path) {
    $started = ($process.StartTime.ToUniversalTime().Ticks - 621355968000000000) * 100
    $owner = ([wmi]('Win32_Process.Handle=''' + $process.Id + '''')).GetOwnerSid().Sid
    '{0} {1} {2} {3}' -f $process.SessionId, $started, $owner, $path
}
# The whole name of each folder, and not the short one that Windows still gives them: C:\Users\RUNNER~1.
function PathOf($process) { [IO.Path]::GetFullPath($process.MainModule.FileName) }
function End($process) {
    try {
        $process.Kill()
        if ($process.WaitForExit(5000)) { 'ended' } else { 'refused it is still there after five seconds' }
    } catch {
        if ($process.HasExited) { 'gone' } else { 'refused ' + (Why $_) }
    }
}
try { $process = [Diagnostics.Process]::GetProcessById(NUMBER) } catch { $out.WriteLine('gone'); exit }
try {
    # Asked for first: all that follows is about this handle.
    $null = $process.Handle
    $path = PathOf $process
    $out.WriteLine((Facts $process $path))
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
$paths = @($path); $tool = ''; $cut = $false; $named = $false
if ($order -eq 'all') {
    $named = $true
    $held = @($process)
    # When each one started: a number that was given again is that of another, which is younger than what the first one started.
    $since = @{ [int]NUMBER = $process.StartTime }
    $out.WriteLine((End $process))
    # Not Get-CimInstance: PowerShell can take half a minute to find where a command of a module is.
    $search = [Management.ManagementObjectSearcher]::new('SELECT Handle, ProcessId, ParentProcessId, CreationDate FROM Win32_Process')
    while ($true) {
        $first = $held.Count
        foreach ($one in $search.Get()) {
            $id = [int]$one['ProcessId']; $parent = [int]$one['ParentProcessId']
            if ($since.ContainsKey($id) -or -not $since.ContainsKey($parent) -or -not $one['CreationDate']) { continue }
            $born = [Management.ManagementDateTimeConverter]::ToDateTime($one['CreationDate'])
            if ($born -lt $since[$parent]) { continue }
            $since[$id] = $born
            try {
                $child = [Diagnostics.Process]::GetProcessById($id)
                $null = $child.Handle
                $where = PathOf $child
                $line = Facts $child $where
            } catch { continue }
            $held += $child; $paths += $where
            $out.WriteLine($line)
        }
        if ($held.Count -eq $first) { break }
        $out.WriteLine('and')
        $order = [string]$in.ReadLine()
        if ($order -eq 'enough') { break }
        foreach ($place in $order.Split(' ')) { if ($place) { $out.WriteLine((End $held[[int]$place])) } }
    }
    $out.WriteLine('no more')
    $places = [string]$in.ReadLine()
    if (-not $places) { exit }
    $all = $paths; $paths = @()
    foreach ($place in $places.Split(' ')) { if ($paths -notcontains $all[[int]$place]) { $paths += $all[[int]$place] } }
} else {
    if ($order -notmatch '^(end)?( out)? (.*)$') { exit }
    $end = $matches[1]; $cut = $matches[2]; $tool = $matches[3]
    if ($end) { $out.WriteLine((End $process)) }
    if (-not $cut) { exit }
}
# Only now: ending it comes first.
FIREWALL
try {
    $done = $true
    foreach ($one in $paths) { $done = (ShutOut $one $tool $named) -and $done }
    if ($done) { $out.WriteLine('out') } else { $out.WriteLine('in the firewall of Windows is off') }
} catch { $out.WriteLine('in ' + (Why $_)) }

# Holds the process NUMBER, says what it is on one line, then ends it if the answer is `end`, or `end out`: then, its program is shut out of the network too.
# Started by tw-act for each request. While it is held, its number cannot go to another process. No quote other than ' can be used here.
$ErrorActionPreference = 'Stop'
$in = [IO.StreamReader]::new([Console]::OpenStandardInput())
$out = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), [Text.UTF8Encoding]::new($false))
$out.AutoFlush = $true
$out.NewLine = [string][char]10
try { $process = [Diagnostics.Process]::GetProcessById(NUMBER) } catch { $out.WriteLine('gone'); exit }
try {
    # Asked for first: all that follows is about this handle.
    $null = $process.Handle
    $started = ($process.StartTime.ToUniversalTime().Ticks - 621355968000000000) * 100
    $owner = ([wmi]'Win32_Process.Handle=''NUMBER''').GetOwnerSid().Sid
    $path = $process.MainModule.FileName
    $out.WriteLine('{0} {1} {2} {3}', $process.SessionId, $started, $owner, $path)
} catch {
    $what = 'refused'
    try { if ($process.HasExited) { $what = 'gone' } } catch { }
    $out.WriteLine($what)
    exit
}
$order = $in.ReadLine()
if ($order -ne 'end' -and $order -ne 'end out') { exit }
try {
    $process.Kill()
    if ($process.WaitForExit(5000)) { $out.WriteLine('ended') } else { $out.WriteLine('refused') }
} catch {
    if ($process.HasExited) { $out.WriteLine('gone') } else { $out.WriteLine('refused') }
}
if ($order -eq 'end') { exit }
# Only now: ending it comes first.
FIREWALL
$done = $false
try { $done = ShutOut $path } catch { }
if ($done) { $out.WriteLine('out') } else { $out.WriteLine('in') }

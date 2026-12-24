# Holds the process NUMBER, says what it is on one line, then ends it if the answer is `end`. Started by tw-act for each request.
# While it is held, its number cannot go to another process. No quote other than ' can be used here.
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
    $out.WriteLine('{0} {1} {2} {3}', $process.SessionId, $started, $owner, $process.MainModule.FileName)
} catch {
    $what = 'refused'
    try { if ($process.HasExited) { $what = 'gone' } } catch { }
    $out.WriteLine($what)
    exit
}
if ($in.ReadLine() -ne 'end') { exit }
try {
    $process.Kill()
    if ($process.WaitForExit(5000)) { $out.WriteLine('ended') } else { $out.WriteLine('refused') }
} catch {
    if ($process.HasExited) { $out.WriteLine('gone') } else { $out.WriteLine('refused') }
}

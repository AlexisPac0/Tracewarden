$all=Get-CimInstance Win32_Process
function Up($p){ $n=@(); while($p){ $n+=$p.Name; $q=$p.ParentProcessId; $p=$all | ? ProcessId -eq $q | select -First 1; if($n.Count -gt 12){ break } }; $n -join ' < ' }
"this script: $(Up ($all | ? ProcessId -eq $PID))"
$all | ? Name -match 'Runner|provisioner|hosted-compute|WindowsTerminal|OpenConsole|conhost' | % { "  $($_.ProcessId) $(Up $_)" }
"WindowsTerminal: $(@(Get-Process WindowsTerminal -EA SilentlyContinue).Count), now stopped. No Tracewarden here."
Start-Sleep 20
Get-Process WindowsTerminal -EA SilentlyContinue | Stop-Process -Force
Start-Sleep 60; "still here a minute later"

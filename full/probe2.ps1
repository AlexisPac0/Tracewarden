# Which honest programs listen to the keyboard or read the clipboard, as Windows tells it. Nothing typed or copied is read.
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
"$((Get-CimInstance Win32_OperatingSystem).Caption) session $((Get-Process -Id $PID).SessionId)"
foreach($n in 'Microsoft-Windows-Graphics-Capture-Server','Microsoft-Windows-GraphicsCapture-API','Microsoft-Windows-Kernel-Clipboard'){ "== $n"; $p=Get-WinEvent -ListProvider $n; $p.Events | % { $f=try{([xml]$_.Template).template.data | % name}catch{}; "  $($_.Id) $($_.Task.Name) $($_.Keywords.Name -join '+') $($_.LogLink.LogName): $($f -join ', ') | $($_.Description)" } }
$etl='C:\tw\p.etl'; mkdir C:\tw -Force | Out-Null
# By SYSTEM, in its own session, as the service would.
'logman start twprobe -p "{8c416c79-d49b-4f01-a467-e56d3aa8234c}" 0x80000000400 4 -o C:\tw\p.etl -ets -bs 8 -nb 4 16 -ft 1 -mode 0x1 > C:\tw\start.txt 2>&1' | sc C:\tw\s.cmd -Encoding ascii
schtasks /create /tn twprobe /tr C:\tw\s.cmd /sc once /st 00:00 /ru SYSTEM /f | Out-Null; schtasks /run /tn twprobe | Out-Null; Start-Sleep 4; gc C:\tw\start.txt | select -Last 2
$names=@{}; function Snap { Get-CimInstance Win32_Process | % { $names["$($_.ProcessId)"]=$_.ExecutablePath } }; Snap
$list='powertoys','obs-studio','discord','sharex','greenshot','keepassxc','ditto','vscode','notepadplusplus','autohotkey','spotify','steam-client','flameshot','telegram','signal','zoom','vlc','putty','teamviewer'
if($env:PROCESSOR_ARCHITECTURE -eq 'ARM64'){ $list='powertoys','sharex','keepassxc','ditto','vscode','notepadplusplus','autohotkey','greenshot' }
foreach($n in $list){ $t=Get-Date; choco install $n -y --no-progress --ignore-checksums --limit-output 2>&1 | Out-Null; "  $n code $LASTEXITCODE $([int]((Get-Date)-$t).TotalSeconds) s"; Snap }
$found=@(gci 'C:\Program Files','C:\Program Files (x86)',"$env:LOCALAPPDATA","$env:APPDATA" -Recurse -Depth 5 -Include PowerToys.exe,obs64.exe,Discord.exe,ShareX.exe,Greenshot.exe,KeePassXC.exe,Ditto.exe,Code.exe,notepad++.exe,AutoHotkey64.exe,Spotify.exe,Steam.exe,flameshot.exe,Telegram.exe,Signal.exe,Zoom.exe,vlc.exe,putty.exe,TeamViewer.exe -EA SilentlyContinue | % FullName | sort -Unique); "found:"; $found | % { "  $_" }
"#Requires AutoHotkey v2`n~Shift::return`nPersistent" | sc C:\tw\k.ahk
foreach($e in $found){ try { if($e -like '*AutoHotkey*'){ Start-Process $e C:\tw\k.ahk } else { Start-Process $e -WorkingDirectory (Split-Path $e) } } catch { "no $e" }; Start-Sleep 3; Snap }
foreach($e in 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe','C:\Program Files\Google\Chrome\Application\chrome.exe','C:\Program Files\Mozilla Firefox\firefox.exe','notepad.exe'){ Start-Process $e }; Start-Sleep 15; Snap
Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing
1..12 | % { Set-Clipboard "text number $_"; Start-Sleep 2 }; Snap
[Windows.Forms.SendKeys]::SendWait('abc'); Start-Sleep 20; Snap
Measure-Command { $script:n=@(Get-WinEvent -FilterHashtable @{Path=$etl;Id=1001,1002,1003,463} -Oldest -EA SilentlyContinue).Count } | % { "live: $n events in $([int]$_.TotalMilliseconds) ms, file $((gi $etl).Length)" }
$r=[Diagnostics.Eventing.Reader.EventLogReader]::new([Diagnostics.Eventing.Reader.EventLogQuery]::new($etl,'FilePath','*[System[(EventID=1001 or EventID=1002 or EventID=1003 or EventID=463)]]')); $c=0; while($null -ne ($e=$r.ReadEvent())){ $c++ }; "reader: $c"
logman stop twprobe -ets | select -Last 1; "size $((gi $etl).Length)"
$all=@(Get-WinEvent -Path $etl -Oldest -EA SilentlyContinue); "events $($all.Count): $(($all | group Id | % { "$($_.Name)=$($_.Count)" }) -join ' ')"
$seen=@{}; foreach($e in $all){ if($e.Id -eq 1000 -or $e.Id -lt 400){continue}; $x=[xml]$e.ToXml(); $d=@{}; $x.Event.EventData.Data | % { $d[$_.Name]=$_.'#text' }; if(-not $d.Count){ $x.Event.UserData.FirstChild.ChildNodes | % { $d[$_.LocalName]=$_.'#text' } }
 $w=switch($e.Id){ 463 {"clipboard by $($d.CallerPid)"} 1001 {"raw page $($d.UsagePage) usage $($d.Usage) flags $($d.Flags) of $($d.ProcessId)"} 1002 {"hook $($d.FilterType)"} 1003 {"async of $($d.PID)"} }
 $id=switch($e.Id){ 463 {$d.CallerPid} 1001 {$d.ProcessId} 1003 {$d.PID} default {"$($e.ProcessId)"} }; $k="$($e.Id) $($names["$id"]) $($w -replace ' (of|by) \d+','')"; if($e.Id -eq 1003){ $k+=" since $($d.MsSinceLastKeyEvent) calls $($d.BackgroundCallCount)" }; $seen[$k]++ }
$seen.GetEnumerator() | sort Name | % { "  $($_.Value)x $($_.Name)" } | select -First 150

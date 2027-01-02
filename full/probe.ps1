# What Windows says by itself of who listens to the keyboard. Nothing typed is read or kept: the hook below only passes on.
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$o=Get-CimInstance Win32_OperatingSystem; "$($o.Caption) $($o.BuildNumber) session $((Get-Process -Id $PID).SessionId)"
$p=Get-WinEvent -ListProvider Microsoft-Windows-Win32k; "== channels"; $p.LogLinks | % { "  $($_.LogName) $($_.DisplayName)" }
"== keywords"; $p.Keywords | % { "  0x{0:x} {1}" -f $_.Value,$_.Name }
"== events that may help"; $p.Events | ? { $_.Id -ge 1000 -or $_.Template -match 'Clip|Capture|Blt|Hook|Raw|AsyncKey|Screen' } | % { $e=$_; $f=([xml]$e.Template).template.data | % { "$($_.name):$($_.inType -replace 'win:','')" }; "  $($e.Id) v$($e.Version) level $($e.Level.Value) channel $($e.LogLink.LogName) keywords $(($e.Keywords|%{'0x{0:x}' -f $_.Value}) -join '+') $($e.Task.Name): $($f -join ', ')" }
"== other providers"; Get-WinEvent -ListProvider * -EA SilentlyContinue | ? Name -match 'Graphics.?Capture|Clipboard|InputSwitch|ScreenCapture|PrivacyAuditing|CapabilityAccess' | % { "  $($_.Name): $(($_.LogLinks.LogName) -join ', ') [$($_.Events.Count)]" }
"== consent store"; foreach($h in 'HKCU:','HKLM:'){ gci "$h\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore" -EA SilentlyContinue | % { "  $h $($_.PSChildName) $((gci "$($_.PSPath)\NonPackaged" -EA SilentlyContinue | % PSChildName) -join ' ; ')" } }
"== cmdlets"; Get-Command *EtwTrace* | % Name
$etl='C:\tw-probe.etl'; logman start twprobe -p '{8c416c79-d49b-4f01-a467-e56d3aa8234c}' 0x1400 4 -o $etl -ets -bs 64 -nb 4 16 -ft 1 | select -Last 1; Start-Sleep 2
Add-Type @'
using System; using System.Runtime.InteropServices; using System.Windows.Forms;
public class Pass { delegate IntPtr Proc(int c, IntPtr w, IntPtr l); static Proc keep=(c,w,l)=>CallNextHookEx(IntPtr.Zero,c,w,l);
[DllImport("user32.dll",SetLastError=true)] static extern IntPtr SetWindowsHookEx(int i, Proc p, IntPtr m, uint t);
[DllImport("user32.dll")] static extern bool UnhookWindowsHookEx(IntPtr h); [DllImport("user32.dll")] static extern IntPtr CallNextHookEx(IntPtr h,int c,IntPtr w,IntPtr l);
[DllImport("kernel32.dll")] static extern IntPtr GetModuleHandle(string n);
public static string Run(int kind,int ms){ var h=SetWindowsHookEx(kind,keep,GetModuleHandle(null),0); var e=Marshal.GetLastWin32Error(); var t=DateTime.Now; while((DateTime.Now-t).TotalMilliseconds<ms) Application.DoEvents(); UnhookWindowsHookEx(h); return h+" "+e; } }
'@ -ReferencedAssemblies System.Windows.Forms
"me $PID"; "keyboard hook: $([Pass]::Run(13,800))"; "mouse hook: $([Pass]::Run(14,800))"
choco install autohotkey.portable -y --no-progress 2>&1 | select -Last 2
$ahk=(gci C:\ProgramData\chocolatey -Recurse -Include AutoHotkey*.exe,autohotkey*.exe -EA SilentlyContinue | % FullName); "ahk: $($ahk -join ' ; ')"
"#Requires AutoHotkey v2`n~Shift::return`nPersistent" | sc C:\k.ahk; $a=($ahk | ? { $_ -match 'AutoHotkey64|AutoHotkey32|autohotkey\.exe' } | select -First 1); if($a){ $x=Start-Process $a C:\k.ahk -PassThru; "ahk pid $($x.Id)" }
$started=@(); foreach($e in 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe','C:\Program Files\Google\Chrome\Application\chrome.exe','C:\Program Files\Mozilla Firefox\firefox.exe','notepad.exe','C:\Windows\explorer.exe','C:\Program Files\Git\git-bash.exe','taskmgr.exe','mspaint.exe','C:\Windows\System32\osk.exe','snippingtool.exe'){ try{ $s=Start-Process $e -PassThru -EA Stop; $started+="$($s.Id) $e" }catch{ "no $e" } }; Start-Sleep 25; "started: $($started -join ' ; ')"
$names=@{}; Get-CimInstance Win32_Process | % { $names[[int]$_.ProcessId]=$_.ExecutablePath }
"== reading while it goes on"; Get-EtwTraceSession -Name twprobe -EA SilentlyContinue | fl Name,LogFileMode,LocalFilePath | Out-String | % Trim; logman update twprobe -ets -fd 2>&1 | select -Last 1
try { $n=@(Get-WinEvent -Path $etl -Oldest -EA Stop).Count; "live: $n events" } catch { "live: $_" }
logman stop twprobe -ets | select -Last 1; "size $((gi $etl).Length)"
$all=@(Get-WinEvent -Path $etl -Oldest -EA SilentlyContinue); "events $($all.Count)"; $all | group Id | % { "  $($_.Name): $($_.Count)" }
$seen=@{}; foreach($e in $all){ if($e.Id -lt 1000){continue}; $x=[xml]$e.ToXml(); $d=($x.Event.EventData.Data | % { "$($_.Name)=$($_.'#text')" }) -join ' '; $who="$($e.ProcessId) $($names[[int]$e.ProcessId])"; $k="$($e.Id) $who $($d -replace 'MsSince\S+|Count=\S+|StartAddress\S+|=0x\w{6,}','')"; if(-not $seen[$k]){ $seen[$k]=1; if($seen.Count -le 90){ "  $($e.Id) $who | $($d.Substring(0,[Math]::Min(420,$d.Length)))" } } }

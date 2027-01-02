# Whether Windows says that a program asks about a key again and again while others are typed. Only Shift is looked at, and nothing is kept.
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
"$((Get-CimInstance Win32_OperatingSystem).Caption)"; $d='C:\tw'; mkdir $d -Force | Out-Null
$p=Get-WinEvent -ListProvider Microsoft-Windows-Win32k; $p.Events | ? { $_.Id -in 1001,1002,1003,1004,1005 } | % { "$($_.Id) v$($_.Version) level $($_.Level.Value) keywords 0x$('{0:x}' -f ($_.Keywords.Value | select -First 1)): $((([xml]$_.Template).template.data.name) -join ', ')" }
"{8c416c79-d49b-4f01-a467-e56d3aa8234c} 0xC0000000400 5" | sc "$d\providers" -Encoding ascii
logman create trace tw-p4 -o "$d\p4.etl" -ets -bs 4 -nb 4 16 -ft 2 -pf "$d\providers" | Out-Null
"using System.Runtime.InteropServices; public class K { [DllImport(`"user32.dll`")] public static extern short GetAsyncKeyState(int k); [DllImport(`"user32.dll`")] public static extern void keybd_event(byte k, byte s, uint f, System.UIntPtr e); }" | sc "$d\K.cs"
'Add-Type -Path C:\tw\K.cs; $t=Get-Date; $n=0; while(((Get-Date)-$t).TotalSeconds -lt 25){ $null=[K]::GetAsyncKeyState(16); $n++; Start-Sleep -Milliseconds 5 }; "$PID asked $n times"' | sc "$d\k.ps1"
Start-Process notepad; Start-Sleep 4
$j=Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',"$d\k.ps1" -PassThru; "asks: $($j.Id)"; Start-Sleep 5
Add-Type -Path "$d\K.cs"; 1..60 | % { [K]::keybd_event(65,0,0,[UIntPtr]::Zero); [K]::keybd_event(65,0,2,[UIntPtr]::Zero); Start-Sleep -Milliseconds 200 }
"typed 60 keys"; Start-Sleep 12; logman stop tw-p4 -ets | Out-Null
$q=[Diagnostics.Eventing.Reader.EventLogQuery]::new("$d\p4.etl",'FilePath','*'); $r=[Diagnostics.Eventing.Reader.EventLogReader]::new($q); $all=@{}; $shown=0
while($null -ne ($e=$r.ReadEvent())){ $k="$($e.Id) pid $($e.ProcessId)"; $all[$k]++; if($e.Id -eq 1003 -and $shown++ -lt 20){ "{0:HH:mm:ss.fff} 1003 {1}" -f $e.TimeCreated,(($e.Properties | % { $_.Value }) -join ' ') } }
$all.GetEnumerator() | sort Name | % { "$($_.Name): $($_.Value)" }

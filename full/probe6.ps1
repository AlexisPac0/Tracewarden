# As probe5, with F13, a key that no keyboard has and that we press ourselves. Nothing is kept.
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
"$((Get-CimInstance Win32_OperatingSystem).Caption)"; $d='C:\tw'; mkdir $d -Force | Out-Null
"{8c416c79-d49b-4f01-a467-e56d3aa8234c} 0xC0000000400 5" | sc "$d\providers" -Encoding ascii
logman create trace tw-p5 -o "$d\p5.etl" -ets -bs 4 -nb 4 16 -ft 2 -pf "$d\providers" | Out-Null
"using System.Runtime.InteropServices; public class K { [DllImport(`"user32.dll`")] public static extern short GetAsyncKeyState(int k); [DllImport(`"user32.dll`")] public static extern void keybd_event(byte k, byte s, uint f, System.UIntPtr e); }" | sc "$d\K.cs"
'Add-Type -Path C:\tw\K.cs; $t=Get-Date; $n=0; while(((Get-Date)-$t).TotalSeconds -lt 30){ $null=[K]::GetAsyncKeyState(0x7C); $n++; Start-Sleep -Milliseconds 5 }; $PID.ToString() + " asked $n times" | sc C:\tw\asked.txt' | sc "$d\k.ps1"
"import ctypes, os, time`nu = ctypes.windll.user32; end = time.time() + 30; n = 0`nwhile time.time() < end:`n    u.GetAsyncKeyState(0x7C); n += 1; time.sleep(0.005)`nopen(r'C:\tw\asked2.txt', 'w').write(f'{os.getpid()} asked {n} times')" | sc "$d\k.py"
Start-Process notepad; Start-Sleep 4
$j=Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',"$d\k.ps1" -WindowStyle Hidden -PassThru
$h=Start-Process python -ArgumentList "$d\k.py" -WindowStyle Hidden -PassThru; "asks: $($j.Id) and python $($h.Id)"; Start-Sleep 6
Start-Process notepad; Start-Sleep 3
$names=@{}; Get-Process | % { $names[$_.Id]=$_.Name + ' ' + $_.MainWindowTitle }
Add-Type -Path "$d\K.cs"; 1..30 | % { [K]::keybd_event(0x7C,0,0,[UIntPtr]::Zero); [K]::keybd_event(0x7C,0,2,[UIntPtr]::Zero); Start-Sleep -Milliseconds 300 }
"typed"; Start-Sleep 20; gc "$d\asked.txt","$d\asked2.txt"; logman stop tw-p5 -ets | Out-Null
$q=[Diagnostics.Eventing.Reader.EventLogQuery]::new("$d\p5.etl",'FilePath','*'); $r=[Diagnostics.Eventing.Reader.EventLogReader]::new($q); $all=@{}
while($null -ne ($e=$r.ReadEvent())){ $v=@($e.Properties | % { $_.Value }); $k="$($e.Id) from $($e.ProcessId)"; if($e.Id -eq 1003){ $k+=" about $($v[0]) $($names[[int]$v[0]])" }; $all[$k]++ }
$all.GetEnumerator() | sort Name | % { "= $($_.Name): $($_.Value)" }
Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=[Windows.Forms.Screen]::PrimaryScreen.Bounds; "screen $($b.Width)x$($b.Height), session $((Get-Process -Id $PID).SessionId)"

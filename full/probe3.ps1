# Checks what Windows says while programs listen, with the reading that Tracewarden would do. Nothing typed, copied or seen is kept.
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
"$((Get-CimInstance Win32_OperatingSystem).Caption)"
$p=Get-WinEvent -ListProvider Microsoft-Windows-Win32k; "== clipboard events"; $p.Events | ? { $_.Keywords.Value -contains 0x40000000000 -or $_.Keywords.Value -contains 0x80000000000 } | % { "  $($_.Id) $($_.Task.Name): $((([xml]$_.Template).template.data.name) -join ', ')" }
$d='C:\tw'; mkdir $d -Force | Out-Null
"{8c416c79-d49b-4f01-a467-e56d3aa8234c} 0xC0000000400 4`r`nMicrosoft-Windows-Graphics-Capture-Server 0xffffffffffffffff 5" | sc "$d\providers" -Encoding ascii
@'
$out=[IO.StreamWriter]::new('C:\tw\out.txt'); $out.AutoFlush=$true
function Logman($a){ $i=[Diagnostics.ProcessStartInfo]::new('C:\Windows\System32\logman.exe',$a); $i.UseShellExecute=$false; $i.CreateNoWindow=$true; $i.RedirectStandardOutput=$true; $q=[Diagnostics.Process]::Start($i); $t=$q.StandardOutput.ReadToEnd(); $q.WaitForExit(); $out.WriteLine('logman {0}: {1} {2}',$a,$q.ExitCode,($t -replace '\s+',' ').Trim()) }
$n=0; function Open-Trace { $script:n=1-$script:n; $script:file='C:\tw\'+$n+'.etl'; Logman ('stop tw-probe-'+$n+' -ets'); if([IO.File]::Exists($file)){[IO.File]::Delete($file)}; Logman ('create trace tw-probe-'+$n+' -o '+$file+' -ets -bs 4 -nb 4 16 -ft 2 -pf C:\tw\providers'); $script:done=0; $script:size=0 }
function Read-Trace($path){ $c=0; $q=[Diagnostics.Eventing.Reader.EventLogQuery]::new($path,'FilePath','*[System[EventID=1 or EventID=2 or EventID=463 or EventID=464 or EventID=459 or EventID=460 or EventID=1001 or EventID=1002 or EventID=1003]]'); $r=[Diagnostics.Eventing.Reader.EventLogReader]::new($q)
  try { while($null -ne ($e=$r.ReadEvent())){ $c++; if($c -gt $done){ $script:done=$c; $v=@($e.Properties | % { $_.Value }); if($e.Id -eq 1002 -and $v[0] -ne 13){continue}; $out.WriteLine('{0:HH:mm:ss.fff} {1} {2} pid {3}: {4}',$e.TimeCreated,$e.ProviderName,$e.Id,$e.ProcessId,($v -join ' ')) } } } finally { $r.Dispose() } }
Open-Trace; $clock=[Diagnostics.Stopwatch]::StartNew(); $spent=0; $looks=0
while(-not [IO.File]::Exists('C:\tw\stop')){ [Threading.Thread]::Sleep(2000); $s=0; try{ $f=[IO.File]::Open($file,'Open','Read','ReadWrite, Delete'); $s=$f.Length; $f.Dispose() }catch{ $out.WriteLine('size: '+$_) }
 if($s -ne $size){ $w=[Diagnostics.Stopwatch]::StartNew(); try{ Read-Trace $file }catch{ $out.WriteLine('read: '+$_) }; $spent+=$w.ElapsedMilliseconds; $looks++; $script:size=$s }
 if($s -gt 400000){ $old=$file; $o=$n; Open-Trace; $keep=$done; $out.WriteLine('turned at '+$s); Logman ('stop tw-probe-'+$o+' -ets') } }
$out.WriteLine('looks {0}, {1} ms of work in {2} s, processor {3:n1} s, last size {4}',$looks,$spent,[int]$clock.Elapsed.TotalSeconds,[Diagnostics.Process]::GetCurrentProcess().TotalProcessorTime.TotalSeconds,$size); Logman ('stop tw-probe-'+$n+' -ets'); $out.Close()
'@ | sc "$d\reader.ps1" -Encoding ascii
Start-Process notepad
"powershell -NoProfile -ExecutionPolicy Bypass -File $d\reader.ps1 > $d\err.txt 2>&1" | sc "$d\r.cmd" -Encoding ascii
schtasks /create /tn twprobe /tr "$d\r.cmd" /sc once /st 00:00 /ru SYSTEM /f 2>&1 | Out-Null; schtasks /run /tn twprobe | Out-Null
choco install ffmpeg -y --no-progress --limit-output 2>&1 | Out-Null; $ff=(gci C:\ProgramData\chocolatey\bin\ffmpeg.exe -EA SilentlyContinue).FullName; if(-not $ff){ $ff=(Get-Command ffmpeg -EA SilentlyContinue).Source }; "ffmpeg $ff $((& $ff -version 2>$null | select -First 1))"; $env:Path="C:\ProgramData\chocolatey\bin;$env:Path"
function Step($what,[scriptblock]$do){ "{0:HH:mm:ss.fff} $what" -f (Get-Date); $r=(& $do 2>&1 | Out-String).Trim() -replace '\s+',' '; if($r){ "      $($r.Substring([Math]::Max(0,$r.Length-260)))" }; Start-Sleep 4 }
function Try-Capture($what,$a){ Step $what { & $ff -hide_banner -loglevel verbose @a -t 4 -f null - 2>&1 | % { "$_" } | sls 'gfx|dda|dxgi|d3d11|rror|frame=' | select -Last 14 | % { "$_`n" }; "code $LASTEXITCODE" } }
(& $ff -hide_banner -h filter=gfxcapture 2>&1 | select -First 30) -join "`n"
Try-Capture 'graphics capture, plain' @('-filter_complex','gfxcapture=monitor_idx=0,hwdownload,format=bgra[o]','-map','[o]')
Try-Capture 'graphics capture, of a window' @('-filter_complex','gfxcapture=window_exe=notepad.exe,hwdownload,format=bgra[o]','-map','[o]')
Try-Capture 'duplication, plain' @('-f','lavfi','-i','ddagrab=output_idx=0,hwdownload,format=bgra')
"== python"; python -m pip install -q windows-capture 2>&1 | select -Last 2
@"
import time
from windows_capture import WindowsCapture
c = WindowsCapture(cursor_capture=None, draw_border=None, monitor_index=1, window_name=None)
n = [0]
@c.event
def on_frame_arrived(frame, control):
    n[0] += 1
    if n[0] > 5: control.stop()
@c.event
def on_closed(): print('closed')
c.start_free_threaded(); time.sleep(6); print('frames', n[0])
"@ | sc "$d\wc.py" -Encoding ascii
Step 'graphics capture, python' { python "$d\wc.py" }
"using System.Runtime.InteropServices; public class K { [DllImport(`"user32.dll`")] public static extern short GetAsyncKeyState(int k); }" | sc "$d\K.cs"
'Add-Type -Path C:\tw\K.cs; $t=Get-Date; $n=0; while(((Get-Date)-$t).TotalSeconds -lt 20){ $null=[K]::GetAsyncKeyState(16); $n++; Start-Sleep -Milliseconds 10 }; "$PID asked $n times"' | sc "$d\k.ps1"
Step 'looks at one key, Shift, for 20 s' { powershell -NoProfile -ExecutionPolicy Bypass -File "$d\k.ps1" }
Step 'copies three times, two seconds apart' { 1..3 | % { "copied $_" | clip.exe; Start-Sleep 2 } }
'x' | sc "$d\stop"; Start-Sleep 8; "== reader"; gc "$d\err.txt"; $l=gc "$d\out.txt"; "$($l.Count) lines"; $l | select -First 170 | % { $_.Substring(0,[Math]::Min(230,$_.Length)) }; $l | select -Last 3

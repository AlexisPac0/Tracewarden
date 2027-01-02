param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $data='C:\ProgramData\Tracewarden'; $d='C:\tw'; mkdir $d -Force | Out-Null
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
function Shot($n){ try { $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=[Drawing.Bitmap]::new($s.Width,$s.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $j=[IO.MemoryStream]::new(); $b.Save($j,[Drawing.Imaging.ImageFormat]::Jpeg); "PIC $n $([Convert]::ToBase64String($j.ToArray()))" } catch { "no shot: $_" } }
function Get-Now { (& $cli status --json 2>$null) -join "`n" | ConvertFrom-Json }
function Get-Count($rule){ $one=(Get-Now).rules.rules | ? id -eq $rule; if($one){ [int]($one.alerts+$one.held_back) } else { 0 } }
function All { (15..18 | % { "0$_=$(Get-Count "TW-PHY-0$_")" }) -join ' ' }
function Try-It($rule,$what,[scriptblock]$do,$most=40){ $before=Get-Count $rule; $t=Get-Date; $said=(& $do 2>&1 | Out-String); while(((Get-Date)-$t).TotalSeconds -lt $most){ if((Get-Count $rule) -gt $before){ "OK    $rule  {0,5:n1} s  $what" -f ((Get-Date)-$t).TotalSeconds; return }; Start-Sleep -Milliseconds 500 }; "MISS  $rule  $what  [$($said.Trim() -replace '\s+',' ' | % { $_.Substring(0,[Math]::Min(200,$_.Length)) })]" }
function Quiet($what,[scriptblock]$do,$wait=12){ $b=All; $o=(& $do 2>&1 | Out-String); Start-Sleep $wait; $n=All; "$(if($b -eq $n){'quiet'}else{"ALERT $b -> $n"})  $what  [$(($o.Trim() -replace '\s+',' ' | % { $_.Substring(0,[Math]::Min(60,$_.Length)) }))]" }
function Latest { (Get-Now).alerts.latest | % { $v=@($_.key)+@($_.values) | % { if($_.value.text){$_.value.text}elseif($_.value.ip){$_.value.ip}elseif($null -ne $_.value.integer){$_.value.integer} }; "  $(([string]$_.time).Substring(0,19)) $($_.severity) $($_.feature) $($_.title) | $($v -join ', ')" } }
function Tree { $all=Get-CimInstance Win32_Process; $s=$all | ? Name -eq tw-sensor.exe; $k=$all | ? { $_.ParentProcessId -eq $s.ProcessId }; foreach($x in @($s)+@($k)){ $p=Get-Process -Id $x.ProcessId; '  {0} {1:n1} s, {2:n0} MB' -f $x.Name,$p.TotalProcessorTime.TotalSeconds,($p.WorkingSet64/1MB) } }
function Heard { $f=gci "$data\state\journal" -File -Recurse -EA SilentlyContinue; $all=foreach($x in $f){ $h=[IO.File]::Open($x.FullName,'Open','Read','ReadWrite, Delete'); $t=[IO.StreamReader]::new($h,[Text.Encoding]::ASCII).ReadToEnd(); $h.Dispose(); [regex]::Matches($t,'"exe":"([^"]*)"[^{}]*},"target":{"path":"(keyboard|screen|clipboard)"') | % { $_.Groups[2].Value + ' ' + $_.Groups[1].Value } }; $all | group | % { "  $($_.Count) $($_.Name)" } }
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3; Start-Sleep 25
gc "$data\sensor-state\tw-sensor.log" | sls 'listens|started' | % { $_.Line }; logman query -ets | sls Tracewarden; gci "$data\sensor-state" | % { "  $($_.Name) $($_.Length)" }; Tree
# What the trials do: a hook that passes each key on and looks at none, the clipboard whose text is thrown away, and a picture that is too.
@'
using System; using System.Runtime.InteropServices; using System.Windows.Forms;
public class T {
  delegate IntPtr Proc(int code, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] static extern IntPtr SetWindowsHookEx(int id, Proc p, IntPtr mod, uint thread);
  [DllImport("user32.dll")] static extern IntPtr CallNextHookEx(IntPtr h, int code, IntPtr w, IntPtr l);
  [DllImport("kernel32.dll")] static extern IntPtr GetModuleHandle(string n);
  [DllImport("user32.dll")] static extern bool RegisterRawInputDevices(Raw[] r, uint n, uint size);
  [DllImport("user32.dll")] static extern bool AddClipboardFormatListener(IntPtr h);
  [StructLayout(LayoutKind.Sequential)] struct Raw { public ushort page, usage; public uint flags; public IntPtr window; }
  static Proc passes = (code, w, l) => CallNextHookEx(IntPtr.Zero, code, w, l);
  class Win : Form { protected override void WndProc(ref Message m) { if (m.Msg == 0x31D) { Clipboard.ContainsText(); try { Clipboard.GetText(); } catch { } } base.WndProc(ref m); } }
  [STAThread] public static void Main(string[] a) {
    var form = new Win(); var h = form.Handle; var stop = new Timer { Interval = int.Parse(a[1]) * 1000 }; stop.Tick += (s, e) => Application.Exit(); stop.Start();
    if (a[0] == "hook") Console.WriteLine("hook " + (SetWindowsHookEx(13, passes, GetModuleHandle(null), 0) != IntPtr.Zero));
    if (a[0] == "raw") Console.WriteLine("raw " + RegisterRawInputDevices(new[] { new Raw { page = 1, usage = 6, flags = 0x100, window = h } }, 1, (uint)Marshal.SizeOf(typeof(Raw))));
    if (a[0] == "front") Console.WriteLine("front " + RegisterRawInputDevices(new[] { new Raw { page = 1, usage = 6, flags = 0, window = h } }, 1, (uint)Marshal.SizeOf(typeof(Raw))));
    if (a[0] == "mouse") Console.WriteLine("mouse " + RegisterRawInputDevices(new[] { new Raw { page = 1, usage = 2, flags = 0x100, window = h } }, 1, (uint)Marshal.SizeOf(typeof(Raw))));
    if (a[0] == "copies") Console.WriteLine("copies " + AddClipboardFormatListener(h));
    Application.Run();
  }
}
'@ | sc "$d\t.cs"; $csc="$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"; if(-not (Test-Path $csc)){ $csc="$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe" }
foreach($n in 'hooks','raws','fronts','mice','copies','pastes','lives'){ & $csc /nologo /r:System.Windows.Forms.dll "/out:$d\$n.exe" "$d\t.cs" | select -Last 2 }
function Copies($n){ 1..$n | % { [Windows.Forms.Clipboard]::SetText("copy $_ $(Get-Random)"); Start-Sleep -Milliseconds 1500 } }
"== honest use, before: $(All)"; Heard
Quiet 'a program that listens when it is in front' { & "$d\fronts.exe" front 3 }
Quiet 'a program that follows the mouse' { & "$d\mice.exe" mouse 3 }
Quiet 'ten copies, and nobody waits for them' { Copies 10 }
Quiet 'three copies, each pasted by PowerShell two seconds later' { 1..3 | % { [Windows.Forms.Clipboard]::SetText("paste $_"); Start-Sleep 2; powershell -NoProfile -Command 'Get-Clipboard' } }
Quiet 'the keyboard on the screen' { $p=Start-Process osk -PassThru; Start-Sleep 5; $p | Stop-Process -Force -EA SilentlyContinue; Get-Process osk -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue }
Quiet 'notepad, explorer, settings, calculator' { Start-Process notepad; Start-Process explorer; Start-Process ms-settings:; Start-Process calc; Start-Sleep 12 }
Quiet 'Edge, and Chrome' { foreach($b in 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe','C:\Program Files\Google\Chrome\Application\chrome.exe'){ if(Test-Path $b){ Start-Process $b '--no-first-run','https://www.wikipedia.org'; Start-Sleep 10 } }; Get-Process msedge,chrome -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue }
choco install powertoys autohotkey ditto -y --no-progress --limit-output 2>&1 | select -Last 3 | % { "  $_" }
Quiet 'AutoHotkey, Ditto and PowerToys, installed' { '#Requires AutoHotkey v2.0
#k::return
~a::return
Sleep 6000
ExitApp' | sc "$d\k.ahk"; $k=gci 'C:\Program Files\AutoHotkey' -Recurse -Filter AutoHotkey64.exe | select -First 1; if($k){ Start-Process $k.FullName "$d\k.ahk" }; $t=gci 'C:\Program Files\Ditto*','C:\Program Files (x86)\Ditto*' -Recurse -Filter Ditto.exe -EA SilentlyContinue | select -First 1; if($t){ Start-Process $t.FullName }; $o=gci 'C:\Program Files\PowerToys\PowerToys.exe',"$env:LOCALAPPDATA\PowerToys\PowerToys.exe" -EA SilentlyContinue | select -First 1; if($o){ Start-Process $o.FullName }; Start-Sleep 15; Copies 7; "$($k.Name) $($t.Name) $($o.FullName)" }
Heard; Latest; Tree
"== trials"
Try-It TW-PHY-015 'a hook that passes the keys on' { & "$d\hooks.exe" hook 5 }
Try-It TW-PHY-015 'the keyboard by its other way, in the background' { & "$d\raws.exe" raw 5 }
Try-It TW-PHY-015 'it is gone after a second' { Copy-Item "$d\hooks.exe" "$d\short.exe"; & "$d\short.exe" hook 1 }
Try-It TW-PHY-017 'a program that waits for each copy' { $p=Start-Process "$d\copies.exe" 'copies','20' -PassThru -WindowStyle Hidden; Start-Sleep 2; Copies 6 }
python -m pip install -q windows-capture 2>&1 | select -Last 1
@"
import time
from windows_capture import WindowsCapture
c = WindowsCapture(cursor_capture=None, draw_border=None, monitor_index=1, window_name=None)
@c.event
def on_frame_arrived(frame, control): control.stop()
@c.event
def on_closed(): pass
c.start_free_threaded(); time.sleep(3)
"@ | sc "$d\wc.py" -Encoding ascii
$py=(python -c 'import sys;print(sys.executable)'); "python is $py"; $home2=Split-Path $py
Try-It TW-PHY-016 'a script takes the screen, from the folder of a user' { $u="$env:LOCALAPPDATA\Programs\MyPython"; Copy-Item $home2 $u -Recurse -Force; & "$u\python.exe" "$d\wc.py" }
Try-It TW-PHY-018 'the same, installed for everyone' { $u='C:\Program Files\MyPython'; Copy-Item $home2 $u -Recurse -Force; & "$u\python.exe" "$d\wc.py" }
"== nothing must be said"
"[input]`nallow = ['C:\tw\lives.exe']" | sc -Encoding ascii "$data\config.toml"; Restart-Service TracewardenCore; Start-Sleep 12
mkdir 'C:\Games\Mine' -Force | Out-Null; Copy-Item "$d\hooks.exe" 'C:\Games\Mine\game.exe'; Quiet 'a game that keeps the Windows key' { & 'C:\Games\Mine\game.exe' hook 4 }
Quiet 'allowed by the owner' { & "$d\lives.exe" hook 4 }
"== someone ends the trace, then the sensor is killed"
logman stop TracewardenTrace0 -ets | Out-Null; logman stop TracewardenTrace1 -ets | Out-Null; $t=Get-Date; while(((Get-Date)-$t).TotalSeconds -lt 150 -and -not (logman query -ets | sls Tracewarden)){ Start-Sleep 2 }; "back after $([int]((Get-Date)-$t).TotalSeconds) s"; gc "$data\sensor-state\tw-sensor.log" | sls 'listens' | select -Last 3 | % { $_.Line }
Try-It TW-PHY-015 'a hook, after that' { Copy-Item "$d\hooks.exe" "$d\again.exe"; & "$d\again.exe" hook 5 }
Get-Process tw-sensor | Stop-Process -Force; Start-Sleep 25; logman query -ets | sls Tracewarden; gci "$data\sensor-state" -Filter trace* | % { "  $($_.Name) $($_.Length)" }
Try-It TW-PHY-015 'a hook, after the sensor came back' { Copy-Item "$d\hooks.exe" "$d\after.exe"; & "$d\after.exe" hook 5 }
Heard; Latest
$a=Start-Process "$program\tracewarden-app.exe" -PassThru; Start-Sleep 12; Shot 90-app; $a | Stop-Process -Force -EA SilentlyContinue
Stop-Service TracewardenSensor; Start-Sleep 2; "stopped: $(logman query -ets | sls Tracewarden)"; Start-Service TracewardenSensor; Start-Sleep 15
Start-Process (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{6E0B5C0E-6B0B-4C55-9C5B-7A0D6B1F2C11}_is1').UninstallString.Trim('"') '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Start-Sleep 20; "removed: $(logman query -ets | sls Tracewarden) $(Test-Path $program) $(gci "$data\sensor-state" -Filter trace* -EA SilentlyContinue)"
foreach($f in "$data\state\tw-core.log","$data\sensor-state\tw-sensor.log"){ "== $f"; if(Test-Path $f){ Get-Content $f | sls 'WARN|ERROR' | % { $_.Line.Substring(0,[Math]::Min(230,$_.Line.Length)) } | select -First 14 } }

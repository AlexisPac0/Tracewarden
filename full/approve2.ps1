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

$list="$data\approvals.json"; $env:LC_ALL='fr_FR'
function Fresh { Restart-Service TracewardenSensor; for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; Start-Sleep 12 }
function Use-It($rule,$what,[scriptblock]$do,$wait=14){ Fresh; $b=Get-Count $rule; $o=(& $do 2>&1 | Out-String); Start-Sleep $wait; $n=Get-Count $rule; "$(if($b -eq $n){'quiet'}else{"ALERT $b $n"})  $rule  $what  [$(($o.Trim() -replace '\s+',' ' | % { $_.Substring(0,[Math]::Min(90,$_.Length)) }))]" }
function Asked($rule){ $one=(Get-Now).alerts.latest | ? feature -eq $rule | select -First 1; "  #$($one.seq) $($one.asked | ConvertTo-Json -Compress)" }
function Seq($rule){ ((Get-Now).alerts.latest | ? feature -eq $rule | select -First 1).seq }
function List { if(Test-Path $list){ (gc $list -Raw | ConvertFrom-Json).approvals | % { "  $($_.right) | $($_.program.path) $(([string]$_.program.sha256+'-').Substring(0,1)) | $($_.script.path) $(([string]$_.script.sha256+'-').Substring(0,1))" } } else { '  no list' } }
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type -Namespace TwWin -Name U -MemberDefinition '[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);'
$Ui=[Windows.Automation.AutomationElement]
function Find-Button($name,$secs=20){ $t=Get-Date; $c=[Windows.Automation.PropertyCondition]::new($Ui::ControlTypeProperty,[Windows.Automation.ControlType]::Button)
  while(((Get-Date)-$t).TotalSeconds -lt $secs){ foreach($w in $Ui::RootElement.FindAll('Children',[Windows.Automation.Condition]::TrueCondition)){ if($w.Current.Name -notmatch 'Tracewarden'){ continue }; foreach($x in $w.FindAll('Descendants',$c)){ if($x.Current.Name -like "*$name*"){ return $x } } }; Start-Sleep -Milliseconds 500 } }
function Box($name,$secs=25){ $t=Get-Date; while(((Get-Date)-$t).TotalSeconds -lt $secs){ $w=$Ui::RootElement.FindFirst('Children',[Windows.Automation.AndCondition]::new([Windows.Automation.PropertyCondition]::new($Ui::NameProperty,'Tracewarden'),[Windows.Automation.PropertyCondition]::new($Ui::ClassNameProperty,'#32770'))); if($w){ "box after $([int]((Get-Date)-$t).TotalSeconds) s:"; $w.FindAll('Descendants',[Windows.Automation.Condition]::TrueCondition) | ? { $_.Current.Name } | % { "    $($_.Current.ControlType.ProgrammaticName) $($_.Current.Name -replace '\s+',' ')" }; Shot $script:boxes; $script:boxes="$($script:boxes)x"; $b=$w.FindFirst('Descendants',[Windows.Automation.PropertyCondition]::new($Ui::NameProperty,$name)); if($b){ [void][TwWin.U]::PostMessage([IntPtr]$b.Current.NativeWindowHandle,0xF5,[IntPtr]::Zero,[IntPtr]::Zero); "  pressed $name" } else { "  no $name" }; return }; Start-Sleep -Milliseconds 400 }; "NO BOX" }; $script:boxes='97-box'
function Click($name,$secs=20){ $x=Find-Button $name $secs; if($x){ "clicked $($x.Current.Name)"; $x.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() } else { "NOT FOUND $name" } }
function Texts { foreach($w in $Ui::RootElement.FindAll('Children',[Windows.Automation.Condition]::TrueCondition)){ if($w.Current.Name -match 'Tracewarden'){ "  window $($w.Current.Name) $($w.Current.ClassName)"; if($w.Current.ClassName -eq '#32770'){ $w.FindAll('Descendants',[Windows.Automation.Condition]::TrueCondition) | % { "    $($_.Current.ControlType.ProgrammaticName) $($_.Current.Name)" } } } } }
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE; UAC $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System') | select EnableLUA,ConsentPromptBehaviorAdmin)"
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3; & $cli approve; Start-Sleep 20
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
foreach($n in 'hooks','tool'){ & $csc /nologo /r:System.Windows.Forms.dll "/out:$d\$n.exe" "$d\t.cs" | select -Last 2 }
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
"@ | sc "$d\film.py" -Encoding ascii; Copy-Item "$d\film.py" "$d\other.py"
$py=(python -c 'import sys;print(sys.executable)'); "python is $py"

$sys='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Add-Type -Namespace TwTok -Name U -MemberDefinition '[DllImport("advapi32.dll",SetLastError=true)] public static extern bool OpenProcessToken(IntPtr p,uint a,out IntPtr t); [DllImport("advapi32.dll",SetLastError=true)] public static extern bool GetTokenInformation(IntPtr t,int c,out int i,int l,out int r); [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a,bool b,int p);'
function Elevated($p){ $h=[TwTok.U]::OpenProcess(0x1000,$false,$p); $t=[IntPtr]::Zero; [void][TwTok.U]::OpenProcessToken($h,8,[ref]$t); $v=0; $r=0; [void][TwTok.U]::GetTokenInformation($t,20,[ref]$v,4,[ref]$r); $v }
function Open-App($show){ Get-Process tracewarden-app -EA SilentlyContinue | Stop-Process -Force; Start-Sleep 2; "@echo off`r`nstart `"`" `"$program\tracewarden-app.exe`" $show" | sc C:\tw\open.cmd -Encoding ascii; explorer.exe C:\tw\open.cmd; Start-Sleep 14; Get-Process tracewarden-app | % { "  the application is $($_.Id), elevated: $(Elevated $_.Id)" } }
Try-It TW-PHY-016 'a script takes the screen' { & $py "$d\film.py" } 60; $seq=Seq TW-PHY-016
"== the application without rights, and Windows does not ask"
Open-App "--show alert/$seq"; [void](Find-Button 'nothing has this name' 8); Click 'It is normal' 60; Click 'Yes, it is mine' 40; Start-Sleep 4; Get-CimInstance Win32_Process | ? { $_.Name -eq 'tracewarden.exe' } | % { "  the command is $($_.ProcessId), elevated: $(Elevated $_.ProcessId): $($_.CommandLine)" }; Box 'Yes'; Start-Sleep 6; List
"== it asks, and nobody answers"
& $cli approve --remove ((gc $list -Raw | ConvertFrom-Json).approvals[0].id); Set-ItemProperty $sys ConsentPromptBehaviorAdmin 5; Set-ItemProperty $sys PromptOnSecureDesktop 0; Start-Sleep 2
Open-App "--show alert/$seq"; [void](Find-Button 'nothing has this name' 8); Click 'It is normal' 60; Click 'Yes, it is mine' 40; Start-Sleep 7; Shot 60-uac; Get-Process consent -EA SilentlyContinue | % { "  consent is there" }; Get-Process consent -EA SilentlyContinue | Stop-Process -Force; Start-Sleep 5; Shot 61-after; List
foreach($w in $Ui::RootElement.FindAll('Children',[Windows.Automation.Condition]::TrueCondition)){ if($w.Current.Name -eq 'Tracewarden'){ $w.FindAll('Descendants',[Windows.Automation.PropertyCondition]::new($Ui::ControlTypeProperty,[Windows.Automation.ControlType]::Text)) | ? { $_.Current.Name -match 'chang|work|agree' } | % { "  says: $($_.Current.Name)" } } }
Set-ItemProperty $sys ConsentPromptBehaviorAdmin 0
"== the look"
$t="`$null = [System.Reflection.Assembly]::Load('System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089')`n[System.Windows.Forms.Application]::EnableVisualStyles()`n`$front = [System.Windows.Forms.Form]::new()`n`$front.TopMost = `$true`n`$answer = [System.Windows.Forms.MessageBox]::Show(`$front, `$env:TW_TEXT, 'Tracewarden', 'YesNo', 'Question', 'Button2')`n[Console]::Out.Write(`$answer)"
$i=New-Object Diagnostics.ProcessStartInfo 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', "-NoLogo -NoProfile -NonInteractive -Command `"$t`""; $i.UseShellExecute=$false; $i.CreateNoWindow=$true; $i.RedirectStandardOutput=$true; $i.EnvironmentVariables.Clear(); $i.EnvironmentVariables['SystemRoot']='C:\Windows'; $i.EnvironmentVariables['TW_TEXT']="C:\tw\film.py, run by $py`n`nIt may then use the webcam and the microphone, and record the screen, without any alert.`nThis file only: if it changes, the alert comes back.`n`nIs it normal?"; $p=[Diagnostics.Process]::Start($i); $script:boxes='62-look'; Box 'Yes'; $p.WaitForExit(9000); "answer: $($p.StandardOutput.ReadToEnd())"

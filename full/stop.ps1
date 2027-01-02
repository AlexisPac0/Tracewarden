param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $data='C:\ProgramData\Tracewarden'; $d='C:\tw'; mkdir $d -Force | Out-Null
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
function Shot($n){ try { $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=[Drawing.Bitmap]::new($s.Width,$s.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $j=[IO.MemoryStream]::new(); $b.Save($j,[Drawing.Imaging.ImageFormat]::Jpeg); "PIC $n $([Convert]::ToBase64String($j.ToArray()))" } catch { "no shot: $_" } }
function Get-Now { (& $cli status --json 2>$null) -join "`n" | ConvertFrom-Json }
function Get-Count($rule){ $one=(Get-Now).rules.rules | ? id -eq $rule; if($one){ [int]($one.alerts+$one.held_back) } else { 0 } }
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$Ui=[Windows.Automation.AutomationElement]
function Find-Button($name,$secs=20){ $t=Get-Date; $c=[Windows.Automation.PropertyCondition]::new($Ui::ControlTypeProperty,[Windows.Automation.ControlType]::Button)
  while(((Get-Date)-$t).TotalSeconds -lt $secs){ foreach($w in $Ui::RootElement.FindAll('Children',[Windows.Automation.Condition]::TrueCondition)){ if($w.Current.Name -notmatch 'Tracewarden'){ continue }; foreach($x in $w.FindAll('Descendants',$c)){ if($x.Current.Name -like "*$name*"){ return $x } } }; Start-Sleep -Milliseconds 500 } }
function Click($name,$secs=20){ $x=Find-Button $name $secs; if($x){ "clicked $($x.Current.Name)"; $x.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() } else { "NOT FOUND $name" } }
function Try-It($rule,$what,[scriptblock]$do,$most=45){ $before=Get-Count $rule; $t=Get-Date; $o=(& $do 2>&1 | Out-String); while(((Get-Date)-$t).TotalSeconds -lt $most){ if((Get-Count $rule) -gt $before){ "OK    $rule  {0,5:n1} s  $what" -f ((Get-Date)-$t).TotalSeconds; return }; Start-Sleep -Milliseconds 500 }; "MISS  $rule  $what  [$(($o -replace '\s+',' ').Trim())]" }
function Last($rule){ (Get-Now).alerts.latest | ? feature -eq $rule | select -First 1 }
function Tree($id){ $all=Get-CimInstance Win32_Process; $todo=@([int]$id); $i=0; while($i -lt $todo.Count){ $p=$todo[$i]; $me=$all | ? ProcessId -eq $p; "   $p $(if($me){ $me.Name + ' runs' } else { 'is over' })"; $all | ? { $_.ParentProcessId -eq $p -and $_.Name -ne 'conhost.exe' } | % { $todo+=[int]$_.ProcessId }; $i++ } }
function Stop-Alert($n){ $t=Get-Date; & $cli stop $n 2>&1 | % { "  $_" }; "  exit $LASTEXITCODE, {0:n1} s" -f ((Get-Date)-$t).TotalSeconds }
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\OOBE /v DisablePrivacyExperience /t REG_DWORD /d 1 /f | Out-Null; Get-Process WWAHost -EA SilentlyContinue | Stop-Process -Force
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3
# A program of our own: it starts itself again as a child, talks to a machine of ours, and mines nothing.
$code=@"
using System;using System.Diagnostics;using System.Net.Sockets;using System.Threading;using System.Reflection;
[assembly: AssemblyProduct("Toy")]
class P{static void Main(string[] a){ if(a.Length>0 && a[0]=="child"){ Thread.Sleep(900000); return; }
 Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,"child"){UseShellExecute=false}); Thread.Sleep(900000); }}
"@
function Build($path){ mkdir (Split-Path $path) -Force | Out-Null; [IO.File]::WriteAllText("$d\s.cs",$code); & C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /out:$path "$d\s.cs" 2>&1 | select -First 3 }
"######## a program and its child"; $toy="$env:APPDATA\toy\host.exe"; Build $toy
Try-It TW-EXE-013 'an option of miners' { Start-Process $toy '--donate-level=1' }; Start-Sleep 2
$one=Last TW-EXE-013; "alert $($one.seq), process $($one.process.pid) $($one.process.program)"; Tree $one.process.pid; "-- stop"; Stop-Alert $one.seq; Tree $one.process.pid; "still there: $(@(Get-Process host -EA SilentlyContinue).Count)"
& $cli pauses | select -Last 12; Get-NetFirewallRule -Group Tracewarden -EA SilentlyContinue | % { "  rule: $($_.DisplayName) $($_.Direction) $($_.Action) | $($_.Description)" }
"-- once more"; Stop-Alert $one.seq; "-- let it in"; $kept=(& $cli pauses | sls 'resume "(.*)"' | select -First 1).Matches.Groups[1].Value; "  $kept"; & $cli resume $kept; "  rules left: $(@(Get-NetFirewallRule -Group Tracewarden -EA SilentlyContinue).Count)"
"######## Python keeps the network"; $py=(Get-Command python).Source; Try-It TW-EXE-013 'python' { Start-Process $py '-c "import subprocess,sys,time;subprocess.Popen([sys.executable,''-c'',''import time;time.sleep(900)'']);time.sleep(900)" --rig-id=1' }; Start-Sleep 2
$one=Last TW-EXE-013; "alert $($one.seq), process $($one.process.pid) $($one.process.program)"; Tree $one.process.pid; Stop-Alert $one.seq; Tree $one.process.pid; "  rules: $(@(Get-NetFirewallRule -Group Tracewarden -EA SilentlyContinue).Count)"
"######## Win+R"; function Run-It($line){ (New-Object -ComObject Shell.Application).FileRun(); Start-Sleep 2; $w=New-Object -ComObject WScript.Shell; [void]$w.AppActivate('Run'); Start-Sleep -Milliseconds 300; [Windows.Forms.Clipboard]::SetText($line); [Windows.Forms.SendKeys]::SendWait('^v'); Start-Sleep -Milliseconds 700; [Windows.Forms.SendKeys]::SendWait('{ENTER}'); Start-Sleep 2 }
(New-Object -ComObject Shell.Application).FileRun(); Start-Sleep 3; [Windows.Forms.SendKeys]::SendWait('{ESC}'); Start-Sleep 1
Try-It TW-EXE-025 'a pasted command' { Run-It 'powershell -w hidden -c "Start-Process ping ''-n 900 127.0.0.1'' -NoNewWindow; Start-Sleep 900" # I am not a robot - Verification ID: 4821' }; if(-not (Last TW-EXE-025)){ Shot 'run'; Get-Process | ? MainWindowTitle | % { "  $($_.Name) $($_.MainWindowTitle)" }; Try-It TW-EXE-025 'a pasted command, again' { Run-It 'powershell -w hidden -c "Start-Process ping ''-n 900 127.0.0.1'' -NoNewWindow; Start-Sleep 900" # I am not a robot - Verification ID: 4822' } }; Start-Sleep 2
$one=Last TW-EXE-025; "alert $($one.seq), process $($one.process.pid) $($one.process.program)"; if($one.process){ Tree $one.process.pid; Stop-Alert $one.seq; Tree $one.process.pid }; "  ping: $(@(Get-Process ping -EA SilentlyContinue).Count), rules: $(@(Get-NetFirewallRule -Group Tracewarden -EA SilentlyContinue).Count)"
"######## a service, what is over, and nothing"; $svc='C:\Toy\svc.exe'; Build $svc; schtasks /create /f /tn toysvc /ru SYSTEM /sc once /st 00:00 /tr "$svc --donate-level=1" 2>&1 | Out-Null
Try-It TW-EXE-013 'a task of the system' { schtasks /run /tn toysvc }; Start-Sleep 2; $one=Last TW-EXE-013; "alert $($one.seq), process $($one.process.pid) $($one.process.program)"; Stop-Alert $one.seq; Tree $one.process.pid; schtasks /end /tn toysvc | Out-Null; Get-Process svc -EA SilentlyContinue | Stop-Process -Force
Copy-Item $svc C:\Toy\short.exe; Try-It TW-EXE-013 'one that is over' { $p=Start-Process C:\Toy\short.exe '--donate-level=1' -PassThru; Start-Sleep 1; Get-Process short -EA SilentlyContinue | Stop-Process -Force }; Stop-Alert (Last TW-EXE-013).seq; Stop-Alert 999999
"######## the button"; $game="$env:APPDATA\toy2\game.exe"; Build $game; Try-It TW-EXE-013 'for the application' { Start-Process $game '--donate-level=1' }; Start-Sleep 2; $one=Last TW-EXE-013; "alert $($one.seq), process $($one.process.pid)"; Start-Process "$program\tracewarden-app.exe" '--show',"alert/$($one.seq)"; Start-Sleep 14; Shot '1-alert'
Click 'Stop game.exe'; Start-Sleep 2; Shot '2-asks'; Tree $one.process.pid; Click 'Stop it now'; Start-Sleep 6; Shot '3-ended'; Tree $one.process.pid; & $cli pauses | select -Last 3
"######## rest"; (Get-Now).alerts.latest | ? feature -match 'RSP' | % { "  $($_.seq) $($_.severity) $($_.feature) $($_.title)" }; gc "$data\act-state\tw-act.log" | select -Last 14 | % { "  " + $_.Substring(0,[Math]::Min(260,$_.Length)) }
gci $data -Recurse -Filter *.log -EA SilentlyContinue | % { gc $_.FullName | sls 'ERROR|WARN' | ? { $_.Line -notmatch 'engine::alerts|asked to stop' } } | select -Last 8

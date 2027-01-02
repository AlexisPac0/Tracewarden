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
function State($n){ $run=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -EA SilentlyContinue; $m=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -EA SilentlyContinue; $svc=Get-CimInstance Win32_Service -Filter "Name='toysvc'"
 "   mine: $($run.Updater)"; "   machine: $($m.Updater)"; "   startup: $(@(gci "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -Filter 'Update*').Count), task: $((schtasks /query /tn '\toy\updater' /fo csv /nh 2>&1 | Out-String).Trim()), service: $($svc.StartMode) $($svc.State)" }
"######## all that brings it back"; $toy="$env:APPDATA\toy\host.exe"; Build $toy
reg add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v Updater /t REG_EXPAND_SZ /d '\"%APPDATA%\toy\host.exe\" --quiet' /f | Out-Null
reg add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' /v Updater /t REG_SZ /d "$toy --machine" /f | Out-Null
$w=New-Object -ComObject WScript.Shell; $l=$w.CreateShortcut("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\Update.lnk"); $l.TargetPath=$toy; $l.Arguments='--link'; $l.Save()
schtasks /create /f /tn '\toy\updater' /sc daily /st 03:00 /tr "$toy --task" 2>&1 | Out-Null; sc.exe create toysvc binPath= "$toy --service" start= auto | Out-Null
Try-It TW-EXE-013 'the toy' { Start-Process $toy '--donate-level=1' }; Start-Sleep 3; $one=Last TW-EXE-013; "alert $($one.seq), process $($one.process.pid) $($one.process.program)"; State
"-- story"; & $cli story $one.seq; "-- look"; $t=Get-Date; & $cli clean $one.seq; "  exit $LASTEXITCODE, {0:n1} s" -f ((Get-Date)-$t).TotalSeconds
"-- stop"; Stop-Alert $one.seq; "-- set aside"; & $cli clean $one.seq --all; "  exit $LASTEXITCODE"; State; "-- look again"; & $cli clean $one.seq; "-- the list"; & $cli clean; gci "$env:LOCALAPPDATA\Tracewarden\Aside","$data\aside" -Recurse -EA SilentlyContinue | % { "  $($_.FullName) $($_.Length)" }; (Get-Acl "$data\aside" -EA SilentlyContinue).Access | % { "  $($_.IdentityReference) $($_.FileSystemRights)" }
"-- put back"; (& $cli clean --json | ConvertFrom-Json) | % { & $cli clean --back $_.id }; State; & $cli clean | select -First 2
"-- a name that is taken"; & $cli clean $one.seq --all | Out-Null; reg add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v Updater /d other /f | Out-Null; $mine=(& $cli clean --json | ConvertFrom-Json) | ? { $_.kind -eq 'value' -and -not $_.of_system }; & $cli clean --back $mine.id; "  exit $LASTEXITCODE"; reg delete 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v Updater /f | Out-Null; (& $cli clean --json | ConvertFrom-Json) | % { & $cli clean --back $_.id } | Out-Null; State
"######## the application"; Get-Process host -EA SilentlyContinue | Stop-Process -Force; Copy-Item $toy "$env:APPDATA\toy\game.exe"; $game="$env:APPDATA\toy\game.exe"; reg add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v Game /d "$game" /f | Out-Null
Try-It TW-EXE-013 'for the application' { Start-Process $game '--donate-level=1' }; Start-Sleep 3; $one=Last TW-EXE-013; "alert $($one.seq)"; Start-Process "$program\tracewarden-app.exe" '--show',"alert/$($one.seq)"; Start-Sleep 14; Shot '1-story'; Click 'Look for what would start it again'; Start-Sleep 5; Shot '2-looked'; Click 'aside'; Start-Sleep 5; Shot '3-done'; "  Run: $((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run').Game)"
"######## honest: what starts by itself here, and an alert about Python"; $py=(Get-Command python).Source; Try-It TW-EXE-013 'python' { Start-Process $py '-c "import time;time.sleep(60)" --rig-id=1' }; Start-Sleep 2; $one=Last TW-EXE-013; & $cli clean $one.seq
"######## rest"; (Get-Now).alerts.latest | select -First 12 | % { "  $($_.seq) $($_.severity) $($_.feature) $($_.title)" }
gci $data -Recurse -Filter *.log -EA SilentlyContinue | % { gc $_.FullName | sls 'ERROR|WARN' | ? { $_.Line -notmatch 'engine::alerts|asked to stop' } } | select -Last 8

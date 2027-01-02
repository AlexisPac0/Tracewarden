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
$R='TW-EXE-026'; $dl="$env:USERPROFILE\Downloads"; mkdir $dl -Force | Out-Null
$code2=$code -replace 'Thread.Sleep\(900000\);','Thread.Sleep(3000);' -replace 'Process.Start\([^;]*;',''
function Plain($path){ mkdir (Split-Path $path) -Force | Out-Null; [IO.File]::WriteAllText("$d\p.cs",$code2); & C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /out:$path "$d\p.cs" 2>&1 | select -First 3 }
function Mark($path,$page,$file){ Set-Content -LiteralPath $path -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nReferrerUrl=$page`r`nHostUrl=$file" }
function No($what,[scriptblock]$do){ $before=Get-Count $R; & $do 2>&1 | Out-Null; Start-Sleep 9; if((Get-Count $R) -eq $before){ "OK    silent: $what" } else { "FALSE $what"; Show 1 } }
function Show($n){ (Get-Now).alerts.latest | ? feature -eq $R | select -First $n | % { "      $($_.seq) $($_.severity) $($_.title) | " + (($_.key + $_.values | % { "$($_.field)=" + ($_.value.PSObject.Properties | select -First 1).Value }) -join ', ') } }
"######## programs"; $toy="$dl\Office 2026 setup.exe"; Plain $toy; Mark $toy 'https://github.com/x/office/releases?tab=1' 'https://cdn.example/office.exe?key=secret'
Try-It $R 'a program that nobody signed' { Start-Process $toy -NoNewWindow }; Show 1; & $cli story (Last $R).seq; No 'a second time' { Start-Process $toy -NoNewWindow }; $code2=$code2 -replace '3000','3100'; Plain $toy; Mark $toy 'https://github.com/x/office/releases?tab=2' ''; Try-It $R 'it changed, a minute later' { Start-Process $toy -NoNewWindow }; Show 1
$zip="$dl\tool.zip"; Plain "$d\in\tool.exe"; Compress-Archive "$d\in\tool.exe" $zip -Force; Mark $zip 'https://a.example/' 'https://a.example/tool.zip'; (New-Object -ComObject Shell.Application).NameSpace("$dl").CopyHere((New-Object -ComObject Shell.Application).NameSpace($zip).Items(),20); Start-Sleep 3; "  stream: " + ((gc "$dl\tool.exe" -Stream Zone.Identifier -EA SilentlyContinue) -join ' | '); Try-It $R 'out of an archive, by the Explorer' { Start-Process "$dl\tool.exe" -NoNewWindow }; Show 1
$signed="$dl\signed.exe"; Copy-Item "C:\Program Files\PowerShell\7\pwsh.exe" $signed -EA SilentlyContinue; if(-not (Test-Path $signed)){ Copy-Item C:\Windows\System32\curl.exe $signed }; Mark $signed 'https://github.com/PowerShell/PowerShell' ''; "  signed: $((Get-AuthenticodeSignature $signed).Status)"; No 'one that Microsoft signed' { Start-Process $signed '--version' -NoNewWindow }
Plain "$dl\local.exe"; Try-It $R 'in the folder, with nothing beside' { Start-Process "$dl\local.exe" -NoNewWindow }; Show 1; Plain "$env:USERPROFILE\src\app.exe"; No 'a program of mine' { Start-Process "$env:USERPROFILE\src\app.exe" -NoNewWindow }
"######## scripts"; Set-Content "$dl\invoice.js" 'WScript.Sleep(100)'; Mark "$dl\invoice.js" 'https://files.example/' ''; Try-It $R 'a script of Windows' { Start-Process wscript.exe "`"$dl\invoice.js`"" }; Show 1
Set-Content "$dl\my fix.bat" '@echo off'; Mark "$dl\my fix.bat" 'https://files.example/' ''; Try-It $R 'a .bat, as when it is opened' { Start-Process cmd.exe "/c `"`"$dl\my fix.bat`" `"" -NoNewWindow}; Show 1
Set-Content "$dl\up.ps1" 'Start-Sleep 1'; Mark "$dl\up.ps1" 'https://files.example/' ''; Try-It $R 'a script of PowerShell' { powershell -NoProfile -ExecutionPolicy Bypass -File "$dl\up.ps1" }; Show 1
No 'a script of mine' { Set-Content "$env:USERPROFILE\src\a.ps1" '1'; powershell -NoProfile -ExecutionPolicy Bypass -File "$env:USERPROFILE\src\a.ps1" }
"######## after a restart"; Restart-Service TracewardenSensor; for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; Start-Sleep 6; No 'after a restart' { Start-Process $toy -NoNewWindow }; Plain "$dl\new.exe"; Mark "$dl\new.exe" 'https://b.example/' ''; Try-It $R 'a new one after a restart' { Start-Process "$dl\new.exe" -NoNewWindow }
"######## the application"; Start-Process "$program\tracewarden-app.exe" '--show',"alert/$((Last $R).seq)"; Start-Sleep 14; Shot '1-alert'
"######## rest"; (Get-Now).alerts.latest | select -First 16 | % { "  $($_.seq) $($_.severity) $($_.feature) $($_.title)" }; gc "$data\sensor-state\downloads.json" -EA SilentlyContinue
gci $data -Recurse -Filter *.log -EA SilentlyContinue | % { gc $_.FullName | sls 'ERROR|WARN' | ? { $_.Line -notmatch 'engine::alerts|asked to stop' } } | select -Last 8; Get-Process tw-sensor,tw-core,powershell | % { "  $($_.Name) $([int]($_.WorkingSet64/1MB)) MB, cpu $($_.CPU)" }

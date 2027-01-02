param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $data='C:\ProgramData\Tracewarden'; $d='C:\tw'; mkdir $d -Force | Out-Null
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
function Shot($n){ try { $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=[Drawing.Bitmap]::new($s.Width,$s.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $j=[IO.MemoryStream]::new(); $b.Save($j,[Drawing.Imaging.ImageFormat]::Jpeg); "PIC $n $([Convert]::ToBase64String($j.ToArray()))" } catch { "no shot: $_" } }
function Get-Now { (& $cli status --json 2>$null) -join "`n" | ConvertFrom-Json }
function Get-Count($rule){ $one=(Get-Now).rules.rules | ? id -eq $rule; if($one){ [int]($one.alerts+$one.held_back) } else { 0 } }
function Latest { (Get-Now).alerts.latest | % { $v=@($_.key)+@($_.values) | % { if($_.value.text){$_.value.text}elseif($_.value.ip){$_.value.ip}elseif($null -ne $_.value.integer){$_.value.integer} }; "  $(([string]$_.time).Substring(0,19)) $($_.severity) $($_.feature) $($_.title) | $($v -join ', ')" } }
function Tree { $all=Get-CimInstance Win32_Process; $s=$all | ? Name -eq tw-sensor.exe; $k=$all | ? { $_.ParentProcessId -eq $s.ProcessId }; foreach($x in @($s)+@($k)){ $p=Get-Process -Id $x.ProcessId; '  {0} {1:n1} s, {2:n0} MB' -f $x.Name,$p.TotalProcessorTime.TotalSeconds,($p.WorkingSet64/1MB) } }
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type -Namespace TwWin -Name U -MemberDefinition '[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);'
$Ui=[Windows.Automation.AutomationElement]
function Find-Button($name,$secs=20){ $t=Get-Date; $c=[Windows.Automation.PropertyCondition]::new($Ui::ControlTypeProperty,[Windows.Automation.ControlType]::Button)
  while(((Get-Date)-$t).TotalSeconds -lt $secs){ foreach($w in $Ui::RootElement.FindAll('Children',[Windows.Automation.Condition]::TrueCondition)){ if($w.Current.Name -notmatch 'Tracewarden'){ continue }; foreach($x in $w.FindAll('Descendants',$c)){ if($x.Current.Name -like "*$name*"){ return $x } } }; Start-Sleep -Milliseconds 500 } }
function Box($name,$secs=25){ $t=Get-Date; while(((Get-Date)-$t).TotalSeconds -lt $secs){ $w=$Ui::RootElement.FindFirst('Children',[Windows.Automation.AndCondition]::new([Windows.Automation.PropertyCondition]::new($Ui::NameProperty,'Tracewarden'),[Windows.Automation.PropertyCondition]::new($Ui::ClassNameProperty,'#32770'))); if($w){ "box after $([int]((Get-Date)-$t).TotalSeconds) s:"; $w.FindAll('Descendants',[Windows.Automation.Condition]::TrueCondition) | ? { $_.Current.Name } | % { "    $($_.Current.ControlType.ProgrammaticName) $($_.Current.Name -replace '\s+',' ')" }; Shot $script:boxes; $script:boxes="$($script:boxes)x"; $b=$w.FindFirst('Descendants',[Windows.Automation.PropertyCondition]::new($Ui::NameProperty,$name)); if($b){ [void][TwWin.U]::PostMessage([IntPtr]$b.Current.NativeWindowHandle,0xF5,[IntPtr]::Zero,[IntPtr]::Zero); "  pressed $name" } else { "  no $name" }; return }; Start-Sleep -Milliseconds 400 }; "NO BOX" }; $script:boxes='97-box'
function Click($name,$secs=20){ $x=Find-Button $name $secs; if($x){ "clicked $($x.Current.Name)"; $x.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() } else { "NOT FOUND $name" } }
function Up { for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 } }
function N { "  TW-EXE-019 $(Get-Count TW-EXE-019), TW-EXE-020 $(Get-Count TW-EXE-020), TW-EXE-021 $(Get-Count TW-EXE-021)" }
function Quiet($b){ Start-Process $b @('--no-first-run','--no-default-browser-check','--new-window','about:blank') -PassThru }
function Windows-Now { (Get-Process | ? MainWindowTitle | % { "$($_.Name)[$($_.MainWindowTitle)]" }) -join ' ; ' }
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"; $h=$env:USERPROFILE; $edge='C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\OOBE /v DisablePrivacyExperience /t REG_DWORD /d 1 /f | Out-Null; Get-Process WWAHost -EA SilentlyContinue | Stop-Process -Force
$p=Quiet $edge; Start-Sleep 25; taskkill /F /T /PID $p.Id 2>&1 | Out-Null
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Up; & $cli --version; & $cli decoys put | select -First 6; Start-Sleep 60
"######## Notepad"; "  before: $(Get-Count TW-DEC-002)"
foreach($f in "$h\Documents\passwords.txt","$h\Documents\wallet private key.txt","$h\Documents\passwords.txt"){ $b=Get-Count TW-DEC-002; $t=Get-Date; Start-Process notepad.exe "`"$f`""; $title=''; $seen=''
  while(((Get-Date)-$t).TotalSeconds -lt 60){ $w=Get-Process notepad -EA SilentlyContinue | ? MainWindowTitle | select -First 1; if($w -and -not $title){ $title="window '$($w.MainWindowTitle)' after {0:n0} s, $($w.Path)" -f ((Get-Date)-$t).TotalSeconds }; if(-not $seen -and (Get-Count TW-DEC-002) -gt $b){ $seen="alert after {0:n0} s" -f ((Get-Date)-$t).TotalSeconds }; if($title -and $seen){ break }; Start-Sleep 1 }
  "  $(Split-Path $f -Leaf): $title ; $(if($seen){$seen}else{'NO ALERT'})"; Shot 'notepad'; Get-Process notepad -EA SilentlyContinue | Stop-Process -Force; Start-Sleep 5 }
Latest | ? { $_ -match 'DEC-002' } | select -First 3
"######## a rule for Edge"
foreach($one in @(@('the store of Chrome','ddkjiahejlhfcafbddmgiahcphecmpfh','https://clients2.google.com/service/update2/crx'),@('the store of Edge','odfafepnkmbhccpbejgmiehpchacaeak','https://edge.microsoft.com/extensionwebstorebase/v1/crx'))){
  $q='HKLM:\Software\Policies\Microsoft\Edge\ExtensionInstallForcelist'; New-Item $q -Force | Out-Null; Set-ItemProperty $q 1 "$($one[1]);$($one[2])"; $b=Get-Count TW-EXE-020; $p=Quiet $edge; $t=Get-Date; $seen='NO ALERT'; while(((Get-Date)-$t).TotalSeconds -lt 75){ if((Get-Count TW-EXE-020) -gt $b){ $seen='alert after {0:n0} s' -f ((Get-Date)-$t).TotalSeconds; break }; Start-Sleep 1 }
  taskkill /F /T /PID $p.Id 2>&1 | Out-Null; Start-Sleep 3; $on=Test-Path "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Extensions\$($one[1])"; $in=@(gci "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\*Preferences" | sls $one[1] -List).Count
  "  $($one[0]): Edge installed it: $on, in its list: $in ; $seen" }
Remove-Item 'HKLM:\Software\Policies\Microsoft\Edge\ExtensionInstallForcelist' -Force
"######## Win+R"
function Robots { @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688} -MaxEvents 3000 -EA SilentlyContinue | ? { $_.Message -match 'not a robot' }).Count }
foreach($n in 1..4){ $b=Get-Count TW-EXE-025; $r=Robots; (New-Object -ComObject Shell.Application).FileRun(); Start-Sleep 2; $s=New-Object -ComObject WScript.Shell; $front=$s.AppActivate('Run'); Start-Sleep -Milliseconds 400; [Windows.Forms.Clipboard]::SetText("powershell -w hidden -c `"Start-Sleep 5`" # I am not a robot - Verification ID: 482$n"); [Windows.Forms.SendKeys]::SendWait('^v'); Start-Sleep -Milliseconds 700; Shot "run-$n"; [Windows.Forms.SendKeys]::SendWait('{ENTER}')
  $t=Get-Date; $seen='NO ALERT'; while(((Get-Date)-$t).TotalSeconds -lt 25){ if((Get-Count TW-EXE-025) -gt $b){ $seen='alert after {0:n0} s' -f ((Get-Date)-$t).TotalSeconds; break }; Start-Sleep 1 }; "  $n : the box was in front: $front ; Windows started $((Robots)-$r) such commands ; $seen ; $(Windows-Now)"; [Windows.Forms.SendKeys]::SendWait('{ESC}'); Start-Sleep 3 }
"######## end"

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

Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Start-Sleep 5
$sys='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Get-ItemProperty $sys | select EnableLUA,ConsentPrompt*,PromptOnSecureDesktop | fl
@'
$ErrorActionPreference = 'Stop'
$start = [System.Diagnostics.ProcessStartInfo]::new("C:\Program Files\Tracewarden\tracewarden.exe", 'approve --window --right input --program C:\tw\x.exe')
$start.Verb = 'runas'
$start.UseShellExecute = $true
$start.WindowStyle = 'Hidden'
try { $started = [System.Diagnostics.Process]::Start($start) }
catch {
    if ($_.Exception.InnerException.NativeErrorCode -eq 1223) { exit 126 }
    throw
}
$started.WaitForExit()
exit $started.ExitCode

'@ | sc C:\tw\ask.ps1 -Encoding ascii
"x" | sc C:\tw\x.exe; net user bob 'Horse-Corr3ct' /add | Out-Null; $cred=[pscredential]::new("$env:COMPUTERNAME\bob",(ConvertTo-SecureString 'Horse-Corr3ct' -AsPlainText -Force)); icacls C:\tw /grant 'Users:(OI)(CI)M' /q | Out-Null
foreach($ask in 3,0){ Set-ItemProperty $sys ConsentPromptBehaviorUser $ask; Set-ItemProperty $sys PromptOnSecureDesktop 0; Start-Sleep 2
 "== someone who is no administrator, ConsentPromptBehaviorUser $ask"; $p=Start-Process powershell.exe '-NoProfile -ExecutionPolicy Bypass -Command "& C:\tw\ask.ps1 2> C:\tw\e.txt; $LASTEXITCODE > C:\tw\c.txt; exit $LASTEXITCODE"' -Credential $cred -WorkingDirectory C:\tw -PassThru; Start-Sleep 9; Shot "6$ask-uac"; Get-Process consent,CredentialUIBroker -EA SilentlyContinue | % { "  $($_.Name) is there" }; "  ended by itself: $($p.HasExited)"; Get-Process consent -EA SilentlyContinue | Stop-Process -Force; [void]$p.WaitForExit(15000); "  code $($p.ExitCode) / $(gc C:\tw\c.txt -EA SilentlyContinue) / $(gc C:\tw\e.txt -EA SilentlyContinue | select -First 3)"; if(-not $p.HasExited){ "  still there"; $p.Kill() } }

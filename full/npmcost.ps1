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
$H=$env:USERPROFILE; mkdir "$H\big" -Force | Out-Null; cd "$H\big"; npm.cmd init -y | Out-Null
$all='express','lodash','axios','chalk','typescript','vite','eslint','prettier','core-js','jest'
$t=Get-Date; npm.cmd install --no-audit --no-fund --silent @all 2>&1 | Out-Null; "first, with the network, without Tracewarden: {0:n0} s, {1} packages, {2} files" -f ((Get-Date)-$t).TotalSeconds,(gci node_modules).Count,(gci node_modules -Recurse -File -EA SilentlyContinue).Count
Get-Process MsMpEng -EA SilentlyContinue | % { "Defender runs" }
function Again($what){ $r=Get-Date; cmd /c "rmdir /s /q node_modules"; $r=((Get-Date)-$r).TotalSeconds; $c=@{}; Get-Process tw-sensor,tw-core,MsMpEng,node -EA SilentlyContinue | % { $c[$_.Name]=$_.CPU }; $t=Get-Date; npm.cmd ci --prefer-offline --no-audit --no-fund --silent 2>&1 | Out-Null; $s=((Get-Date)-$t).TotalSeconds; "{0}: {1:n1} s (removed in {2:n1} s) " -f $what,$s,$r + ((Get-Process tw-sensor,tw-core,MsMpEng -EA SilentlyContinue | % { "$($_.Name) +$([int]($_.CPU-$c[$_.Name]))s" }) -join ', ') }
Again 'without'; Again 'without'
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3; Start-Sleep 40
Again 'with Tracewarden'; Again 'with Tracewarden'
Stop-Service TracewardenSensor -Force; Again 'sensor stopped'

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
$M='full\pkg-make.py'; $H=$env:USERPROFILE; $D="$env:LOCALAPPDATA\Tracewarden"; $toys="$H\toys"; mkdir "$H\app",$D -Force | Out-Null; python $M all $toys | Select -Last 1; python -m venv "$H\v"; npm.cmd --version
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3; Start-Sleep 20
function All { (Get-Count TW-SUP-001)+(Get-Count TW-SUP-004) }
function Show($like,$n){ (Get-Now).alerts.latest | ? feature -like $like | select -First $n | % { "      $($_.seq) $($_.severity) $($_.feature) $($_.title) | " + (($_.key + $_.values | % { "$($_.field)=" + ($_.value.PSObject.Properties | select -First 1).Value }) -join ', ') } }
function No($what,[scriptblock]$do,$wait=12){ $before=All; $t=Get-Date; $o=& $do 2>&1 | Out-String; $s=[int]((Get-Date)-$t).TotalSeconds; Start-Sleep $wait; $last=($o.Trim() -split "`n" | select -Last 1); if((All) -eq $before){ "OK    silent: $what  ($s s: $last)" } else { "FALSE $what"; Show 'TW-SUP-*' 5 } }
function Add-Npm($what){ cd "$H\app"; npm.cmd install --no-audit --no-fund --silent @args $what 2>&1 }
function Pip($what){ & "$H\v\Scripts\pip.exe" install -q $what 2>&1 }
cd "$H\app"; npm.cmd init -y | Out-Null
"######## without a list"; foreach($k in 'hidden','scrambled','fetched'){ Try-It TW-SUP-004 "npm: $k" { Add-Npm "$toys\tw-toy-$k.tgz" } }; Try-It TW-SUP-004 'npm: in binding.gyp' { Add-Npm "$toys\tw-toy-build.tgz" --ignore-scripts }; Try-It TW-SUP-004 'pip: at each start' { Pip "$toys\tw_toy_start-1.0-py3-none-any.whl" }; Show 'TW-SUP-*' 6
No 'one that is on no list yet' { Add-Npm "$toys\tw-toy-known.tgz" }; No 'an honest script' { Add-Npm "$toys\tw-toy-plain.tgz" }; No 'an honest .pth' { Pip "$toys\tw_toy_plain-1.0-py3-none-any.whl" }
"######## with a list"; Remove-Item "$H\app\node_modules","$H\app\package-lock.json" -Recurse -Force; '{}' | Set-Content "$H\app\package.json"; cd $env:GITHUB_WORKSPACE; python $M list $D; Start-Sleep 65
Try-It TW-SUP-001 'npm' { Add-Npm "$toys\tw-toy-known.tgz" }; Try-It TW-SUP-001 'npm, with a scope' { Add-Npm "$toys\at-tw-toy-known.tgz" }; Try-It TW-SUP-001 'npm, in this version' { Add-Npm "$toys\tw-toy-version.tgz" }; Try-It TW-SUP-001 'pip' { Pip "$toys\tw_toy_known-1.0-py3-none-any.whl" }; Show 'TW-SUP-001' 6
"######## honest ones"; $b=All
No 'npm: 20 that everyone knows' { mkdir "$H\big" -Force | Out-Null; cd "$H\big"; npm.cmd init -y | Out-Null; npm.cmd install --no-audit --no-fund --silent react react-dom next typescript vite eslint prettier express lodash axios chalk esbuild sharp core-js husky '@prisma/client' prisma '@swc/core' jest webpack tailwindcss; (gci node_modules).Count } 40
No 'npm: those with programs' { cd "$H\big"; npm.cmd install --no-audit --no-fund --silent electron puppeteer '@sentry/cli' protobufjs nx; (gci node_modules).Count } 40
No 'pip: those that everyone knows' { Pip @('numpy','pandas','requests','flask','django','pytest','pytest-cov','setuptools','virtualenv','coloredlogs','ipython','black'); (gci "$H\v\Lib\site-packages").Count } 30
"told of honest ones: $((All) - $b)"
"######## a toy assistant"; mkdir "$H\.ssh","$H\.local\bin" -Force | Out-Null; if(!(Test-Path "$H\.ssh\id_ed25519")){ ssh-keygen -q -t ed25519 -N '""' -f "$H\.ssh\id_ed25519" }; $toy="$H\.local\bin\claude.exe"; Copy-Item (Get-Command node).Source $toy; Start-Sleep 20
Try-It TW-AI-003 'a command that it runs' { & $toy -e "require('child_process').spawnSync('cmd',['/c','type','%USERPROFILE%\\.ssh\\id_ed25519'],{shell:true});setTimeout(()=>{},2000)" }
Try-It TW-AI-003 'itself' { & $toy -e "require('fs').readFileSync(process.env.USERPROFILE+'\\.ssh\\id_ed25519');setTimeout(()=>{},2000)" }
Set-Content "$H\below.js" "require('child_process').spawnSync('powershell',['-NoProfile','-Command','gc `$HOME/.ssh/id_ed25519 | Out-Null; Start-Sleep 1']);setTimeout(()=>{},2000)"; Try-It TW-AI-003 'PowerShell below' { & $toy "$H\below.js" }
Show 'TW-AI-*' 6; Show 'TW-FIL-*' 6
"######## the report"; $me=$env:USERNAME; foreach($f in 'TW-SUP-001','TW-SUP-004','TW-AI-003','TW-EXE-026'){ $n=(Last $f).seq; if($n){ $r=& $cli report $n; $r; '----'; if(($r -join ' ') -match "\b$me\b"){ "THE NAME IS THERE: $me" } } }
"######## the application"; Start-Process "$program\tracewarden-app.exe" '--show',"alert/$((Last TW-SUP-001).seq)"; Start-Sleep 14; Shot '1-alert'; Click 'Report a false alarm'; Start-Sleep 4; Shot '2-report'; Click 'Open the page'; Start-Sleep 20; Shot '3-page'; Get-Process msedge,chrome -EA SilentlyContinue | select -First 2 | % { "  $($_.Name) runs" }
"######## each day"; & $cli packages --daily off; Remove-Item "$D\malicious-packages.txt"; & $cli packages --daily on | select -Last 9; "exit $LASTEXITCODE"; gci $D | % { "  $($_.Name) $($_.Length)" }; gc "$D\malicious-packages.txt" -TotalCount 1
$n=((gc "$D\malicious-packages.txt" -TotalCount 3)[2] -split ' ')[0]; "named as $n"; mkdir "$H\app\node_modules\x" -Force | Out-Null; "{""name"":""$n"",""version"":""1.0.0""}" | Set-Content "$H\app\node_modules\x\package.json"; (gi "$D\malicious-packages.txt").LastWriteTime=(Get-Date).AddDays(-2)
Get-Process tracewarden-notify -EA SilentlyContinue | Stop-Process -Force; Start-Process "$program\tracewarden-notify.exe"; Start-Sleep 335; Shot '4-daily'; gci $D | % { "  $($_.Name) $($_.Length) $($_.LastWriteTime)" }; $c=gc "$D\packages-daily.json" -Raw; $c.Substring(0,[Math]::Min(300,$c.Length))
"######## rest"; (Get-Now).alerts.latest | select -First 25 | % { "  $($_.seq) $($_.severity) $($_.feature) $($_.title)" }
gci $data -Recurse -Filter *.log -EA SilentlyContinue | % { gc $_.FullName | sls 'ERROR|WARN' | ? { $_.Line -notmatch 'engine::alerts|asked to stop' } } | select -Last 8; Get-Process tw-sensor,tw-core,tracewarden-notify | % { "  $($_.Name) $([int]($_.WorkingSet64/1MB)) MB, cpu $($_.CPU)" }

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
$S="$env:USERPROFILE\.claude\skills"; $make='full\skill-make.py'; function Make($kind,$to,$with){ python $make $kind $to $with 2>&1 }
Make packages "$S\was-there"; Make plain "$S\plain"; git clone -q --depth 1 https://github.com/anthropics/skills "$S\official" 2>&1 | Out-Null
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3
function All { (Get-Count TW-AI-004)+(Get-Count TW-AI-005)+(Get-Count TW-AI-006) }
function Show($n){ (Get-Now).alerts.latest | ? feature -like 'TW-AI-*' | select -First $n | % { "      $($_.seq) $($_.severity) $($_.feature) $($_.title) | " + (($_.key + $_.values | % { "$($_.field)=" + ($_.value.PSObject.Properties | select -First 1).Value }) -join ', ') } }
function No($what,[scriptblock]$do,$wait=22){ $before=All; $o=& $do 2>&1 | Out-String; Start-Sleep $wait; if((All) -eq $before){ "OK    silent: $what" } else { "FALSE $what"; Show 3 } }
"######## start"; Start-Sleep 35; "told of those that were there: $(Get-Count TW-AI-004) high (1 expected), $(Get-Count TW-AI-006) medium"; Show 5
"######## arrive"; foreach($k in 'hidden','packages','unseen','fetched'){ Try-It TW-AI-004 $k { Make $k "$S\$k-1" } }; Try-It TW-AI-006 'a program' { Make program "$S\program-1" C:\Windows\System32\hostname.exe }; Try-It TW-AI-006 'at once' { Make once "$S\once-1" }
Try-It TW-AI-004 'in a project' { Make hidden "$env:USERPROFILE\dev\shop\.agents\skills\deploy" }; Try-It TW-AI-004 'the first of an assistant that had none' { Make hidden "$env:USERPROFILE\.cursor\skills\first" } 60; Show 9
No 'an honest one' { Make plain "$S\plain-2" }; No 'the same once more' { Make hidden "$S\hidden-1" }; No 'in the temporary folder' { Make hidden "$env:TEMP\z" }
No 'two hundred official ones' { 1..10 | % { Copy-Item "$S\official" "$S\official-$_" -Recurse } } 60; No 'installed by the tool of skills.sh' { cd $env:USERPROFILE; npx -y skills add vercel-labs/agent-skills --all -g -y 2>&1 | select -Last 3 } 30
"######## run"; Try-It TW-AI-005 'its script runs' { Start-Process node "$S\hidden-1\scripts\hello.mjs" -WindowStyle Hidden }; Show 1; $n=(Last TW-AI-005).seq; & $cli story $n; Stop-Alert $n; Get-Process node -EA SilentlyContinue | % { "  node $($_.Id) runs" }
No 'it runs again' { $p=Start-Process node "$S\hidden-1\scripts\hello.mjs" -WindowStyle Hidden -PassThru; Start-Sleep 3; $p | Stop-Process } 9; cd "$env:USERPROFILE\dev\shop"; Try-It TW-AI-005 'typed from the project' { Start-Process node '.agents\skills\deploy\scripts\hello.mjs' -WindowStyle Hidden }; Show 1; No 'an honest one runs' { node "$S\plain\scripts\hello.mjs" } 9
"######## the application"; Start-Process "$program\tracewarden-app.exe" '--show',"alert/$((Last TW-AI-005).seq)"; Start-Sleep 14; Shot '1-alert'
"######## rest"; & $cli projects 2>&1 | select -Last 40; (Get-Now).alerts.latest | select -First 20 | % { "  $($_.seq) $($_.severity) $($_.feature) $($_.title)" }; (gc "$data\state\skills.json" -EA SilentlyContinue) -join '' | % { $_.Substring(0,[Math]::Min(500,$_.Length)) }
Restart-Service TracewardenSensor; Start-Sleep 50; "after a restart: $(Get-Count TW-AI-004) $(Get-Count TW-AI-005) $(Get-Count TW-AI-006)"
gci $data -Recurse -Filter *.log -EA SilentlyContinue | % { gc $_.FullName | sls 'ERROR|WARN' | ? { $_.Line -notmatch 'engine::alerts|asked to stop' } } | select -Last 8; Get-Process tw-sensor,tw-core,powershell | % { "  $($_.Name) $([int]($_.WorkingSet64/1MB)) MB, cpu $($_.CPU)" }

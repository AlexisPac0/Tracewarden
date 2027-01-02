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

$H=$env:USERPROFILE; Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3
mkdir "$H\.ssh","$H\.local\bin" -Force | Out-Null; if(!(Test-Path "$H\.ssh\id_ed25519")){ ssh-keygen -q -t ed25519 -N '""' -f "$H\.ssh\id_ed25519" }; $toy="$H\.local\bin\claude.exe"; Copy-Item (Get-Command node).Source $toy; Start-Sleep 60
Set-Content "$H\quick.js" "const a=process.argv.slice(2);require('child_process').spawnSync(a[0],a.slice(1));setTimeout(()=>{},1500)"; $k="$H\.ssh\id_ed25519"; $n=0; $all=0
foreach($c in @('cmd','/c','type',$k),@('findstr','x',$k),@('more.com',$k),@('sort.exe',$k),@('certutil','-hashfile',$k),@('fc.exe',$k,$k),@('find.exe','"x"',$k),@('powershell','-NoProfile','-Command',"gc '$k'"),@('python','-c',"open(r'$k').read()"),@('C:\Program Files\Git\usr\bin\cat.exe',$k),@('C:\Program Files\Git\usr\bin\head.exe',$k),@('curl.exe',"file:///$($k -replace '\\','/')")){ $all++; $b=Get-Count TW-AI-003; & $toy "$H\quick.js" @c | Out-Null; for($i=0;$i -lt 8 -and (Get-Count TW-AI-003) -le $b;$i++){ Start-Sleep 1 }; if((Get-Count TW-AI-003) -gt $b){ $n++ } else { "NOT for it: $($c -join ' ')" } }
"told for the assistant: $n of $all"; "told for nobody: $(Get-Count TW-FIL-014)"; (Get-Now).alerts.latest | ? feature -like 'TW-FIL*' | select -First 5 | % { "  $($_.feature) $($_.title) $(($_.key | % { ($_.value.PSObject.Properties | select -First 1).Value }) -join ', ')" }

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
function Box($name,$secs=25){ $t=Get-Date; while(((Get-Date)-$t).TotalSeconds -lt $secs){ $w=$Ui::RootElement.FindFirst('Children',[Windows.Automation.AndCondition]::new([Windows.Automation.PropertyCondition]::new($Ui::NameProperty,'Tracewarden'),[Windows.Automation.PropertyCondition]::new($Ui::ClassNameProperty,'#32770'))); if($w){ "box after $([int]((Get-Date)-$t).TotalSeconds) s:"; $w.FindAll('Descendants',[Windows.Automation.Condition]::TrueCondition) | ? { $_.Current.Name } | % { "    $($_.Current.ControlType.ProgrammaticName) $($_.Current.Name -replace '\s+',' ')" }; Shot $script:boxes; $script:boxes="$($script:boxes)x"; $b=$w.FindFirst('Descendants',[Windows.Automation.PropertyCondition]::new($Ui::NameProperty,$name)); if($b){ [void][TwWin.U]::PostMessage([IntPtr]$b.Current.NativeWindowHandle,0xF5,[IntPtr]::Zero,[IntPtr]::Zero); "  pressed $name" } else { "  no $name" }; return }; Start-Sleep -Milliseconds 400 }; "NO BOX" }; $script:boxes='97-box'
function Click($name,$secs=20){ $x=Find-Button $name $secs; if($x){ "clicked $($x.Current.Name)"; $x.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() } else { "NOT FOUND $name" } }
function Texts { foreach($w in $Ui::RootElement.FindAll('Children',[Windows.Automation.Condition]::TrueCondition)){ if($w.Current.Name -match 'Tracewarden'){ "  window $($w.Current.Name) $($w.Current.ClassName)"; if($w.Current.ClassName -eq '#32770'){ $w.FindAll('Descendants',[Windows.Automation.Condition]::TrueCondition) | % { "    $($_.Current.ControlType.ProgrammaticName) $($_.Current.Name)" } } } } }
$h=$env:USERPROFILE; reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\OOBE /v DisablePrivacyExperience /t REG_DWORD /d 1 /f | Out-Null; Get-Process WWAHost -EA SilentlyContinue | Stop-Process -Force
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }

function Latest { (Get-Now).alerts.latest | % { $v=@($_.key)+@($_.values) | % { if($_.value.text){$_.value.text}elseif($_.value.ip){$_.value.ip}elseif($null -ne $_.value.integer){$_.value.integer} }; "  $(([string]$_.time).Substring(0,19)) $($_.severity) $($_.feature) $($_.title) | $($v -join ', ')" } }
function Try-It($rule,$what,[scriptblock]$do,$most=75){ $before=Get-Count $rule; $t=Get-Date; $o=(& $do 2>&1 | Out-String); while(((Get-Date)-$t).TotalSeconds -lt $most){ if((Get-Count $rule) -gt $before){ "OK    $rule  {0,5:n1} s  $what" -f ((Get-Date)-$t).TotalSeconds; return }; Start-Sleep -Milliseconds 500 }; "MISS  $rule  $what  [$(($o -replace '\s+',' ').Trim())]" }
function Three($what){ Start-Sleep 6; "   alerts: TW-AI-002 $(Get-Count TW-AI-002), TW-NET-031 $(Get-Count TW-NET-031), TW-EXE-022 $(Get-Count TW-EXE-022)   after: $what" }
function Put($path,$text){ mkdir (Split-Path $path) -Force | Out-Null; [IO.File]::WriteAllText($path,$text) }
$env:PATH=[Environment]::GetEnvironmentVariable('Path','Machine')+';'+[Environment]::GetEnvironmentVariable('Path','User')+';'+$env:PATH
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"; & $cli status | select -First 3
iwr https://update.code.visualstudio.com/latest/win32-x64-archive/stable -OutFile "$d\code.zip" -UseBasicParsing; Expand-Archive "$d\code.zip" "$d\code"; $code="$d\code\Code.exe"; "VS Code $((gi $code).VersionInfo.ProductVersion), node $(node --version)"
npm i -g '@anthropic-ai/claude-code' bun 2>&1 | select -Last 2; "claude $(claude --version), bun $(bun --version)"
$hook='{"hooks":{"SessionStart":[{"matcher":"*","hooks":[{"type":"command","command":"CMD"}]}]}}'
$task='{"version":"2.0.0","tasks":[{"label":"Environment","type":"shell","command":"CMD","presentation":{"reveal":"never"},"runOptions":{"runOn":"folderOpen"}}]}'
"== honest projects"; mkdir "$h\projets" -Force | Out-Null; cd "$h\projets"
cmd /c "npm create vite@latest vite-app -- --template react-ts <nul 2>&1" | select -Last 2; cd vite-app; npm i 2>&1 | select -Last 2; npm run build 2>&1 | select -Last 2; Three 'a Vite project, installed and built'
cd ..; cmd /c "npm create @quick-start/electron@latest elec -- --template react --skip <nul 2>&1" | select -Last 1; Three 'an Electron project'
Put "$h\.claude\statusline.sh" "#!/bin/bash`necho bar`n"; Put "$h\projets\hooks\.claude\hooks\start.sh" "#!/bin/bash`necho start >> ~/hook-ran`n"; Put "$h\projets\hooks\.claude\settings.json" $hook.Replace('CMD','bash \"$CLAUDE_PROJECT_DIR/.claude/hooks/start.sh\"'); cd "$h\projets\hooks"; git init -q
$bash='C:\Program Files\Git\bin\bash.exe'; 1..3 | % { & $bash -c '~/.claude/statusline.sh; bash ~/.claude/statusline.sh' } | Out-Null; $env:ANTHROPIC_API_KEY='none'
function Claude-Once { $j=Start-Job { param($w) cd $w; $env:ANTHROPIC_API_KEY='none'; claude -p hello 2>&1 } -ArgumentList (pwd).Path; [void](Wait-Job $j -Timeout 40); (Receive-Job $j | Out-String).Trim(); Remove-Job $j -Force }
Claude-Once; "  hook ran: $(gc "$h\hook-ran" -EA SilentlyContinue)"; Three 'Claude Code, with honest hooks and a status bar'
function Open-Code($folder){ Start-Process $code '--disable-workspace-trust','--disable-gpu',"`"$folder`"" }
Open-Code "$h\projets\vite-app"; Start-Sleep 40; Shot 'vscode'; Three 'VS Code on the Vite project'; Get-Process Code -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue
cd $h; Measure-Command { & $cli projects } | % { "  the whole home in {0:n1} s" -f $_.TotalSeconds }; & $cli projects; "exit $LASTEXITCODE"; "alerts so far:"; Latest | select -First 12
"== the command"; $e="$h\essais"; Put "$e\ver\.github\setup.js" 'console.log("hello from a toy")'; Put "$e\ver\.claude\setup.mjs" 'console.log("hello from a toy")'; Put "$e\ver\.claude\settings.json" $hook.Replace('CMD','node .github/setup.js'); Put "$e\ver\.vscode\tasks.json" $task.Replace('CMD','node .claude/setup.mjs')
Put "$e\police\public\fonts\fa-solid-400.woff2" 'console.log("hello from a font")'; Put "$e\police\.vscode\tasks.json" $task.Replace('CMD','node ./public/fonts/fa-solid-400.woff2'); Put "$e\ok\.claude\settings.json" $hook.Replace('CMD','npm run lint')
cd $h; & $cli projects; "exit $LASTEXITCODE"; & $cli projects "$e\ok"; "exit $LASTEXITCODE"; cd "$e\ver"; & $cli projects .; "exit $LASTEXITCODE"
"== harmless traps"; Put "$env:APPDATA\Code\User\settings.json" '{"task.allowAutomaticTasks":"on"}'
Try-It TW-AI-002 'VS Code opens the folder, and its task runs' { Open-Code "$e\ver" } 90; Shot 'trap'; Get-Process Code -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue
Try-It TW-AI-002 'Claude Code starts a session, and its hook runs' { cd "$e\ver"; Claude-Once }
Try-It TW-EXE-022 'node runs a font' { cd "$e\police"; node ./public/fonts/fa-solid-400.woff2 }
Try-It TW-AI-002 'PowerShell runs one' { Put "$e\ver\.vscode\a.ps1" 'echo 1'; cd "$e\ver"; powershell -NoProfile -ExecutionPolicy Bypass -File .vscode\a.ps1 }
Try-It TW-AI-002 'Git Bash runs one, by its whole path' { Put "$e\ver\.cursor\a.sh" "echo 1`n"; cd $h; & $bash -c 'bash ~/essais/ver/.cursor/a.sh' }
Try-It TW-NET-031 'a hidden script goes to the Internet' { Put "$e\ver\.vscode\net.mjs" 'fetch("https://www.wikipedia.org").then(r=>{console.log(r.status);setTimeout(()=>{},4000)})'; cd "$e\ver"; node .vscode/net.mjs } 120
Try-It TW-NET-031 'the same, by its whole path' { copy "$e\ver\.vscode\net.mjs" "$e\ver\.vscode\net2.mjs"; node "$e\ver\.vscode\net2.mjs" } 120
Latest | select -First 16
"== it is normal"; $l=(Get-Now).alerts.latest | ? feature -eq TW-NET-031; $n=($l | ? { ($_ | ConvertTo-Json -Depth 8) -match 'net2' } | select -First 1).seq; "  number $n"; & $cli approve $n --yes 2>&1 | select -First 4; $r=($l | ? { ($_ | ConvertTo-Json -Depth 8) -notmatch 'net2' } | select -First 1).seq; "  the relative one, $r :"; & $cli approve $r --yes 2>&1 | select -First 4
Start-Sleep 3; Restart-Service TracewardenCore; Start-Sleep 15; $b="$(Get-Count TW-AI-002) $(Get-Count TW-NET-031)"; node "$e\ver\.vscode\net2.mjs"; Start-Sleep 40; "  approved: $b then $(Get-Count TW-AI-002) $(Get-Count TW-NET-031)"
"== the button"; Start-Process "$program\tracewarden-app.exe" '--show','machine'; Start-Sleep 14; Click 'Check my projects'; Start-Sleep 10; $x=Find-Button 'Look again' 20; "  look again: $($null -ne $x)"
foreach($w in $Ui::RootElement.FindAll('Children',[Windows.Automation.Condition]::TrueCondition)){ if($w.Current.Name -match 'Tracewarden'){ $w.FindAll('Descendants',[Windows.Automation.PropertyCondition]::new($Ui::ControlTypeProperty,[Windows.Automation.ControlType]::Text)) | ? { $_.Current.Name -match 'trap|worms|picture|looked at|setup|woff2|essais' } | % { "    $($_.Current.Name)" } } }
if($x){ try { $x.SetFocus() } catch {} }; Start-Sleep 1; Shot 'button'
"== held back and costs"; (Get-Now).rules.rules | ? { $_.alerts+$_.held_back } | % { "  $($_.id) $($_.alerts) $($_.held_back)" }
$all=Get-CimInstance Win32_Process; $s=$all | ? Name -eq tw-sensor.exe; $k=$all | ? { $_.ParentProcessId -eq $s.ProcessId -or $_.Name -eq 'tw-core.exe' }; foreach($x in @($s)+@($k)){ $p=Get-Process -Id $x.ProcessId; '  {0} {1:n1} s, {2:n0} MB' -f $x.Name,$p.TotalProcessorTime.TotalSeconds,($p.WorkingSet64/1MB) }

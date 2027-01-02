param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $data='C:\ProgramData\Tracewarden'; mkdir C:\shots -Force | Out-Null
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
function Shot($n){ try { $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=[Drawing.Bitmap]::new($s.Width,$s.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $j=[IO.MemoryStream]::new(); $b.Save($j,[Drawing.Imaging.ImageFormat]::Jpeg); "PIC $n $([Convert]::ToBase64String($j.ToArray()))" } catch { "no shot: $_" } }
function Get-Now { (& $cli status --json 2>$null) -join "`n" | ConvertFrom-Json }
function Get-Count($rule){ $one=(Get-Now).rules.rules | ? id -eq $rule; if($one){ [int]($one.alerts+$one.held_back) } else { 0 } }
function Try-It($rule,$what,[scriptblock]$do,$most=45){ $before=Get-Count $rule; $t=Get-Date; $said=(& $do 2>&1 | Out-String); while(((Get-Date)-$t).TotalSeconds -lt $most){ if((Get-Count $rule) -gt $before){ "OK    $rule  {0,5:n1} s  $what" -f ((Get-Date)-$t).TotalSeconds; return }; Start-Sleep -Milliseconds 500 }; "MISS  $rule  $what  [$($said.Trim() -replace '\s+',' ' | % { $_.Substring(0,[Math]::Min(200,$_.Length)) })]" }
function Latest { (Get-Now).alerts.latest | % { $v=@($_.key)+@($_.values) | % { if($_.value.text){$_.value.text}elseif($_.value.ip){$_.value.ip}elseif($null -ne $_.value.integer){$_.value.integer} }; "  $(([string]$_.time).Substring(0,19)) $($_.severity) $($_.feature) $($_.title) | $($v -join ', ')" } }
function Fired { (Get-Now).rules.rules | ? { $_.alerts+$_.held_back -gt 0 } | % { "  $($_.id) $($_.alerts) alerts, $($_.held_back) held back" } }
function Cost { Get-Process tw-core,tw-sensor,tw-act -EA SilentlyContinue | % { "  $($_.Name) cpu {0:n1} s, memory {1:n0} MB" -f $_.CPU,($_.WorkingSet64/1MB) } }
$pw='Tw-'+[guid]::NewGuid().ToString().Substring(0,11)
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE; Defender in real time: $((Get-MpComputerStatus).RealTimeProtectionEnabled)"
# The files of someone who lives here, there before the installation.
$h=$env:USERPROFILE; $chrome="$env:LOCALAPPDATA\Google\Chrome\User Data\Default"
mkdir "$h\.ssh","$h\.aws","$h\Pictures\2026","$h\Documents\work","$env:APPDATA\GitHub CLI",$chrome -Force | Out-Null
'x' | sc "$h\.ssh\id_ed25519"; 'x' | sc "$h\.aws\credentials"; 'x' | sc "$h\.npmrc"; 'x' | sc "$env:APPDATA\GitHub CLI\hosts.yml"; if(-not (Test-Path "$chrome\Login Data")){ 'x' | sc "$chrome\Login Data" }
$text='All work and no play. '*40; function New-Files { 1..150 | % { $text | sc "$h\Pictures\2026\$_.svg"; $text | sc "$h\Documents\work\$_.txt" } }; New-Files
"=== install"; $t=Get-Date; $log="$env:TEMP\setup.log"; $done=Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$log" -Wait -PassThru; "exit $($done.ExitCode), {0:n0} s" -f ((Get-Date)-$t).TotalSeconds
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 14; & $cli profile
"=== quiet"; $cpu=(Get-Process tw-sensor).CPU; Start-Sleep 90; Latest; Fired; Cost; "  sensor: {0:n2} s of cpu in 90 s" -f ((Get-Process tw-sensor).CPU-$cpu)
"=== normal use"
git clone -q --depth 1 https://github.com/psf/requests "$env:TEMP\req" 2>&1 | Out-Null; python -m pip install -q httpx 2>&1 | Out-Null; python -c "import httpx;print(httpx.get('https://example.com').status_code)"
mkdir "$env:TEMP\web" -Force | Out-Null; pushd "$env:TEMP\web"; npm init -y 2>&1 | Out-Null; npm install --silent express 2>&1 | Out-Null; popd
$edge=(Get-Item 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' -EA SilentlyContinue).FullName; if($edge){ $e=Start-Process $edge '--headless=new','--disable-gpu',"--screenshot=$env:TEMP\e.png",'https://www.wikipedia.org' -PassThru; $e.WaitForExit(40000) | Out-Null }
Compress-Archive "$h\Documents\work" "$env:TEMP\work.zip" -Force; winget search notepad++ --accept-source-agreements 2>&1 | select -Last 1; Start-Sleep 20; Latest; Fired
"=== tools"; & $cli audit | select -First 30; '----'; & $cli ports; '----'; & $cli devices; '----'; $t=Get-Date; & $cli hunt; "{0:n1} s" -f ((Get-Date)-$t).TotalSeconds; '----'; & $cli capture; & $cli pauses; & $cli bans; & $cli learn | select -First 5; & $cli verify 2>&1 | select -First 3
$app=Start-Process "$program\tracewarden-app.exe" -PassThru -EA SilentlyContinue; Start-Sleep 15; Shot '01-app-quiet'; if($app){ $app | Stop-Process -Force -EA SilentlyContinue }
$notify=Start-Process "$program\tracewarden-notify.exe" -PassThru
"=== attacks"
Try-It TW-WIN-019 'PowerShell with a command in a code' { powershell -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA }
Try-It TW-WIN-002 'a new administrator' { net user tw-hidden $pw /add; net localgroup (Get-LocalGroup -SID S-1-5-32-544).Name tw-hidden /add }; net user tw-hidden /delete | Out-Null
Try-It TW-WIN-003 'a task that starts by itself' { schtasks /create /tn tw-test /tr 'cmd /c exit' /sc once /st 23:59 /f }; schtasks /delete /tn tw-test /f | Out-Null
Try-It TW-WIN-003 'a key Run' { reg add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v tw-test /d 'C:\Users\Public\tw-test.exe' /f }; reg delete 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v tw-test /f | Out-Null
Try-It TW-WIN-003 'a program in the Startup folder' { Copy-Item C:\Windows\System32\whoami.exe "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\tw-test.exe" }; Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\tw-test.exe" -EA SilentlyContinue
Shot '02-notification'
Try-It TW-WIN-004 'a log is emptied' { wevtutil cl 'Windows PowerShell' }
Try-It TW-WIN-012 'the backups are deleted (of a disk that is not there)' { cmd /c 'vssadmin delete shadows /for=Q: /quiet' }
Try-It TW-WIN-011 'the passwords of Windows' { reg save HKLM\SAM "$env:TEMP\tw.sam" /y }; Remove-Item "$env:TEMP\tw.sam" -EA SilentlyContinue
Try-It TW-WIN-009 'mshta fetches a page' { $m=Start-Process mshta.exe 'http://127.0.0.1:1/x.hta' -PassThru; Start-Sleep 2; $m | Stop-Process -Force -EA SilentlyContinue }
Try-It TW-WIN-016 'a document opens a command line' { mkdir "$env:TEMP\of" -Force; Copy-Item C:\Windows\System32\cmd.exe "$env:TEMP\of\WINWORD.EXE"; & "$env:TEMP\of\WINWORD.EXE" /c 'cmd /c exit' }
Try-It TW-WIN-001 'Defender is told to look away, from an open PowerShell' { Add-MpPreference -ExclusionPath 'C:\tw-lab' }
Try-It TW-WIN-001 'the same with a command' { powershell -NoProfile -Command "Add-MpPreference -ExclusionPath 'C:\tw-other'" }; Start-Sleep 5; "told: $(Get-Count TW-WIN-001) times for 2"; Latest | sls 'TW-WIN-001'
Remove-MpPreference -ExclusionPath 'C:\tw-lab','C:\tw-other' -EA SilentlyContinue
$was=(Get-MpPreference).ExclusionPath; $was | % { Remove-MpPreference -ExclusionPath $_ }; Start-Sleep 12
Try-It TW-WIN-017 'Defender finds something' { $e='X5O!P%@AP[4\PZX54(P^)7CC)7}$'+'EICAR-STANDARD-ANTIVIRUS'+'-TEST-FILE!$H+H*'; mkdir C:\tw-e -Force; [IO.File]::WriteAllText('C:\tw-e\e.com',$e); Get-Content C:\tw-e\e.com; & "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File C:\tw-e } 90
$was | % { Add-MpPreference -ExclusionPath $_ }; "excluded again: $((Get-MpPreference).ExclusionPath)"
net user tw-other $pw /add | Out-Null; $ip=(Get-NetIPAddress -AddressFamily IPv4 | ? IPAddress -ne '127.0.0.1' | select -First 1).IPAddress
Try-It TW-WIN-005 'wrong passwords from the network' { 1..9 | % { net use "\\$ip\ipc$" /user:tw-other "wrong$_" /persistent:no } }
Try-It TW-WIN-015 'then the right one' { net use "\\$ip\ipc$" /user:tw-other $pw /persistent:no }; net use "\\$ip\ipc$" /delete /y 2>&1 | Out-Null
Try-It TW-WIN-018 'wrong passwords at the keyboard' { 1..6 | % { $c=[pscredential]::new('tw-other',(ConvertTo-SecureString "wrong$_" -AsPlainText -Force)); Start-Process cmd '/c exit' -Credential $c -WorkingDirectory C:\ } }
Try-It TW-FIL-014 'the SSH key' { cmd /c type "$h\.ssh\id_ed25519" }
Try-It TW-FIL-004 'the passwords of Chrome' { cmd /c type "$chrome\Login Data" }
Try-It TW-FIL-016 'the token of npm' { cmd /c type "$h\.npmrc" }
Try-It TW-FIL-017 'the token of GitHub' { cmd /c type "$env:APPDATA\GitHub CLI\hosts.yml" }
Try-It TW-FIL-018 'the keys of AWS' { cmd /c type "$h\.aws\credentials" }
Try-It TW-FIL-019 'a thief that takes all of it' { python -c "import os;h=os.path.expanduser('~');[open(h+p).read(1) for p in ('/.ssh/id_ed25519','/.npmrc','/.aws/credentials')]" }
$doors=@(); Try-It TW-NET-017 'PowerShell waits for connections' { $script:doors+=Start-Process powershell '-NoProfile -Command "$d=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Any,4444);$d.Start();Start-Sleep 900"' -PassThru }
Try-It TW-NET-002 'a program lets others in' { $script:doors+=Start-Process python '-m http.server 8765' -PassThru }
$odd="$env:LOCALAPPDATA\Temp\tw lab"; mkdir $odd -Force | Out-Null
Try-It TW-NET-018 'a program in Temp goes out' { Copy-Item C:\Windows\System32\curl.exe "$odd\tw-tool.exe"; & "$odd\tw-tool.exe" -s -o NUL http://example.com/ }
Try-It TW-NET-019 'a program of one''s own goes out' { Copy-Item C:\Windows\System32\curl.exe "$h\Downloads\tw-own.exe"; & "$h\Downloads\tw-own.exe" -s -o NUL http://example.com/ }
Try-It TW-NET-022 'PowerShell goes to an odd port' { powershell -NoProfile -Command '$null=[Net.Sockets.TcpClient]::new().Connect(''example.com'',2082)' }
Try-It TW-NET-020 'a tool of attackers goes out' { cscript //nologo $( 'with CreateObject("MSXML2.ServerXMLHTTP") : .open "GET", "http://example.com/", false : .send : end with' | sc "$odd\s.vbs"; "$odd\s.vbs") }
Try-It TW-NET-021 'a part of Windows that never goes out' { 'using System.Runtime.InteropServices;[ComVisible(true)]public class L{[ComRegisterFunction]public static void R(System.Type t){new System.Net.Sockets.TcpClient("example.com",80);System.Threading.Thread.Sleep(3000);}}' | sc "$odd\l.cs"; $f='C:\Windows\Microsoft.NET\Framework64\v4.0.30319'; & "$f\csc.exe" /nologo /t:library "/out:$odd\l.dll" "$odd\l.cs"; & "$f\RegAsm.exe" /nologo "$odd\l.dll" }
$spy='HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\C:#Users#Public#tw-spy.exe'
New-Item $spy -Force | Out-Null; Set-ItemProperty $spy LastUsedTimeStart 5 -Type QWord; Set-ItemProperty $spy LastUsedTimeStop 0 -Type QWord; if((& $cli capture) -match 'tw-spy.exe +NOT EXPECTED'){ 'OK    TW-PHY-006  a program films, told by the session' } else { 'MISS  TW-PHY-006  a program films' }; Remove-Item $spy
"=== ransomware"
$noise={ Start-Process powershell '-NoProfile -ExecutionPolicy Bypass -File full\noise.ps1' -PassThru }
Try-It TW-FIL-007 'files are encrypted' { $script:n=& $noise } 70; & $cli pauses; $n | Stop-Process -Force -EA SilentlyContinue
Remove-Item "$h\Pictures\2026\*","$h\Documents\work\*"; New-Files; "[ransomware]`nmode = `"end`"" | sc -Encoding ascii "$data\config.toml"; Restart-Service TracewardenCore; Restart-Service TracewardenSensor; Start-Sleep 25
$n=& $noise; $t=Get-Date; $ended=$n.WaitForExit(60000); "ended: $ended after $([int]((Get-Date)-$t).TotalSeconds) s, $(@(Get-ChildItem "$h\Pictures\2026\*.svg","$h\Documents\work\*.txt").Count) files of 300 saved"; Start-Sleep 3; & $cli pauses; Shot '03-ransomware'
"=== profile"
& $cli profile server --set; Get-Content "$data\config.toml"; Restart-Service TracewardenCore; Start-Sleep 6; & $cli status | sls profile; & $cli profile
Try-It TW-NET-002 'a new port, on a server' { Copy-Item (Get-Command python).Source "$h\Downloads\tw-py.exe"; $script:doors+=Start-Process python '-m http.server 8767' -PassThru; $script:doors+=Start-Process node '-e "require(\"net\").createServer().listen(8768)"' -PassThru }
"severity: $(((Get-Now).alerts.latest | ? feature -eq 'TW-NET-002' | select -First 1).severity)"
$app=Start-Process "$program\tracewarden-app.exe" -PassThru; Start-Sleep 12; Shot '04-app-alerts'; $app | Stop-Process -Force -EA SilentlyContinue
"=== the end"; Latest; Fired; Cost; $doors | Stop-Process -Force -EA SilentlyContinue; if($notify.HasExited){ 'THE NOTIFICATIONS STOPPED' }; $notify | Stop-Process -Force -EA SilentlyContinue
foreach($l in "$data\state\tw-core.log","$data\sensor-state\tw-sensor.log","$data\act-state\tw-act.log"){ "== $l"; Get-Content $l | sls 'WARN|ERROR' | select -First 12 }
Start-Process (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{6E0B5C0E-6B0B-4C55-9C5B-7A0D6B1F2C11}_is1').UninstallString.Trim('"') '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Start-Sleep 20; "left: $(Test-Path $program) $(@(Get-Service Tracewarden* -EA SilentlyContinue).Count) services"

param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $data='C:\ProgramData\Tracewarden'
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
function Shot($n){ try { $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=[Drawing.Bitmap]::new($s.Width,$s.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $j=[IO.MemoryStream]::new(); $b.Save($j,[Drawing.Imaging.ImageFormat]::Jpeg); "PIC $n $([Convert]::ToBase64String($j.ToArray()))" } catch { "no shot: $_" } }
function Get-Now { (& $cli status --json 2>$null) -join "`n" | ConvertFrom-Json }
function Get-Count($rule){ $one=(Get-Now).rules.rules | ? id -eq $rule; if($one){ [int]($one.alerts+$one.held_back) } else { 0 } }
function Both { "024=$(Get-Count TW-NET-024) 025=$(Get-Count TW-NET-025)" }
function Try-It($rule,$what,[scriptblock]$do,$most=75){ $before=Get-Count $rule; $t=Get-Date; $said=(& $do 2>&1 | Out-String); while(((Get-Date)-$t).TotalSeconds -lt $most){ if((Get-Count $rule) -gt $before){ "OK    $rule  {0,5:n1} s  $what" -f ((Get-Date)-$t).TotalSeconds; return }; Start-Sleep -Milliseconds 500 }; "MISS  $rule  $what  [$($said.Trim() -replace '\s+',' ' | % { $_.Substring(0,[Math]::Min(200,$_.Length)) })]" }
function Latest { (Get-Now).alerts.latest | % { $v=@($_.key)+@($_.values) | % { if($_.value.text){$_.value.text}elseif($_.value.ip){$_.value.ip}elseif($null -ne $_.value.integer){$_.value.integer} }; "  $(([string]$_.time).Substring(0,19)) $($_.severity) $($_.feature) $($_.title) | $($v -join ', ')" } }
function Cost { Get-Process tw-core,tw-sensor,tw-act -EA SilentlyContinue | % { "  $($_.Name) cpu {0:n1} s, memory {1:n0} MB" -f $_.CPU,($_.WorkingSet64/1MB) } }
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE, temp $env:TEMP"
# Files made for the trial, there before the installation.
$h=$env:USERPROFILE; $chrome="$env:LOCALAPPDATA\Google\Chrome\User Data\Default"; $edgeData="$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default"
mkdir "$h\.ssh","$h\.aws","$env:APPDATA\GitHub CLI","$chrome\Network" -Force | Out-Null
'x' | sc "$h\.ssh\id_ed25519"; "[default]`naws_access_key_id=AKIAFAKEFAKEFAKEFAKE`naws_secret_access_key=fake" | sc "$h\.aws\credentials"; "[default]`nregion=eu-west-3" | sc "$h\.aws\config"; '//registry.npmjs.org/:_authToken=npm_fake' | sc "$h\.npmrc"
"github.com:`n    oauth_token: gho_fake`n    user: al" | sc "$env:APPDATA\GitHub CLI\hosts.yml"; if(-not (Test-Path "$chrome\Login Data")){ 'x' | sc "$chrome\Login Data" }; 'https://al:fake@github.com' | sc "$h\.git-credentials"; git config --global credential.helper store
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3; Start-Sleep 60
"== honest use, before: $(Both)"
function Use-It($what,[scriptblock]$do){ $t=Get-Date; $o=(& $do 2>&1 | Out-String); "  {0,3:n0} s  $what  [$(($o.Trim() -replace '\s+',' ' | % { ($_ -replace '[{}]','').Substring(0,[Math]::Min(50,($_ -replace '[{}]','').Length)) }))]" -f ((Get-Date)-$t).TotalSeconds }
$browsers=@{ Edge='C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'; Chrome='C:\Program Files\Google\Chrome\Application\chrome.exe' }
foreach($b in $browsers.Keys){ $exe=$browsers[$b]; if(Test-Path $exe){ 1..2 | % { $n=$_; Use-It "$b, $n" { $p=Start-Process $exe '--no-first-run','https://www.wikipedia.org' -PassThru; Start-Sleep 14; Get-Process ([IO.Path]::GetFileNameWithoutExtension($exe)) -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue } } } }
Use-It 'git with its token' { 1..3 | % { git clone -q --depth 1 https://github.com/psf/requests "$env:TEMP\r$_" }; 1..10 | % { git ls-remote -q https://github.com/psf/requests HEAD } }
Use-It 'git over SSH' { $env:GIT_SSH_COMMAND='ssh -o StrictHostKeyChecking=no -o BatchMode=yes'; git ls-remote git@github.com:psf/requests HEAD }
Use-It 'npm with a token' { mkdir "$env:TEMP\w" -Force | Out-Null; pushd "$env:TEMP\w"; npm init -y; npm install express; popd }
Use-It 'gh' { $env:GH_TOKEN=$null; gh repo view psf/requests }
Use-It 'aws' { aws sts get-caller-identity }
Use-It 'pip' { python -m pip install -q httpx }
Use-It 'winget' { winget search notepad++ --accept-source-agreements }
Start-Sleep 45; "after: $(Both)"; Latest; Cost
"== trials"
@'
import os, sys, time, urllib.request
import socket
def page():
    ip = os.environ.get("IP")
    if ip:
        with socket.create_connection((ip, 443), timeout=20) as s: return s.getpeername()[0]
    return urllib.request.urlopen(os.environ.get("PAGE", "https://example.com"), timeout=20).status
order, *files = sys.argv[1:]
if order == "goes-first":
    print(page()); time.sleep(3)
for file in files:
    open(file, "rb").read(1)
if order == "reads-first":
    time.sleep(1); print(page())
time.sleep(1)
'@ | sc "$h\reads.py"; $p="$h\reads.py"; $l="$chrome\Login Data"
Try-It TW-NET-024 'a script reads the passwords, then goes out' { python $p reads-first $l }
Try-It TW-NET-024 'another process, a moment later, elsewhere' { $env:PAGE='https://1.1.1.1/'; python $p reads-first $l }
$b=Get-Count TW-NET-024; python $p reads-first $l; Start-Sleep 45; "the very same again: before $b, after $(Get-Count TW-NET-024)"; $env:PAGE=$null
"example.com is now: $(python -c "import socket;print(sorted({a[4][0] for a in socket.getaddrinfo('example.com',443,socket.AF_INET)}))")"
foreach($ip in '9.9.9.9','8.8.8.8','149.112.112.112'){ $env:IP=$ip; Try-It TW-NET-024 "it goes out to $ip, then reads" { python $p goes-first $l } }
$env:IP='9.9.9.9'; $b=Get-Count TW-NET-024; python $p goes-first $l; Start-Sleep 45; "the first of these again, to the same address: before $b, after $(Get-Count TW-NET-024)"; $env:IP=$null
Try-It TW-NET-024 'a PowerShell reads, and what it starts goes out' { powershell -NoProfile -Command "`$null=[IO.File]::Open('$l','Open','Read','ReadWrite').ReadByte(); curl.exe -s -o NUL https://example.com; Start-Sleep 1" }
Try-It TW-NET-025 'the key of SSH' { powershell -NoProfile -Command "`$null=Get-Content ~/.ssh/id_ed25519; `$null=Invoke-WebRequest https://example.com -UseBasicParsing" }
$odd="$env:TEMP\tw lab"; mkdir $odd -Force | Out-Null; Copy-Item C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe "$odd\tool.exe"
Try-It TW-NET-024 'a program in Temp, whose path Windows writes in the short way' { & "$odd\tool.exe" -NoProfile -Command "`$null=[IO.File]::Open('$l','Open','Read','ReadWrite').ReadByte(); `$null=[Net.Sockets.TcpClient]::new().Connect('example.com',443)" }
"== nothing must be said"; $b=Both; python $p reads-only $l; curl.exe -s -o NUL https://example.com; Start-Sleep 45; "before $b, after $(Both)"
mkdir C:\backup -Force | Out-Null; Copy-Item C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe C:\backup\save.exe; "[secrets]`nallow = ['C:\backup']" | sc -Encoding ascii "$data\config.toml"; Restart-Service TracewardenCore; Start-Sleep 12; $b=Both
C:\backup\save.exe -NoProfile -Command "`$null=[IO.File]::Open('$l','Open','Read','ReadWrite').ReadByte(); `$null=[Net.Sockets.TcpClient]::new().Connect('example.com',443)"; Start-Sleep 45; "allowed: before $b, after $(Both)"
Latest; Cost; $a=Start-Process "$program\tracewarden-app.exe" -PassThru; Start-Sleep 12; Shot 50-app; $a | Stop-Process -Force -EA SilentlyContinue
foreach($f in "$data\state\tw-core.log","$data\sensor-state\tw-sensor.log"){ "== $f"; Get-Content $f | sls 'WARN|ERROR' | % { $_.Line.Substring(0,[Math]::Min(230,$_.Line.Length)) } | select -First 14 }

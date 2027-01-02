param([string]$Setup)
$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$program='C:\Program Files\Tracewarden'; $cli="$program\tracewarden.exe"; $data='C:\ProgramData\Tracewarden'; $d='C:\tw'; mkdir $d -Force | Out-Null
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
function Shot($n){ try { $s=[Windows.Forms.Screen]::PrimaryScreen.Bounds; $b=[Drawing.Bitmap]::new($s.Width,$s.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $j=[IO.MemoryStream]::new(); $b.Save($j,[Drawing.Imaging.ImageFormat]::Jpeg); "PIC $n $([Convert]::ToBase64String($j.ToArray()))" } catch { "no shot: $_" } }
function Get-Now { (& $cli status --json 2>$null) -join "`n" | ConvertFrom-Json }
function Get-Count($rule){ $one=(Get-Now).rules.rules | ? id -eq $rule; if($one){ [int]($one.alerts+$one.held_back) } else { 0 } }
function Latest { (Get-Now).alerts.latest | % { $v=@($_.key)+@($_.values) | % { if($_.value.text){$_.value.text}elseif($_.value.ip){$_.value.ip}elseif($null -ne $_.value.integer){$_.value.integer} }; "  $(([string]$_.time).Substring(0,19)) $($_.severity) $($_.feature) $($_.title) | $($v -join ', ')" } }
function Tree { $all=Get-CimInstance Win32_Process; $s=$all | ? Name -eq tw-sensor.exe; $k=$all | ? { $_.ParentProcessId -eq $s.ProcessId }; foreach($x in @($s)+@($k)){ $p=Get-Process -Id $x.ProcessId; '  {0} {1:n1} s, {2:n0} MB' -f $x.Name,$p.TotalProcessorTime.TotalSeconds,($p.WorkingSet64/1MB) } }
$env:PATH=[Environment]::GetEnvironmentVariable('Path','Machine')+';'+[Environment]::GetEnvironmentVariable('Path','User')+';'+$env:PATH
"$((Get-CimInstance Win32_OperatingSystem).Caption) $env:PROCESSOR_ARCHITECTURE"; $h=$env:USERPROFILE
"== the real programs"
if(Get-Command winget -EA SilentlyContinue){ foreach($i in 'Discord.Discord','Telegram.TelegramDesktop','Valve.Steam','Electrum.Electrum','OpenWhisperSystems.Signal','SlackTechnologies.Slack','Anysphere.Cursor','Anthropic.ClaudeCode','OpenAI.Codex','Google.Chrome'){
  $t=Get-Date; $o=(winget install --id $i -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1 | Out-String) -replace '[^\x20-\x7e]+',' '; "  $i {0:n0} s: $(($o.Trim() -split '(?<=[.!]) ' | select -Last 1) | % { $_.Substring([Math]::Max(0,$_.Length-60)).Trim() })" -f ((Get-Date)-$t).TotalSeconds } }
else { $ev=((iwr https://download.electrum.org/ -UseBasicParsing).Links.href | ? { $_ -match '^[0-9.]+/$' } | sort { [version]($_ -replace '/','') } | select -Last 1) -replace '/',''; $sy=(irm https://updates.signal.org/desktop/latest.yml); $sy=[regex]::Match([string]$sy,'signal-desktop-win-x64-[0-9.]+\.exe').Value
  foreach($x in @('Discord','https://discord.com/api/downloads/distributions/app/installers/latest?channel=stable&platform=win&arch=x64','-s'),@('Telegram','https://telegram.org/dl/desktop/win64','/VERYSILENT /NORESTART'),@('Steam','https://cdn.cloudflare.steamstatic.com/client/installer/SteamSetup.exe','/S'),@('Electrum',"https://download.electrum.org/$ev/electrum-$ev-setup.exe",'/S'),@('Signal',"https://updates.signal.org/desktop/$sy",'/S'),@('Cursor','https://api2.cursor.sh/updates/download/golden/win32-arm64-user/cursor/latest','/VERYSILENT /NORESTART /MERGETASKS=!runcode')){
    $t=Get-Date; $f="$d\$($x[0]).exe"; try { iwr $x[1] -OutFile $f -UseBasicParsing; $p=Start-Process $f $x[2] -PassThru; [void]$p.WaitForExit(120000); "  $($x[0]) {0:n0} s, {1:n0} MB" -f ((Get-Date)-$t).TotalSeconds,((gi $f).Length/1MB) } catch { "  NO $($x[0]) $($x[1]): $_" } } }
$bv=((iwr https://bitcoincore.org/bin/ -UseBasicParsing).Links.href | ? { $_ -match 'bitcoin-core-[0-9.]+/$' } | % { ($_ -replace '.*bitcoin-core-|/$','') } | sort { [version]$_ } | select -Last 1); try { iwr "https://bitcoincore.org/bin/bitcoin-core-$bv/bitcoin-$bv-win64-setup.exe" -OutFile "$d\btc.exe" -UseBasicParsing; Start-Process "$d\btc.exe" '/S' -Wait; "  Bitcoin $bv" } catch { "  NO Bitcoin $bv $_" }
$env:PATH=[Environment]::GetEnvironmentVariable('Path','Machine')+';'+[Environment]::GetEnvironmentVariable('Path','User')+';'+$env:PATH
$env:npm_config_prefix="$env:APPDATA\npm"; mkdir $env:npm_config_prefix -Force | Out-Null; $env:PATH="$env:APPDATA\npm;$env:PATH"; foreach($i in '@google/gemini-cli','@github/copilot','@anthropic-ai/claude-code','@openai/codex','opencode-ai'){ npm i -g $i 2>&1 | select -Last 2 }; gci "$(npm prefix -g)\node_modules" | % { "  $($_.Name)" }; "npm: $(npm prefix -g)"
& { irm https://claude.ai/install.ps1 | iex } 2>&1 | select -Last 1; irm https://chatgpt.com/codex/install.ps1 -OutFile "$d\codex.ps1"; powershell -NoProfile -ExecutionPolicy Bypass -File "$d\codex.ps1" 2>&1 | select -Last 2; $ErrorActionPreference='Continue'
gci "$env:LOCALAPPDATA\Programs","$env:LOCALAPPDATA","$env:APPDATA",'C:\Program Files','C:\Program Files (x86)',"$h\.local\bin","$h\.local\share\claude" -EA SilentlyContinue | ? Name -match 'discord|telegram|steam|electrum|signal|slack|bitcoin|exodus|cursor|windsurf|claude|codex|WinGet' | % { "  $($_.FullName)" }
Get-Process | ? Name -match 'discord|telegram|steam|electrum|signal|slack|bitcoin|exodus|cursor|windsurf' | Stop-Process -Force -EA SilentlyContinue
foreach($k in 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist'){ New-Item $k -Force | Out-Null; Set-ItemProperty $k '1' 'nkbihfbeogaeaoehlefnkodbefgpgknn;https://clients2.google.com/service/update2/crx'; Set-ItemProperty $k '2' 'nngceckbapebfimnlniiiahkandclblb;https://clients2.google.com/service/update2/crx' }
mkdir "$h\.claude","$h\.codex","$h\.gemini","$h\.copilot","$h\.local\share\opencode" -Force | Out-Null
'{"claudeAiOauth":{"accessToken":"fake","refreshToken":"fake","expiresAt":1,"scopes":["user:inference"]}}' | sc "$h\.claude\.credentials.json"; '{"OPENAI_API_KEY":"fake"}' | sc "$h\.codex\auth.json"; '{"access_token":"fake","refresh_token":"fake","expiry_date":1}' | sc "$h\.gemini\oauth_creds.json"; '{"security":{"auth":{"selectedType":"oauth-personal"}}}' | sc "$h\.gemini\settings.json"; '{}' | sc "$h\.copilot\config.json"; '{"anthropic":{"type":"api","key":"fake"}}' | sc "$h\.local\share\opencode\auth.json"
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait
for($i=0;$i -lt 40;$i++){ if((& $cli status 2>$null) -match 'connected: '){ break }; Start-Sleep 1 }; & $cli status | select -First 3; Start-Sleep 45
function First-Of($list){ foreach($p in $list){ $f=gi $p -EA SilentlyContinue | sort LastWriteTime | select -Last 1; if($f){ return $f.FullName } } }
$apps=[ordered]@{
 Discord=@("$env:LOCALAPPDATA\Discord\app-*\Discord.exe"); Telegram=@("$env:APPDATA\Telegram Desktop\Telegram.exe",'C:\Program Files\Telegram Desktop\Telegram.exe'); Steam=@('C:\Program Files (x86)\Steam\steam.exe'); Electrum=@('C:\Program Files*\Electrum\electrum*.exe'); Signal=@("$env:LOCALAPPDATA\Programs\signal-desktop\Signal.exe"); Slack=@("$env:LOCALAPPDATA\slack\app-*\slack.exe",'C:\Program Files\Slack\slack.exe'); Bitcoin=@('C:\Program Files\Bitcoin\bitcoin-qt.exe'); Exodus=@("$env:LOCALAPPDATA\exodus\app-*\Exodus.exe"); Cursor=@("$env:LOCALAPPDATA\Programs\cursor\Cursor.exe",'C:\Program Files\cursor\Cursor.exe'); Windsurf=@("$env:LOCALAPPDATA\Programs\Windsurf\Windsurf.exe"); Chrome=@('C:\Program Files*\Google\Chrome\Application\chrome.exe') }
function Round($secs){ foreach($n in $apps.Keys){ $p=First-Of $apps[$n]; if(-not $p){ "  no $n"; continue }; $x=Start-Process $p $(if($n -eq 'Chrome'){'--no-first-run'}elseif($n -eq 'Bitcoin'){'-connect=0'}else{'--x'}) -PassThru; Start-Sleep $secs; Shot "$n-$secs"; $base=[IO.Path]::GetFileNameWithoutExtension($p); Get-Process | ? { $_.Name -eq $base -or $_.Name -match '^(steamwebhelper|steam)$' } | Stop-Process -Force -EA SilentlyContinue; "  $n $p" }
  foreach($c in @{n='claude';a=@('-p','hi')},@{n='codex';a=@('login','status')},@{n='gemini';a=@('-p','hi')},@{n='copilot';a=@('-p','hi')},@{n='opencode';a=@('auth','list')}){ foreach($w in (cmd /c "where $($c.n) 2>nul" | ? { $_ -match '\.(exe|cmd)$' })){ $j=Start-Job { param($w,$a) & $w @a 2>&1 } -ArgumentList $w,$c.a; [void](Wait-Job $j -Timeout 25); "  $w : $((Receive-Job $j | Out-String).Trim() -replace '\s+',' ' | % { $_.Substring(0,[Math]::Min(70,$_.Length)) })"; Stop-Job $j; Remove-Job $j -Force } } }
"== first"; Round 30; Start-Sleep 40; "== second"; Round 15; Start-Sleep 20
"== alerts of honest programs"; Latest; (Get-Now).rules.rules | ? { $_.alerts+$_.held_back } | % { "  $($_.id) $($_.alerts) $($_.held_back)" }
@'
import re,glob,json,collections
seen=collections.Counter()
for f in glob.glob(r'C:\ProgramData\Tracewarden\**\*',recursive=True):
    try: d=open(f,'rb').read()
    except OSError: continue
    for m in re.finditer(rb'\{"schema":"tw\.event/4"',d):
        try: e,_=json.JSONDecoder().raw_decode(d[m.start():m.start()+9000].decode('utf-8','replace'))
        except ValueError: continue
        t=e.get('target') or {}
        if t.get('secret') in('ai_token','wallet','session') or 'Extension Settings' in str(t.get('path')):
            p=re.sub(r'\d{6}\.(log|ldb)',r'N.\1',t['path'])
            seen[(t['secret'],e['actor']['exe'],t.get('script') or '',p)]+=1
for k,n in sorted(seen.items()): print(n,*k,sep=' | ')
'@ | sc "$d\ev.py"; $env:PYTHONIOENCODING='utf-8'; python "$d\ev.py"
"== files"; gci $h -Recurse -Force -EA SilentlyContinue -Include 'key_datas','local.vdf','*.seco','wallet.dat','state.vscdb','default_wallet','passphrase.json' | % { "  $($_.FullName)" }; gci "$env:APPDATA\discord\Local Storage\leveldb","$env:APPDATA\Signal","$env:APPDATA\Slack","$env:APPDATA\Slack\Network" -EA SilentlyContinue | ? Name -match 'log$|ldb$|config.json|Cookies$' | % { "  $($_.FullName)" }
function Try-It($rule,$what,[scriptblock]$do,$most=75){ $before=Get-Count $rule; $t=Get-Date; [void](& $do 2>&1 | Out-String); while(((Get-Date)-$t).TotalSeconds -lt $most){ if((Get-Count $rule) -gt $before){ "OK    $rule  {0,5:n1} s  $what" -f ((Get-Date)-$t).TotalSeconds; return }; Start-Sleep -Milliseconds 500 }; "MISS  $rule  $what" }
"== an unknown program reads them"
Try-It TW-FIL-020 'the login of Claude' { gc "$h\.claude\.credentials.json" | Out-Null }
$m="$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn"; Try-It TW-FIL-021 'MetaMask' { gci $m | ? Name -match 'log$|ldb$' | % { $x=[IO.File]::Open($_.FullName,"Open","Read","ReadWrite"); [void]$x.ReadByte(); $x.Close() } }
Try-It TW-FIL-022 'Discord' { gci "$env:APPDATA\discord\Local Storage\leveldb" | ? Name -match 'log$|ldb$' | % { $x=[IO.File]::Open($_.FullName,"Open","Read","ReadWrite"); [void]$x.ReadByte(); $x.Close() } }
"== a script of node, then what its owner says of it"
"require('fs').readFileSync(process.env.USERPROFILE+'\\.claude\\.credentials.json')" | sc "$d\look.js"; Try-It TW-FIL-020 'a script of node' { node "$d\look.js" }
Try-It TW-FIL-020 'another script of node, a moment later' { copy "$d\look.js" "$d\other.js"; node "$d\other.js" }
(Get-Now).alerts.latest | ? feature -eq TW-FIL-020 | select -First 2 | % { "  $($_ | ConvertTo-Json -Compress -Depth 6)".Substring(0,700) }
& $cli approve --right tokens --program (Get-Command node).Source --script "$d\look.js" --yes 2>&1 | select -First 6
Start-Sleep 5; $b=Get-Count TW-FIL-020; Remove-Item Env:X -EA SilentlyContinue; Restart-Service TracewardenCore; Start-Sleep 15; $b=Get-Count TW-FIL-020; node "$d\look.js"; Start-Sleep 12; "approved: $b then $(Get-Count TW-FIL-020)"
Add-Content "$d\look.js" '// changed'; Restart-Service TracewardenCore; Start-Sleep 15; Try-It TW-FIL-020 'the same script, changed since' { node "$d\look.js" }
"019: $(Get-Count TW-FIL-019)"; Latest | select -First 8; Tree; Shot end

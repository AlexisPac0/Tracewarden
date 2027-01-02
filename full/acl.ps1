param([string]$Setup)
$ErrorActionPreference='Continue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
Start-Process $Setup '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; $cli='C:\Program Files\Tracewarden\tracewarden.exe'
mkdir 'C:\Program Files\Mine' -Force | Out-Null; Copy-Item C:\Windows\System32\where.exe 'C:\Program Files\Mine\mine.exe'
foreach($p in 'C:\','C:\Program Files','C:\Program Files\Mine','C:\Program Files\Mine\mine.exe','C:\Program Files\Tracewarden','C:\Program Files\Windows Defender','C:\Program Files\Git'){ "ACL $p"; icacls $p /save C:\list.txt /l /q | Out-Null; gc C:\list.txt -Encoding Unicode | select -Last 1 | % { "ACL   $_" } }
foreach($p in 'C:\Program Files\Mine\mine.exe','C:\Program Files\Tracewarden\tw-core.exe','C:\Program Files\Git\git-cmd.exe','C:\Program Files\Windows Defender\MpCmdRun.exe'){ "APP $p"; & $cli approve --right input --program $p --yes 2>&1 | select -First 1 | % { "APP   $_" } }
